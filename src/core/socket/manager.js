// src/core/socket/manager.js
// Provides SocketServer (for worker.js) and SocketClient (for app.js)
// with heartbeat, exponential backoff reconnection, and deduplication.

import net from 'node:net';
import { EventEmitter } from 'node:events';
import { SocketChannel } from './channel.js';
import { MESSAGE_TYPES } from './protocol.js';
import env from '../../config/env.js';
import logger from '../../utils/logger.js';
import { computeBackoff } from '../retry.js';
import health from '../health.js';

// ---------- SocketServer (worker side) ----------
export class SocketServer extends EventEmitter {
  constructor({ host = '0.0.0.0', port = env.WORKER_SOCKET_PORT } = {}) {
    super();
    this.host = host;
    this.port = port;
    this.server = null;
    this.clients = new Set(); // Set<SocketChannel>
    this.heartbeatTimer = null;
    this.isListening = false;
  }

  async start() {
    if (this.isListening) return;
    this.server = net.createServer((socket) => this._handleConnection(socket));
    this.server.on('error', (err) => {
      logger.error(`[socket:server] error: ${err.message}`);
      this.emit('error', err);
    });

    await new Promise((resolve, reject) => {
      this.server.listen(this.port, this.host, () => {
        this.isListening = true;
        logger.info(`[socket:server] listening on ${this.host}:${this.port}`);
        resolve();
      });
      this.server.once('error', reject);
    });

    this._startHeartbeat();
  }

  _handleConnection(socket) {
    const channel = new SocketChannel(socket, `server:${socket.remoteAddress}`);
    this.clients.add(channel);
    health.setSocketConnected('app', true);
    logger.info(`[socket:server] app connected from ${channel.remoteAddress} (total ${this.clients.size})`);

    channel.on('message', (msg) => this._handleMessage(channel, msg));
    channel.on('close', () => {
      this.clients.delete(channel);
      logger.info(`[socket:server] app disconnected (remaining ${this.clients.size})`);
      if (this.clients.size === 0) {
        health.setSocketConnected('app', false);
      }
      this.emit('disconnect', channel);
    });
    channel.on('error', (err) => {
      logger.warn(`[socket:server] client error: ${err.message}`);
    });

    // Send handshake ack
    channel.send(MESSAGE_TYPES.HANDSHAKE_ACK, { role: 'worker', workers: health.getAllWorkers() });
    this.emit('connect', channel);
  }

  _handleMessage(channel, msg) {
    // Respond to heartbeat ping
    if (msg.type === MESSAGE_TYPES.HEARTBEAT_PING) {
      channel.send(MESSAGE_TYPES.HEARTBEAT_PONG, { ts: Date.now() });
      health.setHeartbeat();
      return;
    }
    if (msg.type === MESSAGE_TYPES.HEARTBEAT_PONG) {
      health.setHeartbeat();
      return;
    }
    if (msg.type === MESSAGE_TYPES.HANDSHAKE) {
      channel.send(MESSAGE_TYPES.HANDSHAKE_ACK, { role: 'worker', workers: health.getAllWorkers() });
      return;
    }
    // Forward all other messages to listeners
    this.emit('message', msg, channel);
  }

  broadcast(type, payload) {
    let sent = 0;
    for (const ch of this.clients) {
      if (ch.send(type, payload)) sent++;
    }
    return sent;
  }

  _startHeartbeat() {
    if (this.heartbeatTimer) return;
    this.heartbeatTimer = setInterval(() => {
      this.broadcast(MESSAGE_TYPES.HEARTBEAT_PING, { ts: Date.now() });
    }, env.HEARTBEAT_INTERVAL_MS);
    if (this.heartbeatTimer.unref) this.heartbeatTimer.unref();
  }

  _stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  async stop() {
    this._stopHeartbeat();
    for (const ch of this.clients) {
      try { ch.close(); } catch {}
    }
    this.clients.clear();
    if (this.server) {
      await new Promise((resolve) => this.server.close(() => resolve()));
      this.server = null;
    }
    this.isListening = false;
    health.setSocketConnected('app', false);
    logger.info('[socket:server] stopped');
  }
}

// ---------- SocketClient (app side) ----------
export class SocketClient extends EventEmitter {
  constructor({ host = env.WORKER_SOCKET_HOST, port = env.WORKER_SOCKET_PORT } = {}) {
    super();
    this.host = host;
    this.port = port;
    this.channel = null;
    this.socket = null;
    this.status = 'DISCONNECTED'; // DISCONNECTED, CONNECTING, CONNECTED, RETRYING
    this.retryCount = 0;
    this.retryTimer = null;
    this.heartbeatTimer = null;
    this.heartbeatTimeout = null;
    this.shuttingDown = false;
    this.lastPong = Date.now();
  }

  isConnected() {
    return this.status === 'CONNECTED' && this.channel && !this.channel.closed;
  }

  _setStatus(s) {
    const prev = this.status;
    this.status = s;
    if (prev !== s) {
      logger.info(`[socket:client] ${prev} -> ${s}`);
      if (s === 'CONNECTED') {
        health.setSocketConnected('worker', true);
      } else if (s === 'DISCONNECTED' || s === 'RETRYING') {
        health.setSocketConnected('worker', false);
      }
    }
  }

  clearRetryTimer() {
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
  }

  scheduleReconnect(reason) {
    if (this.shuttingDown) return;
    if (this.retryTimer) {
      logger.info(`[socket:client] reconnect already scheduled, dedup (reason: ${reason})`);
      return;
    }
    if (this.status === 'CONNECTING') {
      logger.info('[socket:client] already CONNECTING, skip schedule');
      return;
    }
    const delay = computeBackoff(this.retryCount, env.SOCKET_RETRY_MIN_MS, env.SOCKET_RETRY_MAX_MS, 2);
    const nextAt = Date.now() + delay;
    this._setStatus('RETRYING');
    logger.warn(`[socket:client] scheduling reconnect #${this.retryCount + 1} in ${delay}ms (reason: ${reason})`);
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      this.retryCount++;
      this.connect();
    }, delay);
    if (this.retryTimer.unref) this.retryTimer.unref();
  }

  async connect() {
    if (this.shuttingDown) return;
    if (this.status === 'CONNECTING') {
      logger.info('[socket:client] connect() deduped - already CONNECTING');
      return;
    }
    if (this.status === 'CONNECTED' && this.channel && !this.channel.closed) {
      logger.info('[socket:client] already CONNECTED');
      return;
    }
    this.clearRetryTimer();
    this._setStatus('CONNECTING');

    const socket = new net.Socket();
    this.socket = socket;

    socket.setKeepAlive(true, 10000);

    const connectPromise = new Promise((resolve, reject) => {
      const onError = (err) => {
        socket.removeListener('connect', onConnect);
        reject(err);
      };
      const onConnect = () => {
        socket.removeListener('error', onError);
        resolve();
      };
      socket.once('error', onError);
      socket.once('connect', onConnect);
      socket.connect(this.port, this.host);
    });

    try {
      await connectPromise;
      // success - setup channel
      const activeChannel = new SocketChannel(socket, 'client');
      this.channel = activeChannel;
      this._setStatus('CONNECTED');
      this.retryCount = 0;
      logger.info(`[socket:client] connected to worker ${this.host}:${this.port}`);
      health.setSocketConnected('worker', true);

      activeChannel.on('message', (msg) => this._handleMessage(msg));
      activeChannel.on('close', () => this._handleDisconnect('channel close', activeChannel));
      activeChannel.on('error', (err) => logger.warn(`[socket:client] channel error: ${err.message}`));
      activeChannel.on('end', () => this._handleDisconnect('channel end', activeChannel));

      socket.on('error', (err) => {
        logger.warn(`[socket:client] socket error: ${err.message}`);
      });
      socket.on('close', () => {
        // channel close already handles
      });

      this._startHeartbeat();
      // handshake
      this.send(MESSAGE_TYPES.HANDSHAKE, { role: 'app', timestamp: Date.now() });
      this.emit('connect', this.channel);
    } catch (err) {
      logger.warn(`[socket:client] connect failed: ${err.message}`);
      this._setStatus('DISCONNECTED');
      try { socket.destroy(); } catch {}
      this.channel = null;
      this.socket = null;
      this.scheduleReconnect(err.message);
      this.emit('error', err);
    }
  }

  _handleMessage(msg) {
    this.lastPong = Date.now();
    health.setHeartbeat();

    if (msg.type === MESSAGE_TYPES.HEARTBEAT_PING) {
      this.send(MESSAGE_TYPES.HEARTBEAT_PONG, { ts: Date.now() });
      return;
    }
    if (msg.type === MESSAGE_TYPES.HEARTBEAT_PONG) {
      // heartbeat ack
      return;
    }
    this.emit('message', msg);
  }

  _handleDisconnect(reason, sourceChannel = null) {
    // Deduplicate overlapping 'end' / 'close' / heartbeat-timeout notifications for the same channel
    if (sourceChannel && this.channel !== sourceChannel) return;
    if (!sourceChannel && !this.channel && this.status === 'DISCONNECTED') return;

    logger.warn(`[socket:client] disconnected: ${reason}`);
    this._stopHeartbeat();
    const prevChannel = this.channel;
    this.channel = null;
    this.socket = null;
    if (prevChannel && !prevChannel.closed) {
      try { prevChannel.close(); } catch {}
    }
    this._setStatus('DISCONNECTED');
    this.emit('disconnect', reason);
    if (!this.shuttingDown) {
      this.scheduleReconnect(reason);
    }
  }

  _startHeartbeat() {
    this._stopHeartbeat();
    this.lastPong = Date.now();
    this.heartbeatTimer = setInterval(() => {
      if (!this.isConnected()) return;
      this.send(MESSAGE_TYPES.HEARTBEAT_PING, { ts: Date.now() });
      // check timeout
      if (Date.now() - this.lastPong > env.HEARTBEAT_TIMEOUT_MS) {
        logger.warn('[socket:client] heartbeat timeout, disconnecting');
        const timedOutChannel = this.channel;
        this._handleDisconnect('heartbeat timeout', timedOutChannel);
      }
    }, env.HEARTBEAT_INTERVAL_MS);
    if (this.heartbeatTimer.unref) this.heartbeatTimer.unref();
  }

  _stopHeartbeat() {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  send(type, payload) {
    if (!this.isConnected()) {
      logger.warn(`[socket:client] send failed - not connected: ${type}`);
      return false;
    }
    return this.channel.send(type, payload);
  }

  async disconnect() {
    this.shuttingDown = true;
    this.clearRetryTimer();
    this._stopHeartbeat();
    if (this.channel) {
      try { this.channel.close(); } catch {}
      this.channel = null;
    }
    if (this.socket) {
      try { this.socket.destroy(); } catch {}
      this.socket = null;
    }
    this._setStatus('DISCONNECTED');
  }

  // For graceful stop / restart
  async shutdown() {
    await this.disconnect();
  }
}
