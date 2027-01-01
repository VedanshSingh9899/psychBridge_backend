// src/core/socket/channel.js
// Newline-delimited JSON channel over net.Socket with buffering, send, and heartbeat help.

import { EventEmitter } from 'node:events';
import { serializeMessage, parseMessage } from './protocol.js';
import logger from '../../utils/logger.js';

const MAX_LINE_BUFFER_BYTES = 1024 * 1024; // 1 MB hard cap against unbounded memory growth

export class SocketChannel extends EventEmitter {
  constructor(socket, name = 'channel', { maxBufferBytes = MAX_LINE_BUFFER_BYTES } = {}) {
    super();
    this.socket = socket;
    this.name = name;
    this.buffer = '';
    this.maxBufferBytes = maxBufferBytes;
    this.closed = false;

    socket.setEncoding('utf8');
    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('close', () => this._onClose());
    socket.on('error', (err) => this.emit('error', err));
    socket.on('end', () => this.emit('end'));
  }

  _onData(chunk) {
    if (this.closed) return;
    this.buffer += chunk;
    if (Buffer.byteLength(this.buffer, 'utf8') > this.maxBufferBytes) {
      this.buffer = '';
      const err = new Error(`Socket frame exceeded max buffer size (${this.maxBufferBytes} bytes)`);
      logger.error(`[socket:${this.name}] ${err.message}; closing connection`);
      this.emit('error', err);
      this.close();
      return;
    }
    let idx;
    while ((idx = this.buffer.indexOf('\n')) !== -1) {
      const line = this.buffer.slice(0, idx).trim();
      this.buffer = this.buffer.slice(idx + 1);
      if (!line) continue;
      try {
        const msg = parseMessage(line);
        this.emit('message', msg);
      } catch (err) {
        logger.warn(`[socket:${this.name}] parse error: ${err.message}`);
        this.emit('parseError', err);
      }
    }
  }

  _onClose() {
    this.closed = true;
    this.emit('close');
  }

  send(type, payload = {}, id = null) {
    if (this.closed) {
      logger.warn(`[socket:${this.name}] send attempted on closed channel: ${type}`);
      return false;
    }
    if (this.socket.destroyed || !this.socket.writable) {
      logger.warn(`[socket:${this.name}] not writable: ${type}`);
      return false;
    }
    const msg = { id: id || `${Date.now()}-${Math.random().toString(36).slice(2,6)}`, type, payload, timestamp: Date.now() };
    const line = JSON.stringify(msg) + '\n';
    try {
      this.socket.write(line);
      return true;
    } catch (err) {
      logger.error(`[socket:${this.name}] write failed: ${err.message}`);
      return false;
    }
  }

  // Raw send already serialized
  sendRaw(msg) {
    if (this.closed || this.socket.destroyed || !this.socket.writable) return false;
    try {
      this.socket.write(JSON.stringify(msg) + '\n');
      return true;
    } catch (e) {
      logger.error(`[socket:${this.name}] sendRaw failed: ${e.message}`);
      return false;
    }
  }

  close() {
    this.closed = true;
    try { this.socket.end(); } catch {}
    try { this.socket.destroy(); } catch {}
  }

  get remoteAddress() {
    return `${this.socket.remoteAddress}:${this.socket.remotePort}`;
  }
}
