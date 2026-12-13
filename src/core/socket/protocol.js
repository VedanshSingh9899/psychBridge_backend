// src/core/socket/protocol.js
// Defines message types and framing helpers for app ↔ worker socket.

export const MESSAGE_TYPES = {
  // Handshake
  HANDSHAKE: 'handshake',
  HANDSHAKE_ACK: 'handshake:ack',

  // Heartbeat
  HEARTBEAT_PING: 'heartbeat:ping',
  HEARTBEAT_PONG: 'heartbeat:pong',

  // Worker lifecycle
  WORKER_READY: 'worker:ready',
  WORKER_DOWN: 'worker:down',
  WORKER_ERROR: 'worker:error',
  WORKER_STATUS: 'worker:status', // request or broadcast

  // Tasks
  TASK_SUCCESS: 'task:success',
  TASK_FAILED: 'task:failed',
  TASK_DISPATCH: 'task:dispatch', // app -> worker dispatch (optional future)

  // Health
  HEALTH_UPDATE: 'health:update',
  HEALTH_REQUEST: 'health:request',

  // Generic
  ERROR: 'error',
};

export function createMessage(type, payload = {}, id = null) {
  return {
    id: id || `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    type,
    payload,
    timestamp: Date.now(),
  };
}

export function serializeMessage(msg) {
  return JSON.stringify(msg) + '\n';
}

export function parseMessage(line) {
  try {
    const msg = JSON.parse(line);
    if (!msg.type) throw new Error('Missing type');
    return msg;
  } catch (err) {
    throw new Error(`Invalid message: ${err.message} | raw: ${line.slice(0, 200)}`);
  }
}
