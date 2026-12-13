// src/worker/registry.js
// Clean worker registration system.

import logger from '../utils/logger.js';

class WorkerRegistry {
  constructor() {
    this.workers = new Map(); // name -> definition
  }

  register(def) {
    if (!def || !def.name || typeof def.name !== 'string') {
      throw new Error('Worker definition must have a string name');
    }
    if (this.workers.has(def.name)) {
      throw new Error(`Worker "${def.name}" already registered`);
    }
    if (!def.create || typeof def.create !== 'function') {
      throw new Error(`Worker "${def.name}" must have a create() factory`);
    }
    this.workers.set(def.name, def);
    logger.info(`[registry] registered worker: ${def.name}`);
  }

  get(name) {
    return this.workers.get(name) || null;
  }

  getAll() {
    return Array.from(this.workers.values());
  }

  has(name) {
    return this.workers.has(name);
  }

  count() {
    return this.workers.size;
  }

  clear() {
    this.workers.clear();
  }
}

const registry = new WorkerRegistry();
export default registry;

// Helper for ergonomics
export function registerWorker(def) {
  return registry.register(def);
}
