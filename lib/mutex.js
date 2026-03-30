/**
 * Simple async mutex — prevents overlapping execution of critical sections.
 * Zero dependencies. Drop-in replacement for async-mutex.
 *
 * Usage:
 *   const lock = new Mutex();
 *   await lock.runExclusive(async () => { ... });
 */
class Mutex {
  constructor() {
    this._queue = [];
    this._locked = false;
  }

  async acquire() {
    if (!this._locked) {
      this._locked = true;
      return;
    }
    return new Promise(resolve => this._queue.push(resolve));
  }

  release() {
    if (this._queue.length > 0) {
      const next = this._queue.shift();
      next();
    } else {
      this._locked = false;
    }
  }

  async runExclusive(fn) {
    await this.acquire();
    try {
      return await fn();
    } finally {
      this.release();
    }
  }
}

module.exports = { Mutex };
