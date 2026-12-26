/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('./boundedMap');

/**
 * Exponential half-life decay counter backed by BoundedMap.
 *
 *   decayed = entry.value * 0.5 ** (elapsedMs / halfLifeMs)
 *
 * Decay is computed lazily on read/add (zero background CPU when idle).
 * Entries that decay below pruneFloor are removed during sweep().
 */
class DecayCounter {
  constructor({
    halfLifeMs = 60_000,
    max = 200,
    maxKeys = 10_000,
    pruneFloor = 0.5,
  } = {}) {
    this.halfLifeMs = Math.max(1, halfLifeMs);
    this.max = max;
    this.pruneFloor = pruneFloor;
    // Retain keys up to ~8 half-lives (0.5^8 ≈ 0.39% remaining) before TTL expiry.
    this.idleTtlMs = this.halfLifeMs * 8;
    this._store = new BoundedMap(maxKeys, this.idleTtlMs);
  }

  get size() {
    return this._store.size;
  }

  _decay(entry, now) {
    if (!entry) return 0;
    const elapsed = Math.max(0, now - entry.updatedAt);
    if (elapsed === 0) return entry.value;
    const value = entry.value * Math.pow(0.5, elapsed / this.halfLifeMs);
    return value < this.pruneFloor ? 0 : value;
  }

  read(key, now = Date.now()) {
    const entry = this._store.get(key, now);
    if (!entry) return 0;
    const value = this._decay(entry, now);
    if (value === 0) {
      this._store.delete(key);
      return 0;
    }
    return value;
  }

  peek(key, now = Date.now()) {
    const entry = this._store.peek(key, now);
    if (!entry) return 0;
    return this._decay(entry, now);
  }

  add(key, delta, now = Date.now()) {
    const current = this.peek(key, now);
    const next = Math.min(this.max, Math.max(0, current + delta));
    if (next < this.pruneFloor) {
      this._store.delete(key);
      return 0;
    }
    this._store.set(key, { value: next, updatedAt: now }, this.idleTtlMs, now);
    return next;
  }

  delete(key) {
    return this._store.delete(key);
  }

  deleteByPrefix(prefix) {
    return this._store.deleteByPrefix(prefix);
  }

  sweep(now = Date.now()) {
    let removed = this._store.sweep(now);
    for (const [key, entry] of this._store.entries(now)) {
      if (this._decay(entry, now) === 0) {
        this._store.delete(key);
        removed++;
      }
    }
    return removed;
  }

  clear() {
    this._store.clear();
  }
}

module.exports = { DecayCounter };
