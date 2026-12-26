/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

/**
 * Bounded LRU map with optional TTL enforced both on read and during sweep.
 */
class BoundedMap {
  constructor(maxSize = 1000, defaultTtlMs = 0) {
    this.maxSize = maxSize;
    this.defaultTtlMs = defaultTtlMs;
    this._map = new Map();
  }

  get size() {
    return this._map.size;
  }

  _isExpired(entry, now) {
    return entry.expiresAt > 0 && entry.expiresAt <= now;
  }

  get(key, now = Date.now()) {
    const entry = this._map.get(key);
    if (!entry) return undefined;
    if (this._isExpired(entry, now)) {
      this._map.delete(key);
      return undefined;
    }
    // Refresh insertion order for true LRU eviction.
    this._map.delete(key);
    this._map.set(key, entry);
    return entry.value;
  }

  peek(key, now = Date.now()) {
    const entry = this._map.get(key);
    if (!entry) return undefined;
    if (this._isExpired(entry, now)) {
      this._map.delete(key);
      return undefined;
    }
    return entry.value;
  }

  has(key, now = Date.now()) {
    return this.peek(key, now) !== undefined;
  }

  set(key, value, ttlMs = this.defaultTtlMs, now = Date.now()) {
    const expiresAt = ttlMs > 0 ? now + ttlMs : 0;
    if (this._map.has(key)) {
      this._map.delete(key);
    } else if (this._map.size >= this.maxSize) {
      const oldestKey = this._map.keys().next().value;
      if (oldestKey !== undefined) this._map.delete(oldestKey);
    }
    this._map.set(key, { value, expiresAt });
    return this;
  }

  delete(key) {
    return this._map.delete(key);
  }

  deleteByPrefix(prefix) {
    let removed = 0;
    for (const key of this._map.keys()) {
      if (typeof key === 'string' && key.startsWith(prefix)) {
        this._map.delete(key);
        removed++;
      }
    }
    return removed;
  }

  sweep(now = Date.now()) {
    let removed = 0;
    for (const [key, entry] of this._map.entries()) {
      if (this._isExpired(entry, now)) {
        this._map.delete(key);
        removed++;
      }
    }
    return removed;
  }

  clear() {
    this._map.clear();
  }

  *entries(now = Date.now()) {
    for (const [key, entry] of this._map.entries()) {
      if (this._isExpired(entry, now)) {
        this._map.delete(key);
        continue;
      }
      yield [key, entry.value];
    }
  }

  *values(now = Date.now()) {
    for (const [, value] of this.entries(now)) {
      yield value;
    }
  }
}

module.exports = { BoundedMap };
