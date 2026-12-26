/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('./boundedMap');

/**
 * Bounded rolling per-key exponential moving average (EMA) with hard anti-poisoning cap.
 */
class EmaBaseline {
  constructor(alpha = 0.12, maxCap = 120, maxKeys = 2_000, idleTtlMs = 24 * 3600_000) {
    this.alpha = alpha;
    this.maxCap = maxCap;
    this.idleTtlMs = idleTtlMs;
    this._state = new BoundedMap(maxKeys, idleTtlMs);
  }

  get size() {
    return this._state.size;
  }

  recordEvent(key, now = Date.now(), bucketMs = 60_000) {
    let entry = this._state.get(key, now);
    if (!entry) {
      entry = { ratePerMin: 0, bucketStart: now, bucketCount: 1, updatedAt: now };
      this._state.set(key, entry, this.idleTtlMs, now);
      return entry.ratePerMin;
    }
    if (now - entry.bucketStart >= bucketMs) {
      const elapsed = now - entry.bucketStart;
      const sample = Math.min(this.maxCap, (entry.bucketCount * 60_000) / Math.max(1, elapsed));
      entry.ratePerMin = Math.min(
        this.maxCap,
        entry.ratePerMin * (1 - this.alpha) + sample * this.alpha
      );
      entry.bucketStart = now;
      entry.bucketCount = 1;
    } else {
      entry.bucketCount++;
    }
    entry.updatedAt = now;
    this._state.set(key, entry, this.idleTtlMs, now);
    return entry.ratePerMin;
  }

  getRatePerMin(key, now = Date.now()) {
    return this._state.peek(key, now)?.ratePerMin ?? 0;
  }

  deleteByPrefix(prefix) {
    this._state.deleteByPrefix(prefix);
  }

  sweep(now = Date.now()) {
    return this._state.sweep(now);
  }

  clear() {
    this._state.clear();
  }
}

module.exports = { EmaBaseline };
