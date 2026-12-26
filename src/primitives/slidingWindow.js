/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('./boundedMap');

/**
 * Tracks exact timestamps per key in a bounded map, supporting dual-horizon
 * counting and inter-arrival cadence fingerprinting.
 */
class SlidingWindowTracker {
  constructor(maxKeys = 10_000, maxEventsPerKey = 128, idleTtlMs = 15 * 60_000) {
    this.maxEventsPerKey = maxEventsPerKey;
    this.idleTtlMs = idleTtlMs;
    this._store = new BoundedMap(maxKeys, idleTtlMs);
  }

  get size() {
    return this._store.size;
  }

  record(key, now = Date.now(), pruneBeforeMs = this.idleTtlMs) {
    // Use peek + single set to halve Map delete/insert churn on hot message paths.
    let list = this._store.peek(key, now);
    if (!list) {
      list = [];
    }
    list.push(now);
    const cutoff = now - pruneBeforeMs;
    if (list.length > 0 && list[0] < cutoff) {
      let drop = 0;
      while (drop < list.length && list[drop] < cutoff) drop++;
      list.splice(0, drop);
    }
    if (list.length > this.maxEventsPerKey) {
      list.splice(0, list.length - this.maxEventsPerKey);
    }
    this._store.set(key, list, this.idleTtlMs, now);
    return list;
  }

  count(key, windowMs, now = Date.now()) {
    const list = this._store.peek(key, now);
    if (!list || list.length === 0) return 0;
    const cutoff = now - windowMs;
    let total = 0;
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i] >= cutoff) total++;
      else break;
    }
    return total;
  }

  /**
   * Computes inter-arrival timing statistics to detect scripted/metronomic bursts.
   */
  cadence(key, windowMs, now = Date.now()) {
    const list = this._store.peek(key, now);
    if (!list || list.length < 2) {
      return { count: list ? list.length : 0, avgIntervalMs: Infinity, stddevMs: Infinity };
    }
    const cutoff = now - windowMs;
    const recent = [];
    for (let i = list.length - 1; i >= 0; i--) {
      if (list[i] >= cutoff) recent.push(list[i]);
      else break;
    }
    if (recent.length < 2) {
      return { count: recent.length, avgIntervalMs: Infinity, stddevMs: Infinity };
    }
    recent.reverse();

    const deltas = [];
    let sum = 0;
    for (let i = 1; i < recent.length; i++) {
      const d = recent[i] - recent[i - 1];
      deltas.push(d);
      sum += d;
    }
    const avg = sum / deltas.length;
    let sq = 0;
    for (const d of deltas) {
      sq += (d - avg) * (d - avg);
    }
    return {
      count: recent.length,
      avgIntervalMs: avg,
      stddevMs: Math.sqrt(sq / deltas.length),
    };
  }

  isScripted(key, windowMs, minCount, maxAvgMs, maxStddevMs, now = Date.now()) {
    const stats = this.cadence(key, windowMs, now);
    return (
      stats.count >= minCount &&
      stats.avgIntervalMs <= maxAvgMs &&
      stats.stddevMs <= maxStddevMs
    );
  }

  delete(key) {
    return this._store.delete(key);
  }

  deleteByPrefix(prefix) {
    return this._store.deleteByPrefix(prefix);
  }

  sweep(now = Date.now()) {
    return this._store.sweep(now);
  }

  clear() {
    this._store.clear();
  }
}

function pruneTimestampMap(map, cutoff) {
  for (const [id, ts] of map.entries()) {
    if (ts < cutoff) map.delete(id);
  }
}

/**
 * Per-guild partitioned SlidingWindowTracker so floods in Guild A can never
 * evict active nuke/spam/slowmode windows in Guild B.
 */
class PerGuildSlidingWindow {
  constructor({ maxGuilds = 500, maxKeysPerGuild = 500, maxEventsPerKey = 128, idleTtlMs = 15 * 60_000 } = {}) {
    this.maxGuilds = maxGuilds;
    this.maxKeysPerGuild = maxKeysPerGuild;
    this.maxEventsPerKey = maxEventsPerKey;
    this.idleTtlMs = idleTtlMs;
    this._guilds = new BoundedMap(maxGuilds, 0);
  }

  _ensure(guildId, now = Date.now()) {
    let tracker = this._guilds.get(guildId, now);
    if (!tracker) {
      tracker = new SlidingWindowTracker(this.maxKeysPerGuild, this.maxEventsPerKey, this.idleTtlMs);
      this._guilds.set(guildId, tracker, 0, now);
    }
    return tracker;
  }

  get size() {
    let total = 0;
    for (const tracker of this._guilds.values()) total += tracker.size;
    return total;
  }

  record(guildId, key, now = Date.now(), pruneBeforeMs = this.idleTtlMs) {
    return this._ensure(guildId, now).record(key, now, pruneBeforeMs);
  }

  count(guildId, key, windowMs, now = Date.now()) {
    const tracker = this._guilds.peek(guildId, now);
    return tracker ? tracker.count(key, windowMs, now) : 0;
  }

  isScripted(guildId, key, windowMs, minCount, maxAvgMs, maxStddevMs, now = Date.now()) {
    const tracker = this._guilds.peek(guildId, now);
    return tracker ? tracker.isScripted(key, windowMs, minCount, maxAvgMs, maxStddevMs, now) : false;
  }

  delete(guildId, key) {
    const tracker = this._guilds.peek(guildId);
    if (!tracker) return false;
    const ok = tracker.delete(key);
    if (tracker.size === 0) this._guilds.delete(guildId);
    return ok;
  }

  deleteGuild(guildId) {
    return this._guilds.delete(guildId);
  }

  sweep(now = Date.now()) {
    let removed = 0;
    for (const [guildId, tracker] of this._guilds.entries(now)) {
      removed += tracker.sweep(now);
      if (tracker.size === 0) this._guilds.delete(guildId);
    }
    return removed;
  }

  clear() {
    this._guilds.clear();
  }
}

module.exports = { SlidingWindowTracker, PerGuildSlidingWindow, pruneTimestampMap };
