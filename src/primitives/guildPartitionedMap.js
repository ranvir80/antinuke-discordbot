/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('./boundedMap');

/**
 * Per-guild partitioned LRU+TTL map.
 *
 * Prevents a flood or attack in Guild A from evicting Guild B's probation records,
 * timeout strikes, edit caches, correlator slots, or slow-drip nuke heat.
 */
class PerGuildBoundedMap {
  constructor({ maxGuilds = 500, maxPerGuild = 500, defaultTtlMs = 0 } = {}) {
    this.maxGuilds = maxGuilds;
    this.maxPerGuild = maxPerGuild;
    this.defaultTtlMs = defaultTtlMs;
    this._guilds = new BoundedMap(maxGuilds, 0);
  }

  _ensureGuild(guildId, now = Date.now()) {
    let map = this._guilds.get(guildId, now);
    if (!map) {
      map = new BoundedMap(this.maxPerGuild, this.defaultTtlMs);
      this._guilds.set(guildId, map, 0, now);
    }
    return map;
  }

  get(guildId, key, now = Date.now()) {
    const map = this._guilds.get(guildId, now);
    return map ? map.get(key, now) : undefined;
  }

  peek(guildId, key, now = Date.now()) {
    const map = this._guilds.peek(guildId, now);
    return map ? map.peek(key, now) : undefined;
  }

  has(guildId, key, now = Date.now()) {
    return this.peek(guildId, key, now) !== undefined;
  }

  set(guildId, key, value, ttlMs = this.defaultTtlMs, now = Date.now()) {
    this._ensureGuild(guildId, now).set(key, value, ttlMs, now);
    return this;
  }

  delete(guildId, key) {
    const map = this._guilds.peek(guildId);
    if (!map) return false;
    const ok = map.delete(key);
    if (map.size === 0) this._guilds.delete(guildId);
    return ok;
  }

  deleteGuild(guildId) {
    return this._guilds.delete(guildId);
  }

  deleteByPrefix(guildId, prefix) {
    const map = this._guilds.peek(guildId);
    if (!map) return 0;
    const removed = map.deleteByPrefix(prefix);
    if (map.size === 0) this._guilds.delete(guildId);
    return removed;
  }

  guildSize(guildId) {
    return this._guilds.peek(guildId)?.size ?? 0;
  }

  get size() {
    let total = 0;
    for (const map of this._guilds.values()) total += map.size;
    return total;
  }

  *entries(guildId, now = Date.now()) {
    const map = this._guilds.peek(guildId, now);
    if (!map) return;
    yield* map.entries(now);
  }

  *allEntries(now = Date.now()) {
    for (const [guildId, map] of this._guilds.entries(now)) {
      for (const [key, value] of map.entries(now)) {
        yield [guildId, key, value];
      }
    }
  }

  sweep(now = Date.now()) {
    let removed = 0;
    for (const [guildId, map] of this._guilds.entries(now)) {
      removed += map.sweep(now);
      if (map.size === 0) this._guilds.delete(guildId);
    }
    return removed;
  }

  clear() {
    this._guilds.clear();
  }
}

module.exports = { PerGuildBoundedMap };
