/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('../primitives/boundedMap');
const { PerGuildBoundedMap } = require('../primitives/guildPartitionedMap');
const { snowflakeTimestamp } = require('../primitives/snowflake');
const { POLICY } = require('../policy');

/**
 * Resolves real webhook metadata (type + creator ownerId) via coalesced
 * guild.fetchWebhooks() calls, partitioned per guild to prevent cross-guild eviction.
 */
class WebhookResolver {
  constructor({ logger, capabilities } = {}) {
    this.logger = logger;
    this.capabilities = capabilities;
    this._cache = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: POLICY.LIMITS.WEBHOOK_CACHE_PER_GUILD,
      defaultTtlMs: POLICY.TTLS.WEBHOOK_CACHE_MS,
    });
    this._webhookToGuild = new BoundedMap(
      POLICY.LIMITS.MAX_GUILDS * POLICY.LIMITS.WEBHOOK_CACHE_PER_GUILD,
      POLICY.TTLS.WEBHOOK_CACHE_MS
    );
    this._guildLastFetch = new BoundedMap(
      POLICY.LIMITS.WEBHOOK_GUILD_FETCH_CACHE,
      POLICY.WEBHOOK_FETCH_COOLDOWN_MS * 2
    );
    this._inFlight = new Map();
  }

  recordFromAudit(guildId, webhookId, ownerId, type = null, now = Date.now()) {
    if (!guildId || !webhookId) return;
    const prev = this._cache.peek(guildId, webhookId, now);
    this._cache.set(
      guildId,
      webhookId,
      {
        id: webhookId,
        guildId,
        type: type ?? prev?.type ?? null,
        ownerId: ownerId || prev?.ownerId || null,
        createdAt: snowflakeTimestamp(webhookId) ?? prev?.createdAt ?? now,
        source: 'audit',
      },
      POLICY.TTLS.WEBHOOK_CACHE_MS,
      now
    );
    this._webhookToGuild.set(webhookId, guildId, POLICY.TTLS.WEBHOOK_CACHE_MS, now);
  }

  getCached(webhookId, now = Date.now()) {
    const guildId = this._webhookToGuild.peek(webhookId, now);
    if (!guildId) return null;
    return this._cache.get(guildId, webhookId, now) || null;
  }

  /**
   * Resolves webhook metadata. Uses normal 10s guild cooldown, OR allows a single
   * immediate forced refresh (2s floor) when an unseen webhookId appears so a rogue
   * webhook created right after an unrelated fetch is never left blind for 10s.
   */
  async resolve(guild, webhookId, now = Date.now()) {
    if (!guild || !webhookId) return null;

    const cached = this._cache.get(guild.id, webhookId, now);
    if (cached && cached.type !== null) return cached;

    const caps = this.capabilities?.get(guild.id);
    if (caps && !caps.manageWebhooks) {
      return this._unknownRecord(guild.id, webhookId, cached, now);
    }

    const lastFetch = this._guildLastFetch.peek(guild.id, now) || 0;
    const minCooldown = !cached
      ? POLICY.WEBHOOK_UNKNOWN_FORCE_COOLDOWN_MS
      : POLICY.WEBHOOK_FETCH_COOLDOWN_MS;

    if (now - lastFetch >= minCooldown && !this._inFlight.has(guild.id)) {
      const promise = this._refreshGuild(guild).finally(() => {
        this._inFlight.delete(guild.id);
      });
      this._inFlight.set(guild.id, promise);
      await promise;
    } else if (this._inFlight.has(guild.id)) {
      await this._inFlight.get(guild.id);
    }

    const resolved = this._cache.get(guild.id, webhookId, Date.now());
    if (resolved) return resolved;
    return this._unknownRecord(guild.id, webhookId, cached, Date.now());
  }

  async _refreshGuild(guild) {
    const now = Date.now();
    this._guildLastFetch.set(guild.id, now, POLICY.WEBHOOK_FETCH_COOLDOWN_MS, now);
    try {
      const hooks = await guild.fetchWebhooks();
      for (const wh of hooks.values()) {
        this._cache.set(
          guild.id,
          wh.id,
          {
            id: wh.id,
            guildId: guild.id,
            channelId: wh.channelId || null,
            type: wh.type ?? null,
            ownerId: wh.owner?.id || null,
            createdAt: wh.createdTimestamp ?? snowflakeTimestamp(wh.id) ?? now,
            source: 'rest',
          },
          POLICY.TTLS.WEBHOOK_CACHE_MS,
          now
        );
        this._webhookToGuild.set(wh.id, guild.id, POLICY.TTLS.WEBHOOK_CACHE_MS, now);
      }
      return true;
    } catch (err) {
      if (err?.code !== 50013 && err?.code !== 50001 && err?.status !== 403) {
        this.logger?.warn(guild.id, 'WEBHOOK_FETCH_FAILED', 'failed to fetch guild webhooks', {
          code: err?.code,
          status: err?.status,
          error: err?.message,
        });
      }
      return false;
    }
  }

  _unknownRecord(guildId, webhookId, prev, now) {
    return {
      id: webhookId,
      guildId,
      type: prev?.type ?? null,
      ownerId: prev?.ownerId ?? null,
      createdAt: snowflakeTimestamp(webhookId) ?? prev?.createdAt ?? now,
      source: 'unknown',
    };
  }

  delete(webhookId) {
    const guildId = this._webhookToGuild.peek(webhookId);
    if (guildId) this._cache.delete(guildId, webhookId);
    this._webhookToGuild.delete(webhookId);
  }

  deleteByGuild(guildId) {
    for (const [whId] of this._cache.entries(guildId)) {
      this._webhookToGuild.delete(whId);
    }
    this._guildLastFetch.delete(guildId);
    this._cache.deleteGuild(guildId);
  }

  sweep(now = Date.now()) {
    this._cache.sweep(now);
    this._webhookToGuild.sweep(now);
    this._guildLastFetch.sweep(now);
  }

  get size() {
    return this._cache.size;
  }
}

module.exports = { WebhookResolver };
