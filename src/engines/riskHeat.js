/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('../primitives/boundedMap');
const { PerGuildBoundedMap } = require('../primitives/guildPartitionedMap');
const { DecayCounter } = require('../primitives/decayCounter');
const { POLICY } = require('../policy');

/**
 * Isolated, guild-partitioned exponential-decay hybrid heat tracker.
 *
 * Three strictly separated lanes (never blended together):
 *   - actorNuke : per-guild partitioned actor combo & slow-burn nuke/escalation heat
 *   - guildNuke : per-guild distributed attack heat + active contributor tracking
 *   - actorSpam : per-guild partitioned suspicious-signal-only spam heat (no plain chat!)
 */
class RiskHeatTracker {
  constructor() {
    this._actorNuke = new BoundedMap(POLICY.LIMITS.MAX_GUILDS, 0);
    this._actorSpam = new BoundedMap(POLICY.LIMITS.MAX_GUILDS, 0);
    this.guildNuke = new DecayCounter({
      halfLifeMs: POLICY.HEAT.GUILD_NUKE.HALF_LIFE_MS,
      max: POLICY.HEAT.GUILD_NUKE.MAX,
      maxKeys: POLICY.LIMITS.HEAT_GUILDS,
    });
    this._contributors = new BoundedMap(
      POLICY.LIMITS.HEAT_GUILDS,
      POLICY.HEAT.GUILD_NUKE.CONTRIBUTOR_WINDOW_MS * 2
    );
    this._creditedTargets = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: POLICY.LIMITS.HEAT_CREDITED_PER_GUILD,
      defaultTtlMs: POLICY.HEAT.CREDITED_TARGET_TTL_MS,
    });
  }

  _ensureLane(root, guildId, cfg) {
    let dc = root.get(guildId);
    if (!dc) {
      dc = new DecayCounter({
        halfLifeMs: cfg.HALF_LIFE_MS,
        max: cfg.MAX,
        maxKeys: POLICY.LIMITS.HEAT_ACTORS_PER_GUILD,
      });
      root.set(guildId, dc);
    }
    return dc;
  }

  /**
   * Read-only compatibility facades for diagnostics and tests.
   */
  get actorNuke() {
    return this._facade(this._actorNuke);
  }

  get actorSpam() {
    return this._facade(this._actorSpam);
  }

  _facade(root) {
    return {
      peek: (compositeKey, now = Date.now()) => {
        const idx = compositeKey.indexOf(':');
        if (idx < 0) return 0;
        const gId = compositeKey.slice(0, idx);
        const aId = compositeKey.slice(idx + 1);
        return root.get(gId)?.peek(aId, now) ?? 0;
      },
      get size() {
        let total = 0;
        for (const dc of root.values()) total += dc.size;
        return total;
      },
    };
  }

  _trackContributor(guildId, actorId, weight, now) {
    let map = this._contributors.get(guildId, now);
    if (!map) map = new Map();

    const cutoff = now - POLICY.HEAT.GUILD_NUKE.CONTRIBUTOR_WINDOW_MS;
    for (const [uid, info] of map.entries()) {
      if (info.lastAt < cutoff) map.delete(uid);
    }

    const prev = map.get(actorId);
    map.set(actorId, {
      lastAt: now,
      heat: (prev?.heat ?? 0) + weight,
      count: (prev?.count ?? 0) + 1,
    });
    this._contributors.set(guildId, map, POLICY.HEAT.GUILD_NUKE.CONTRIBUTOR_WINDOW_MS * 2, now);
    return map;
  }

  _classifyContributors(guildId, excludeActorId, guildAction, now) {
    if (guildAction === 'ALLOW' || guildAction === 'HEIGHTENED') return [];
    const map = this._contributors.peek(guildId, now);
    if (!map) return [];

    const cutoff = now - POLICY.HEAT.GUILD_NUKE.CONTRIBUTOR_WINDOW_MS;
    const out = [];
    for (const [actorId, info] of map.entries()) {
      if (info.lastAt < cutoff || actorId === excludeActorId) continue;
      const isHeavy =
        info.heat >= POLICY.HEAT.GUILD_NUKE.HEAVY_CONTRIBUTOR_HEAT ||
        info.count >= POLICY.HEAT.GUILD_NUKE.HEAVY_CONTRIBUTOR_COUNT;
      out.push({
        actorId,
        mode: guildAction === 'LOCKDOWN_BAN' && isHeavy ? 'BAN' : 'QUARANTINE',
        heat: Math.round(info.heat * 10) / 10,
        count: info.count,
      });
    }
    return out;
  }

  _guildLevel(guildHeat) {
    const cfg = POLICY.HEAT.GUILD_NUKE;
    if (guildHeat >= cfg.LOCKDOWN_BAN_AT) return 'LOCKDOWN_BAN';
    if (guildHeat >= cfg.LOCKDOWN_QUARANTINE_AT) return 'LOCKDOWN_QUARANTINE';
    if (guildHeat >= cfg.HEIGHTENED_AT) return 'HEIGHTENED';
    return 'ALLOW';
  }

  recordProvisionalGuildNuke({ guildId, category, targetId = null, now = Date.now() }) {
    if (!POLICY.HEAT.ENABLED) {
      return { guildHeat: 0, guildLevel: 'ALLOW' };
    }
    const weight = POLICY.HEAT.NUKE_WEIGHTS[category] || 0;
    if (weight <= 0) {
      return { guildHeat: this.guildNuke.peek(guildId, now), guildLevel: 'ALLOW' };
    }

    if (targetId) {
      const targetKey = `${category}:${targetId}`;
      if (this._creditedTargets.has(guildId, targetKey, now)) {
        const current = this.guildNuke.peek(guildId, now);
        return { guildHeat: current, guildLevel: this._guildLevel(current) };
      }
      this._creditedTargets.set(guildId, targetKey, now, POLICY.HEAT.CREDITED_TARGET_TTL_MS, now);
    }

    const guildHeat = this.guildNuke.add(guildId, weight, now);
    return { guildHeat, guildLevel: this._guildLevel(guildHeat) };
  }

  recordNukeEvent({
    guildId,
    actorId,
    category,
    targetId = null,
    weightScale = 1.0,
    guildOnly = false,
    now = Date.now(),
  }) {
    if (!POLICY.HEAT.ENABLED || !guildId || !actorId || weightScale <= 0) {
      return { actorHeat: 0, guildHeat: 0, actorAction: 'ALLOW', guildLevel: 'ALLOW', contributors: [] };
    }

    const baseWeight = POLICY.HEAT.NUKE_WEIGHTS[category] || 0;
    const weight = baseWeight * weightScale;
    if (weight <= 0) {
      return {
        actorHeat: this._actorNuke.get(guildId)?.peek(actorId, now) ?? 0,
        guildHeat: this.guildNuke.peek(guildId, now),
        actorAction: 'ALLOW',
        guildLevel: 'ALLOW',
        contributors: [],
      };
    }

    const actorHeat = guildOnly
      ? (this._actorNuke.get(guildId)?.peek(actorId, now) ?? 0)
      : this._ensureLane(this._actorNuke, guildId, POLICY.HEAT.ACTOR_NUKE).add(actorId, weight, now);

    let guildAlreadyCredited = false;
    if (targetId) {
      const targetKey = `${category}:${targetId}`;
      if (this._creditedTargets.has(guildId, targetKey, now)) {
        guildAlreadyCredited = true;
      } else {
        this._creditedTargets.set(guildId, targetKey, now, POLICY.HEAT.CREDITED_TARGET_TTL_MS, now);
      }
    }

    const guildHeat = guildAlreadyCredited
      ? this.guildNuke.peek(guildId, now)
      : this.guildNuke.add(guildId, weight, now);

    if (guildAlreadyCredited) {
      // no-op
    }
    // Always track contributor (including scaled VerifiedBot sweeps) so LOCKDOWN sees all sources.
    this._trackContributor(guildId, actorId, weight, now);

    const aCfg = POLICY.HEAT.ACTOR_NUKE;
    let actorAction = 'ALLOW';
    if (!guildOnly) {
      if (actorHeat >= aCfg.BAN_AT) actorAction = 'BAN';
      else if (actorHeat >= aCfg.QUARANTINE_AT) actorAction = 'QUARANTINE';
    }

    const guildLevel = this._guildLevel(guildHeat);
    if (!guildOnly) {
      if (actorAction === 'ALLOW' && (guildLevel === 'LOCKDOWN_QUARANTINE' || guildLevel === 'LOCKDOWN_BAN')) {
        actorAction = guildLevel === 'LOCKDOWN_BAN' && actorHeat >= POLICY.HEAT.GUILD_NUKE.HEAVY_CONTRIBUTOR_HEAT
          ? 'BAN'
          : 'QUARANTINE';
      } else if (
        actorAction === 'QUARANTINE' &&
        guildLevel === 'LOCKDOWN_BAN' &&
        actorHeat >= POLICY.HEAT.GUILD_NUKE.HEAVY_CONTRIBUTOR_HEAT
      ) {
        actorAction = 'BAN';
      }
    }

    return {
      actorHeat: Math.round(actorHeat * 10) / 10,
      guildHeat: Math.round(guildHeat * 10) / 10,
      actorAction,
      guildLevel,
      contributors: this._classifyContributors(guildId, actorId, guildLevel, now),
    };
  }

  recordSpamSignal({ guildId, actorId, signal, now = Date.now() }) {
    if (!POLICY.HEAT.ENABLED || !guildId || !actorId) {
      return { spamHeat: 0, triggered: false };
    }
    const weight = POLICY.HEAT.SPAM_WEIGHTS[signal] || 0;
    if (weight <= 0) {
      return { spamHeat: this._actorSpam.get(guildId)?.peek(actorId, now) ?? 0, triggered: false };
    }
    const spamHeat = this._ensureLane(this._actorSpam, guildId, POLICY.HEAT.ACTOR_SPAM).add(actorId, weight, now);
    return {
      spamHeat: Math.round(spamHeat * 10) / 10,
      triggered: spamHeat >= POLICY.HEAT.ACTOR_SPAM.TIMEOUT_AT,
    };
  }

  deleteByGuild(guildId) {
    this._actorNuke.delete(guildId);
    this._actorSpam.delete(guildId);
    this.guildNuke.delete(guildId);
    this._contributors.delete(guildId);
    this._creditedTargets.deleteGuild(guildId);
  }

  sweep(now = Date.now()) {
    for (const [guildId, dc] of this._actorNuke.entries()) {
      dc.sweep(now);
      if (dc.size === 0) this._actorNuke.delete(guildId);
    }
    for (const [guildId, dc] of this._actorSpam.entries()) {
      dc.sweep(now);
      if (dc.size === 0) this._actorSpam.delete(guildId);
    }
    this.guildNuke.sweep(now);
    this._contributors.sweep(now);
    this._creditedTargets.sweep(now);
  }
}

module.exports = { RiskHeatTracker };
