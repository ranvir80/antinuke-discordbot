/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PerGuildSlidingWindow, pruneTimestampMap } = require('../primitives/slidingWindow');
const { BoundedMap } = require('../primitives/boundedMap');
const { POLICY } = require('../policy');
const { POSTURES } = require('./posture');

const DESTRUCTIVE_CATEGORIES = new Set([
  'channelDelete',
  'roleDelete',
  'memberBan',
  'memberKick',
  'memberPrune',
]);

const ACTION_RANK = Object.freeze({
  ALLOW: 0,
  LOG: 0,
  QUARANTINE: 1,
  BAN: 2,
});

function pickStricterAction(a, b) {
  return (ACTION_RANK[b] ?? 0) > (ACTION_RANK[a] ?? 0) ? b : a;
}

function mergeContributors(circuitActorIds, heatContributors) {
  const byId = new Map();
  for (const id of circuitActorIds || []) {
    byId.set(id, { actorId: id, mode: 'QUARANTINE' });
  }
  for (const c of heatContributors || []) {
    const prev = byId.get(c.actorId);
    if (!prev || (ACTION_RANK[c.mode] ?? 0) > (ACTION_RANK[prev.mode] ?? 0)) {
      byId.set(c.actorId, { actorId: c.actorId, mode: c.mode, heat: c.heat, count: c.count });
    }
  }
  return byId.size > 0 ? [...byId.values()] : null;
}

/**
 * Engine 1: Hybrid Anti-Nuke — exact dual-horizon windows + cadence fingerprinting
 * + isolated user-level & guild-level exponential-decay heat for fast, slow, and
 * distributed attacks.
 */
class AntiNukeEngine {
  constructor({ posture, profiler, riskHeat = null }) {
    this.posture = posture;
    this.profiler = profiler;
    this.riskHeat = riskHeat;
    this.windows = new PerGuildSlidingWindow({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxKeysPerGuild: 500,
      maxEventsPerKey: 128,
      idleTtlMs: POLICY.TTLS.WINDOW_IDLE_MS,
    });
    this._recentBans = new BoundedMap(POLICY.LIMITS.RECENT_REMOVALS, POLICY.DEDUP_REMOVE_TTL_MS);
    this._recentKicks = new BoundedMap(POLICY.LIMITS.RECENT_REMOVALS, POLICY.DEDUP_REMOVE_TTL_MS);
    this._guildActors = new BoundedMap(POLICY.LIMITS.CHANNEL_STATE, POLICY.NUKE.GUILD_CIRCUIT.MULTI_ACTOR_WINDOW_MS * 2);
  }

  markBan(guildId, userId, now = Date.now()) {
    if (guildId && userId) this._recentBans.set(`${guildId}:${userId}`, now, POLICY.DEDUP_REMOVE_TTL_MS, now);
  }

  markKick(guildId, userId, now = Date.now()) {
    if (guildId && userId) this._recentKicks.set(`${guildId}:${userId}`, now, POLICY.DEDUP_REMOVE_TTL_MS, now);
  }

  /**
   * Deduplicates guildMemberRemove against recent bans/kicks and checks for
   * silent/lagged MemberPrune bursts.
   */
  recordMemberRemove(guildId, userId, now = Date.now()) {
    const key = `${guildId}:${userId}`;
    if (this._recentBans.has(key, now) || this._recentKicks.has(key, now)) {
      return { action: 'IGNORE', code: 'REMOVE_DEDUPED' };
    }
    const list = this.windows.record(guildId, `unexplained_leave:`, now, POLICY.NUKE.SILENT_PRUNE_WINDOW_MS);
    if (list.length >= POLICY.NUKE.SILENT_PRUNE_REMOVE_COUNT) {
      return {
        action: 'CHECK_PRUNE',
        code: 'NUKE_SILENT_PRUNE_SUSPECTED',
        count: list.length,
      };
    }
    return { action: 'ALLOW', code: 'NORMAL_LEAVE' };
  }

  /**
   * Provisional guild-level blast-radius tracking when a state event (like channelDelete)
   * fires BEFORE its matching audit log entry arrives.
   */
  recordProvisionalDestructive(guildId, category, targetId = null, now = Date.now()) {
    if (!DESTRUCTIVE_CATEGORIES.has(category)) return { action: 'ALLOW' };
    const list = this.windows.record(
      guildId,
      'g_prov:',
      now,
      POLICY.NUKE.GUILD_CIRCUIT.DESTRUCTIVE_WINDOW_MS
    );
    const heat = this.riskHeat
      ? this.riskHeat.recordProvisionalGuildNuke({ guildId, category, targetId, now })
      : { guildHeat: 0, guildLevel: 'ALLOW' };

    this.posture.markHostile(guildId, POSTURES.HEIGHTENED, `PROV_${category}`, {
      destructive: true,
      now,
    });
    if (
      list.length >= POLICY.NUKE.GUILD_CIRCUIT.PROVISIONAL_DESTRUCTIVE_LIMIT ||
      heat.guildLevel === 'LOCKDOWN_QUARANTINE' ||
      heat.guildLevel === 'LOCKDOWN_BAN'
    ) {
      this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_PROVISIONAL_CIRCUIT', {
        destructive: true,
        now,
      });
      return {
        action: 'LOCKDOWN',
        code: heat.guildLevel !== 'ALLOW' ? 'NUKE_GUILD_HEAT_LOCKDOWN' : 'NUKE_PROVISIONAL_CIRCUIT',
        count: list.length,
        guildHeat: Math.round(heat.guildHeat * 10) / 10,
      };
    }
    return {
      action: 'WATCH',
      code: 'NUKE_PROVISIONAL_TRACKED',
      count: list.length,
      guildHeat: Math.round(heat.guildHeat * 10) / 10,
    };
  }

  _trackGuildActor(guildId, executorId, now) {
    const key = `g_actors:${guildId}`;
    let map = this._guildActors.get(key, now);
    if (!map) {
      map = new Map();
    }
    const cutoff = now - POLICY.NUKE.GUILD_CIRCUIT.MULTI_ACTOR_WINDOW_MS;
    pruneTimestampMap(map, cutoff);
    map.set(executorId, now);
    this._guildActors.set(key, map, POLICY.NUKE.GUILD_CIRCUIT.MULTI_ACTOR_WINDOW_MS * 2, now);
    return [...map.keys()];
  }

  _selectLimitPair(category, profile, guildId, now) {
    const cfg = POLICY.NUKE.LIMITS[category];
    if (!cfg) return null;

    let fast = cfg.fast;
    let slow = cfg.slow;
    if ((category === 'memberBan' || category === 'memberKick') && profile.isBot) {
      if (profile.isTrustedBot && cfg.trustedBotFast) {
        fast = cfg.trustedBotFast;
        slow = cfg.trustedBotSlow;
      } else if (profile.isVerifiedBot && cfg.verifiedBotFast) {
        fast = cfg.verifiedBotFast;
        slow = cfg.verifiedBotSlow;
      }
    }

    const isDestructive = DESTRUCTIVE_CATEGORIES.has(category);
    // Only explicitly configured TRUSTED_BOT_IDS bypass LOCKDOWN clamping on ban/kick.
    const isTrustedModAction =
      (category === 'memberBan' || category === 'memberKick') && profile.isTrustedBot;
    const isVerifiedModAction =
      (category === 'memberBan' || category === 'memberKick') && profile.isVerifiedBot && !profile.isTrustedBot;
    const qOpts = {
      onProbation: profile.onProbation,
      floor: 1,
      clampOnLockdown: isDestructive && !isTrustedModAction,
      now,
    };
    const bOpts = { onProbation: profile.onProbation, floor: 2, clampOnLockdown: false, now };
    return {
      fastWindowMs: fast.windowMs,
      fastQuarantine: this.posture.effectiveLimit(guildId, fast.count, qOpts),
      fastBan: this.posture.effectiveLimit(guildId, fast.banAt, bOpts),
      slowWindowMs: slow.windowMs,
      slowQuarantine: this.posture.effectiveLimit(guildId, slow.count, qOpts),
      slowBan: this.posture.effectiveLimit(guildId, slow.banAt, bOpts),
      isTrustedModAction,
      isVerifiedModAction,
    };
  }

  /**
   * Evaluates an attributed audit-log destructive/creation event.
   * Returns explicit verdict object (no blended heat).
   */
  evaluate({ guildId, category, profile, targetId = null, now = Date.now() }) {
    if (!profile || profile.isImmune) {
      return { action: 'ALLOW', code: 'IMMUNE' };
    }

    // One-shot catastrophic action: MemberPrune gets zero admin discount.
    if (category === 'memberPrune' && POLICY.NUKE.PRUNE_ONE_SHOT_IMMEDIATE) {
      this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_MEMBER_PRUNE', {
        destructive: true,
        now,
      });
      this.profiler.setProbation(guildId, profile.id, 'memberPrune', POLICY.TTLS.PROBATION_LONG_MS, now);
      return {
        action: 'BAN',
        priority: 'P0',
        code: 'NUKE_MEMBER_PRUNE',
        category,
        executorId: profile.id,
      };
    }

    const limits = this._selectLimitPair(category, profile, guildId, now);
    if (!limits) {
      return { action: 'ALLOW', code: 'UNTRACKED_CATEGORY' };
    }

    const actorKey = `nuke:${category}:${profile.id}`;
    this.windows.record(guildId, actorKey, now, Math.max(limits.fastWindowMs, limits.slowWindowMs));

    const fastCount = this.windows.count(guildId, actorKey, limits.fastWindowMs, now);
    const slowCount = this.windows.count(guildId, actorKey, limits.slowWindowMs, now);
    const scripted = this.windows.isScripted(
      guildId,
      actorKey,
      limits.fastWindowMs,
      POLICY.NUKE.SCRIPTED_CADENCE_MIN_COUNT,
      POLICY.NUKE.SCRIPTED_AVG_INTERVAL_MS,
      POLICY.NUKE.SCRIPTED_MAX_STDDEV_MS,
      now
    );

    const isDestructive = DESTRUCTIVE_CATEGORIES.has(category);
    const isTrustedModSweep =
      Boolean(limits.isTrustedModAction) &&
      fastCount < limits.fastQuarantine &&
      slowCount < limits.slowQuarantine;
    const isVerifiedModSweep =
      Boolean(limits.isVerifiedModAction) &&
      fastCount < limits.fastQuarantine &&
      slowCount < limits.slowQuarantine;

    let circuitActorIds = null;
    if (isDestructive && !isTrustedModSweep && !isVerifiedModSweep) {
      const gCount = this.windows.record(guildId, 'g_dest:', now, POLICY.NUKE.GUILD_CIRCUIT.DESTRUCTIVE_WINDOW_MS).length;
      const actors = this._trackGuildActor(guildId, profile.id, now);
      if (
        (actors.length >= POLICY.NUKE.GUILD_CIRCUIT.MULTI_ACTOR_MIN_ACTORS &&
          gCount >= POLICY.NUKE.GUILD_CIRCUIT.MULTI_ACTOR_COMBINED_LIMIT) ||
        gCount >= POLICY.NUKE.GUILD_CIRCUIT.SINGLE_ACTOR_DESTRUCTIVE_LIMIT
      ) {
        this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_GUILD_CIRCUIT_BREAKER', {
          destructive: true,
          now,
        });
        circuitActorIds = actors.filter((id) => id !== profile.id);
      }
    }

    // TRUSTED_BOT_IDS within budget record 0 heat; generic VerifiedBot accrues reduced guild-only heat.
    let heat = { actorHeat: 0, guildHeat: 0, actorAction: 'ALLOW', guildLevel: 'ALLOW', contributors: [] };
    if (this.riskHeat && !isTrustedModSweep) {
      heat = isVerifiedModSweep
        ? this.riskHeat.recordNukeEvent({
            guildId,
            actorId: profile.id,
            category,
            targetId,
            weightScale: POLICY.HEAT.VERIFIED_BOT_MOD_SCALE,
            guildOnly: true,
            now,
          })
        : this.riskHeat.recordNukeEvent({ guildId, actorId: profile.id, category, targetId, now });
    }

    if (heat.guildLevel === 'HEIGHTENED') {
      this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'NUKE_GUILD_HEAT', { destructive: isDestructive, now });
    } else if (heat.guildLevel === 'LOCKDOWN_QUARANTINE' || heat.guildLevel === 'LOCKDOWN_BAN') {
      this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_GUILD_HEAT_LOCKDOWN', {
        destructive: true,
        now,
      });
    }

    const windowBan =
      fastCount >= limits.fastBan ||
      slowCount >= limits.slowBan ||
      (scripted && isDestructive && fastCount >= limits.fastQuarantine);

    const windowQuarantine =
      fastCount >= limits.fastQuarantine ||
      slowCount >= limits.slowQuarantine ||
      Boolean(circuitActorIds && isDestructive);

    const windowAction = windowBan ? 'BAN' : windowQuarantine ? 'QUARANTINE' : 'ALLOW';
    const finalAction = pickStricterAction(windowAction, heat.actorAction);
    const heatDroveDecision = (ACTION_RANK[heat.actorAction] ?? 0) > (ACTION_RANK[windowAction] ?? 0);
    const circuitTargets = mergeContributors(
      isDestructive ? circuitActorIds : null,
      heat.contributors
    );
    const circuitActors = circuitTargets ? circuitTargets.map((c) => c.actorId) : null;

    if (finalAction === 'BAN') {
      this.posture.markHostile(guildId, isDestructive ? POSTURES.LOCKDOWN : POSTURES.HEIGHTENED, `NUKE_${category}`, {
        destructive: isDestructive,
        now,
      });
      this.profiler.setProbation(guildId, profile.id, `ban:${category}`, POLICY.TTLS.PROBATION_LONG_MS, now);
      return {
        action: 'BAN',
        priority: 'P0',
        code: heatDroveDecision
          ? heat.guildLevel === 'LOCKDOWN_BAN'
            ? 'NUKE_GUILD_HEAT_LOCKDOWN'
            : `NUKE_COMBO_HEAT_${category}`
          : scripted
            ? `NUKE_SCRIPTED_${category}`
            : `NUKE_LIMIT_${category}`,
        category,
        executorId: profile.id,
        fastCount,
        slowCount,
        actorHeat: heat.actorHeat,
        guildHeat: heat.guildHeat,
        scripted,
        circuitActors,
        circuitTargets,
      };
    }

    if (finalAction === 'QUARANTINE') {
      this.posture.markHostile(
        guildId,
        circuitTargets ? POSTURES.LOCKDOWN : POSTURES.HEIGHTENED,
        `NUKE_${category}`,
        { destructive: isDestructive, now }
      );
      this.profiler.setProbation(guildId, profile.id, `quarantine:${category}`, POLICY.TTLS.PROBATION_LONG_MS, now);
      return {
        action: 'QUARANTINE',
        priority: 'P0',
        code: heatDroveDecision
          ? heat.guildLevel === 'LOCKDOWN_QUARANTINE' || heat.guildLevel === 'LOCKDOWN_BAN'
            ? 'NUKE_GUILD_HEAT_LOCKDOWN'
            : `NUKE_COMBO_HEAT_${category}`
          : circuitActorIds
            ? `NUKE_MULTI_ACTOR_${category}`
            : `NUKE_QUARANTINE_${category}`,
        category,
        executorId: profile.id,
        fastCount,
        slowCount,
        actorHeat: heat.actorHeat,
        guildHeat: heat.guildHeat,
        scripted,
        circuitActors,
        circuitTargets,
      };
    }

    return {
      action: 'ALLOW',
      code: 'WITHIN_LIMIT',
      category,
      fastCount,
      slowCount,
      actorHeat: heat.actorHeat,
      guildHeat: heat.guildHeat,
    };
  }

  deleteByGuild(guildId) {
    this.windows.deleteGuild(guildId);
    this._recentBans.deleteByPrefix(`${guildId}:`);
    this._recentKicks.deleteByPrefix(`${guildId}:`);
    this._guildActors.delete(`g_actors:${guildId}`);
  }

  sweep(now = Date.now()) {
    this.windows.sweep(now);
    this._recentBans.sweep(now);
    this._recentKicks.sweep(now);
    this._guildActors.sweep(now);
  }
}

module.exports = { AntiNukeEngine, DESTRUCTIVE_CATEGORIES };
