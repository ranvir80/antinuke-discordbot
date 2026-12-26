/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { POLICY } = require('../policy');

const POSTURES = Object.freeze({
  NORMAL: 'NORMAL',
  HEIGHTENED: 'HEIGHTENED',
  LOCKDOWN: 'LOCKDOWN',
  RECOVERY: 'RECOVERY',
});

const RANK = Object.freeze({
  NORMAL: 0,
  RECOVERY: 1,
  HEIGHTENED: 2,
  LOCKDOWN: 3,
});

/**
 * Per-guild adaptive posture state machine:
 *   NORMAL -> HEIGHTENED -> LOCKDOWN -> RECOVERY -> NORMAL
 *
 * Transitions are driven only by verified hostile signals (never normal chat).
 */
class GuildPosture {
  constructor() {
    this._guilds = new Map();
  }

  _ensure(guildId, now = Date.now()) {
    let st = this._guilds.get(guildId);
    if (!st) {
      st = {
        posture: POSTURES.NORMAL,
        enteredAt: now,
        lastHostileAt: 0,
        lastDestructiveAt: 0,
        reasons: [],
      };
      this._guilds.set(guildId, st);
    }
    return st;
  }

  get(guildId, now = Date.now()) {
    return this._ensure(guildId, now).posture;
  }

  getState(guildId, now = Date.now()) {
    return this._ensure(guildId, now);
  }

  markHostile(guildId, targetPosture, reason, { destructive = false, now = Date.now() } = {}) {
    const st = this._ensure(guildId, now);
    st.lastHostileAt = now;
    if (destructive) st.lastDestructiveAt = now;

    if (reason && !st.reasons.includes(reason)) {
      st.reasons.push(reason);
      if (st.reasons.length > 6) st.reasons.shift();
    }

    const prev = st.posture;
    if (RANK[targetPosture] > RANK[st.posture]) {
      st.posture = targetPosture;
      st.enteredAt = now;
    }
    return { changed: prev !== st.posture, prev, next: st.posture, state: st };
  }

  isDestructiveCalm(guildId, graceMs = POLICY.RECOVERY.CALM_GRACE_MS, now = Date.now()) {
    const st = this._guilds.get(guildId);
    if (!st || st.lastDestructiveAt === 0) return true;
    return now - st.lastDestructiveAt >= graceMs;
  }

  /**
   * Scales a normal action limit according to guild posture and actor probation.
   * Only clamps to LOCKDOWN_DESTRUCTIVE_LIMIT (1) when clampOnLockdown is explicitly
   * true (destructive anti-nuke quarantine checks). Always honors `floor`.
   */
  effectiveLimit(
    guildId,
    baseLimit,
    { onProbation = false, floor = 1, clampOnLockdown = false, now = Date.now() } = {}
  ) {
    const posture = this.get(guildId, now);
    if (posture === POSTURES.LOCKDOWN && clampOnLockdown) {
      return Math.max(floor, Math.min(baseLimit, POLICY.POSTURE.LOCKDOWN_DESTRUCTIVE_LIMIT));
    }
    let limit = baseLimit;
    if (posture === POSTURES.LOCKDOWN || posture === POSTURES.HEIGHTENED || posture === POSTURES.RECOVERY) {
      limit = Math.max(floor, Math.floor(baseLimit * POLICY.POSTURE.HEIGHTENED_LIMIT_SCALE));
    }
    if (onProbation) {
      limit = Math.max(floor, Math.min(limit, Math.floor(baseLimit * POLICY.POSTURE.PROBATION_LIMIT_SCALE)));
    }
    return Math.max(floor, limit);
  }

  tick(guildId, { recoveryQueueEmpty = true, now = Date.now() } = {}) {
    const st = this._guilds.get(guildId);
    if (!st || st.posture === POSTURES.NORMAL) return null;

    const prev = st.posture;
    const calmFor = now - (st.lastHostileAt || st.enteredAt);

    if (st.posture === POSTURES.LOCKDOWN && calmFor >= POLICY.POSTURE.LOCKDOWN_CALM_EXIT_MS) {
      st.posture = POSTURES.RECOVERY;
      st.enteredAt = now;
    } else if (st.posture === POSTURES.HEIGHTENED && calmFor >= POLICY.POSTURE.HEIGHTENED_CALM_EXIT_MS) {
      st.posture = POSTURES.NORMAL;
      st.enteredAt = now;
      st.reasons = [];
    } else if (
      st.posture === POSTURES.RECOVERY &&
      recoveryQueueEmpty &&
      now - st.enteredAt >= POLICY.POSTURE.RECOVERY_DURATION_MS &&
      calmFor >= POLICY.POSTURE.HEIGHTENED_CALM_EXIT_MS
    ) {
      st.posture = POSTURES.NORMAL;
      st.enteredAt = now;
      st.reasons = [];
    }

    return prev !== st.posture ? { prev, next: st.posture } : null;
  }

  guildIds() {
    return [...this._guilds.keys()];
  }

  delete(guildId) {
    this._guilds.delete(guildId);
  }

  clear() {
    this._guilds.clear();
  }
}

module.exports = { GuildPosture, POSTURES };
