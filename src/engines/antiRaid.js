/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { EmaBaseline } = require('../primitives/emaBaseline');
const { POLICY } = require('../policy');
const { POSTURES } = require('./posture');

/**
 * Strips both leading and trailing digits/punctuation so random prefixes or
 * suffixes (e.g. "123raider" / "raider123") still cluster cleanly.
 */
function usernameSkeleton(name) {
  return String(name || '')
    .toLowerCase()
    .replace(/^[0-9_.\-\s]+|[0-9_.\-\s]+$/g, '')
    .slice(0, 12);
}

/**
 * Engine 3: Join-ONLY Anti-Raid (completely decoupled from chat activity).
 *
 * Key safeguards:
 *  - EMA baseline is NOT fed during active raids (prevents threshold poisoning).
 *  - Dual join windows (15s burst + 60s slow raid) catch both fast and slow waves.
 *  - Incident lock state is only committed/cleared after REST succeeds.
 */
class AntiRaidEngine {
  constructor({ posture }) {
    this.posture = posture;
    this._joinRings = new Map();
    this._raidState = new Map();
    this._incidentLocks = new Map();
    this._joinBaseline = new EmaBaseline(
      POLICY.RAID.EMA_ALPHA,
      POLICY.RAID.EMA_MAX_CAP_PER_MIN,
      POLICY.LIMITS.MAX_GUILDS
    );
  }

  getDynamicThreshold(guildId, memberCount, now = Date.now()) {
    const size = Math.max(1, Number(memberCount) || 1);
    const sizeBased = Math.round(4 + Math.sqrt(size) * 0.25);
    const clamped = Math.min(POLICY.RAID.JOIN_MAX_THRESHOLD, Math.max(POLICY.RAID.JOIN_MIN_THRESHOLD, sizeBased));
    const emaPer15s = (this._joinBaseline.getRatePerMin(`join:${guildId}:`, now) / 4) * POLICY.RAID.EMA_MULTIPLIER;
    return Math.min(
      POLICY.RAID.JOIN_MAX_THRESHOLD,
      Math.max(clamped, Math.ceil(emaPer15s), POLICY.RAID.EMA_MIN_FLOOR)
    );
  }

  _analyzeCluster(ring, now) {
    const fastCutoff = now - POLICY.RAID.JOIN_WINDOW_MS;
    const recent = ring.filter((j) => j.joinedAt >= fastCutoff);
    if (recent.length < 3) {
      return { recent, recentCount: recent.length, slowCount: ring.length, highConfidence: false, signals: [] };
    }

    const signals = [];
    let defaultAvatarCount = 0;
    const avatarCounts = new Map();
    const prefixCounts = new Map();
    const createdTimes = [];

    for (const j of recent) {
      if (j.hasDefaultAvatar) defaultAvatarCount++;
      else if (j.avatarHash) avatarCounts.set(j.avatarHash, (avatarCounts.get(j.avatarHash) || 0) + 1);

      const skel = usernameSkeleton(j.username);
      if (skel.length >= 3) prefixCounts.set(skel, (prefixCounts.get(skel) || 0) + 1);

      if (Number.isFinite(j.accountAgeMs)) createdTimes.push(j.joinedAt - j.accountAgeMs);
    }

    const maxSharedAvatar = avatarCounts.size ? Math.max(...avatarCounts.values()) : 0;
    if (maxSharedAvatar >= POLICY.RAID.SHARED_AVATAR_THRESHOLD) signals.push('SHARED_AVATAR_HASH');

    const maxPrefix = prefixCounts.size ? Math.max(...prefixCounts.values()) : 0;
    if (maxPrefix >= POLICY.RAID.PREFIX_CLUSTER_COUNT) signals.push('USERNAME_PREFIX_CLUSTER');

    createdTimes.sort((a, b) => a - b);
    let maxCreatedInSpan = 0;
    let left = 0;
    for (let right = 0; right < createdTimes.length; right++) {
      while (createdTimes[right] - createdTimes[left] > POLICY.RAID.CREATED_CLUSTER_SPAN_MS) left++;
      maxCreatedInSpan = Math.max(maxCreatedInSpan, right - left + 1);
    }
    if (maxCreatedInSpan >= POLICY.RAID.CREATED_CLUSTER_COUNT) signals.push('ACCOUNT_AGE_CLUSTER');

    const defaultRatio = defaultAvatarCount / recent.length;
    if (recent.length >= 5 && defaultRatio >= POLICY.RAID.DEFAULT_AVATAR_RATIO_BOOST) {
      signals.push('DEFAULT_AVATAR_DENSITY');
    }

    const youngCount = recent.filter((j) => j.accountAgeMs < POLICY.RAID.YOUNG_ACC_MS).length;
    if (recent.length >= 5 && youngCount / recent.length >= 0.7) {
      signals.push('YOUNG_ACCOUNT_WAVE');
    }

    if (recent.some((j) => j.automodQuarantined)) {
      signals.push('AUTOMOD_QUARANTINED_JOINER');
    }

    return {
      recent,
      recentCount: recent.length,
      slowCount: ring.length,
      defaultRatio,
      signals,
      highConfidence:
        signals.includes('SHARED_AVATAR_HASH') ||
        signals.includes('ACCOUNT_AGE_CLUSTER') ||
        signals.includes('USERNAME_PREFIX_CLUSTER') ||
        signals.length >= 2,
    };
  }

  _classifyJoinAction(entry, highConfidence) {
    if (entry.bypassesVerification) return 'ALLOW';
    if (entry.completedOnboarding && !highConfidence) return 'ALLOW';
    if (entry.accountAgeMs < POLICY.RAID.NEW_ACC_BAN_MS) return 'BAN';
    if (entry.accountAgeMs < POLICY.RAID.NEW_ACC_KICK_MS) return 'KICK';
    if (highConfidence) return 'TIMEOUT';
    return 'ALLOW';
  }

  recordJoin({ guildId, memberCount, profile, username = '', now = Date.now() }) {
    if (!guildId || !profile || profile.isBot) {
      return { action: 'ALLOW', code: 'SKIP_BOT_JOIN' };
    }

    let ring = this._joinRings.get(guildId);
    if (!ring) {
      ring = [];
      this._joinRings.set(guildId, ring);
    }

    const entry = {
      userId: profile.id,
      joinedAt: now,
      accountAgeMs: profile.accountAgeMs,
      avatarHash: profile.avatarHash,
      hasDefaultAvatar: profile.hasDefaultAvatar,
      completedOnboarding: profile.completedOnboarding,
      bypassesVerification: profile.bypassesVerification,
      automodQuarantined: profile.automodQuarantined,
      username,
      actioned: false,
    };

    const slowCutoff = now - POLICY.RAID.SLOW_JOIN_WINDOW_MS;
    if (ring.length > 0 && ring[0].joinedAt < slowCutoff) {
      let drop = 0;
      while (drop < ring.length && ring[drop].joinedAt < slowCutoff) drop++;
      ring.splice(0, drop);
    }
    ring.push(entry);
    if (ring.length > POLICY.LIMITS.JOIN_RING_PER_GUILD) ring.shift();

    const threshold = this.getDynamicThreshold(guildId, memberCount, now);
    const slowThreshold = Math.max(POLICY.RAID.SLOW_JOIN_MIN_THRESHOLD, Math.round(threshold * 1.8));
    const analysis = this._analyzeCluster(ring, now);
    const existing = this._raidState.get(guildId);
    const raidAlreadyActive = Boolean(existing && existing.activeUntil > now);

    const triggered =
      raidAlreadyActive ||
      analysis.recentCount >= threshold ||
      analysis.slowCount >= slowThreshold ||
      (analysis.highConfidence && analysis.recentCount >= Math.min(5, Math.max(4, Math.floor(threshold * 0.6))));

    if (!triggered) {
      // Only feed normal, non-raid joins into the rolling EMA baseline.
      this._joinBaseline.recordEvent(`join:${guildId}:`, now);
      return {
        action: 'ALLOW',
        code: 'NORMAL_JOIN',
        recentCount: analysis.recentCount,
        slowCount: analysis.slowCount,
        threshold,
      };
    }

    const highConfidence =
      (raidAlreadyActive && existing.highConfidence) ||
      analysis.highConfidence ||
      analysis.recentCount >= threshold ||
      analysis.slowCount >= slowThreshold;
    const isFreshTrip = !raidAlreadyActive;

    this._raidState.set(guildId, {
      activeUntil: now + POLICY.POSTURE.LOCKDOWN_CALM_EXIT_MS,
      highConfidence,
      signals: analysis.signals,
    });
    this.posture.markHostile(guildId, highConfidence ? POSTURES.LOCKDOWN : POSTURES.HEIGHTENED, 'RAID_JOIN_BURST', {
      destructive: highConfidence,
      now,
    });

    const targetPool = analysis.slowCount >= slowThreshold ? ring : analysis.recent;
    const targets = [];
    for (const item of targetPool) {
      if (item.actioned) continue;
      const decision = this._classifyJoinAction(item, highConfidence);
      if (decision !== 'ALLOW') {
        item.actioned = true;
        targets.push({ userId: item.userId, decision, accountAgeMs: item.accountAgeMs });
      }
    }

    return {
      action: targets.length > 0 ? 'RAID_ACTION' : 'RAID_ALERT',
      code: analysis.signals[0]
        ? `RAID_${analysis.signals[0]}`
        : analysis.slowCount >= slowThreshold
          ? 'RAID_SLOW_JOIN_VELOCITY'
          : 'RAID_JOIN_VELOCITY',
      isFreshTrip,
      highConfidence,
      enableIncidentLock: isFreshTrip && highConfidence,
      recentCount: analysis.recentCount,
      slowCount: analysis.slowCount,
      threshold,
      signals: analysis.signals,
      targets,
    };
  }

  isRaidActive(guildId, now = Date.now()) {
    const st = this._raidState.get(guildId);
    return Boolean(st && st.activeUntil > now);
  }

  /**
   * Plans an incident-actions lock WITHOUT mutating local state.
   * Call commitIncidentLock() only after setIncidentActions() succeeds!
   */
  planIncidentLock(guildId, currentIncidents = null, durationMs = POLICY.RAID.INCIDENT_LOCK_DURATION_MS, now = Date.now()) {
    const targetMs = now + durationMs;
    const targetIso = new Date(targetMs).toISOString();
    const prev = this._incidentLocks.get(guildId) || {
      managedInvitesUntil: null,
      managedDmsUntil: null,
    };

    const rawInvites = currentIncidents?.invitesDisabledUntil ?? currentIncidents?.invites_disabled_until;
    const rawDms = currentIncidents?.dmsDisabledUntil ?? currentIncidents?.dms_disabled_until;
    const liveInvitesMs = rawInvites ? new Date(rawInvites).getTime() : 0;
    const liveDmsMs = rawDms ? new Date(rawDms).getTime() : 0;

    const payload = {};
    const nextState = { ...prev };

    if (liveInvitesMs <= targetMs) {
      payload.invitesDisabledUntil = targetIso;
      nextState.managedInvitesUntil = targetMs;
    } else {
      nextState.managedInvitesUntil = null;
    }

    if (liveDmsMs <= targetMs) {
      payload.dmsDisabledUntil = targetIso;
      nextState.managedDmsUntil = targetMs;
    } else {
      nextState.managedDmsUntil = null;
    }

    if (Object.keys(payload).length === 0) return null;
    return { payload, nextState };
  }

  commitIncidentLock(guildId, nextState) {
    if (guildId && nextState) this._incidentLocks.set(guildId, nextState);
  }

  /**
   * Plans lifting bot-owned incident locks WITHOUT mutating local state.
   * Call clearIncidentLock() only after setIncidentActions() succeeds!
   */
  planIncidentLift(guildId, currentIncidents = null) {
    const state = this._incidentLocks.get(guildId);
    if (!state || !currentIncidents) return null;

    const tol = POLICY.RAID.INCIDENT_MATCH_TOLERANCE_MS;
    const payload = {};

    if (state.managedInvitesUntil) {
      const raw = currentIncidents.invitesDisabledUntil ?? currentIncidents.invites_disabled_until;
      const liveMs = raw ? new Date(raw).getTime() : 0;
      if (liveMs > 0 && Math.abs(liveMs - state.managedInvitesUntil) <= tol) {
        payload.invitesDisabledUntil = null;
      }
    }

    if (state.managedDmsUntil) {
      const raw = currentIncidents.dmsDisabledUntil ?? currentIncidents.dms_disabled_until;
      const liveMs = raw ? new Date(raw).getTime() : 0;
      if (liveMs > 0 && Math.abs(liveMs - state.managedDmsUntil) <= tol) {
        payload.dmsDisabledUntil = null;
      }
    }

    if (Object.keys(payload).length === 0) {
      // Admin already modified or cleared every managed field; stop tracking.
      this._incidentLocks.delete(guildId);
      return null;
    }
    return payload;
  }

  clearIncidentLock(guildId) {
    this._incidentLocks.delete(guildId);
  }

  getIncidentLockState(guildId) {
    return this._incidentLocks.get(guildId) || null;
  }

  sweep(now = Date.now()) {
    for (const [guildId, st] of this._raidState.entries()) {
      if (st.activeUntil <= now) this._raidState.delete(guildId);
    }
    const cutoff = now - POLICY.RAID.SLOW_JOIN_WINDOW_MS * 2;
    for (const [guildId, ring] of this._joinRings.entries()) {
      if (ring.length === 0 || ring[ring.length - 1].joinedAt < cutoff) {
        this._joinRings.delete(guildId);
      }
    }
    this._joinBaseline.sweep(now);
  }

  deleteByGuild(guildId) {
    this._joinRings.delete(guildId);
    this._raidState.delete(guildId);
    this._incidentLocks.delete(guildId);
    this._joinBaseline.deleteByPrefix(`join:${guildId}:`);
  }
}

module.exports = { AntiRaidEngine };
