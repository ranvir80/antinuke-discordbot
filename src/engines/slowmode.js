/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PerGuildSlidingWindow } = require('../primitives/slidingWindow');
const { POLICY } = require('../policy');

function getTierForCount(count) {
  let chosen = POLICY.SLOWMODE.TIERS[0];
  for (const tier of POLICY.SLOWMODE.TIERS) {
    if (count >= tier.msgsPerWindow) chosen = tier;
  }
  return chosen;
}

/**
 * Engine 5: Per-channel adaptive slowmode driven purely by channel message rate
 * and active join-raid posture (never global chat volume).
 *
 * Only persists a tracking record after REST apply succeeds (no retry storms),
 * waits a sync grace window before detecting manual staff overrides, and
 * self-heals smoothly via the 5s controller tick even in quiet channels.
 */
class SlowmodeController {
  constructor() {
    this.windows = new PerGuildSlidingWindow({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxKeysPerGuild: 300,
      maxEventsPerKey: 128,
      idleTtlMs: POLICY.SLOWMODE.RATE_WINDOW_MS * 4,
    });
    this._records = new Map();
    this._failBackoff = new Map();
  }

  recordMessage(guildId, channelId, now = Date.now()) {
    return this.windows.record(guildId, `sm:${channelId}`, now, POLICY.SLOWMODE.RATE_WINDOW_MS).length;
  }

  evaluateChannel({ guildId, channelId, currentSlowmode = 0, raidFloorTier = 0, now = Date.now() }) {
    if ((this._failBackoff.get(channelId) || 0) > now) return null;

    const count = this.windows.count(guildId, `sm:${channelId}`, POLICY.SLOWMODE.RATE_WINDOW_MS, now);
    const rateTier = getTierForCount(count);
    const cappedRaidFloor = Math.min(raidFloorTier, POLICY.SLOWMODE.TIERS.length - 1);
    const targetTierObj =
      rateTier.tier >= cappedRaidFloor ? rateTier : POLICY.SLOWMODE.TIERS[cappedRaidFloor];

    const rec = this._records.get(channelId);
    if (rec) {
      // Allow a brief gateway sync grace after our own edit before assuming manual override.
      const syncSettled = now - rec.lastChangedAt >= POLICY.SLOWMODE.SYNC_GRACE_MS;
      if (syncSettled && currentSlowmode !== rec.lastSetByBot) {
        this._records.delete(channelId);
        return null;
      }

      const desired =
        targetTierObj.tier === 0 ? rec.original : Math.max(rec.original, targetTierObj.slowmode);

      if (desired === rec.lastSetByBot) {
        rec.belowTierSince = 0;
        return null;
      }

      const steppingDown = desired < rec.lastSetByBot;
      if (steppingDown) {
        if (!rec.belowTierSince) {
          rec.belowTierSince = now;
          return null;
        }
        if (now - rec.belowTierSince < POLICY.SLOWMODE.RECOVERY_HOLD_MS) return null;
      } else {
        rec.belowTierSince = 0;
      }

      if (rec.lastChangedAt > 0 && now - rec.lastChangedAt < POLICY.SLOWMODE.CHANGE_COOLDOWN_MS) {
        return null;
      }

      return {
        guildId,
        channelId,
        original: rec.original,
        desired,
        tier: targetTierObj.tier,
        isRestore: targetTierObj.tier === 0 && desired === rec.original,
      };
    }

    if (targetTierObj.tier === 0) return null;
    const desired = Math.max(currentSlowmode, targetTierObj.slowmode);
    if (desired === currentSlowmode) return null;

    return {
      guildId,
      channelId,
      original: currentSlowmode,
      desired,
      tier: targetTierObj.tier,
      isRestore: false,
    };
  }

  markApplied(guildId, channelId, original, appliedSlowmode, tier, now = Date.now()) {
    this._failBackoff.delete(channelId);
    if (tier === 0 && appliedSlowmode === original) {
      this._records.delete(channelId);
      return;
    }
    const existing = this._records.get(channelId);
    this._records.set(channelId, {
      guildId,
      channelId,
      original: existing ? existing.original : original,
      lastSetByBot: appliedSlowmode,
      tier,
      lastChangedAt: now,
      belowTierSince: 0,
    });
  }

  markFailed(channelId, now = Date.now()) {
    this._failBackoff.set(channelId, now + POLICY.SLOWMODE.FAIL_BACKOFF_MS);
  }

  getTrackedChannels() {
    return [...this._records.values()];
  }

  deleteByChannel(guildId, channelId) {
    this._records.delete(channelId);
    this._failBackoff.delete(channelId);
    this.windows.delete(guildId, `sm:${channelId}`);
  }

  deleteByGuild(guildId) {
    for (const [chId, rec] of this._records.entries()) {
      if (rec.guildId === guildId) {
        this._records.delete(chId);
        this._failBackoff.delete(chId);
      }
    }
    this.windows.deleteGuild(guildId);
  }

  sweep(now = Date.now()) {
    this.windows.sweep(now);
    for (const [chId, exp] of this._failBackoff.entries()) {
      if (exp <= now) this._failBackoff.delete(chId);
    }
  }
}

module.exports = { SlowmodeController, getTierForCount };
