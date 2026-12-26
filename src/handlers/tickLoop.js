/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PermissionFlagsBits } = require('discord.js');
const { POLICY } = require('../policy');
const { POSTURES } = require('../engines/posture');
const { FALLBACK_AUDIT_TYPES } = require('./correlatedEvents');

/**
 * Creates the periodic 5s maintenance & recovery controller tick.
 * Kept separate from bot.js so event wiring and tick logic stay focused and testable.
 */
function createTickLoop({
  client,
  correlator,
  lastAuditFallback,
  actions,
  posture,
  riskHeat,
  antiNuke,
  antiEscalation,
  antiRaid,
  antiSpam,
  slowmode,
  coordinator,
  webhooks,
  profiler,
  resolveSlot,
  logger,
}) {
  return async function runTick() {
    const now = Date.now();

    // 1. Per-(guild, category) cooldown-aware REST audit fallback.
    for (const slot of correlator.listNeedingFallback(now)) {
      const guild = client.guilds.cache.get(slot.guildId);
      const types = FALLBACK_AUDIT_TYPES[slot.category];
      if (!guild || !types) continue;

      const cdKey = `${guild.id}:${slot.category}`;
      if ((lastAuditFallback.peek(cdKey, now) || 0) > now) continue;

      correlator.markFallbackRequested(slot);
      lastAuditFallback.set(cdKey, now + POLICY.AUDIT_FETCH_COOLDOWN_MS, POLICY.AUDIT_FETCH_COOLDOWN_MS, now);

      const expectedChannelId =
        slot.category === 'channelOverwrite' ? String(slot.targetId).split(':')[0] : slot.targetId;
      for (const actionType of types) {
        const entries = await actions.fetchAuditLogEntries(guild, actionType, 10);
        const match = entries.find(
          (e) => e.targetId === expectedChannelId && now - (e.createdTimestamp ?? 0) <= POLICY.AUDIT_STALE_MS
        );
        if (match?.executorId) {
          const { slot: updated } = correlator.attachAudit(
            guild.id,
            slot.category,
            slot.targetId,
            { executorId: match.executorId, changes: match.changes, extra: match.extra, options: match.options },
            now
          );
          await resolveSlot(guild, slot.category, slot.targetId, updated, now);
          break;
        }
      }
    }

    // 2. Per-guild posture transitions, bot-owned incident-lock lift, and gated P2 recovery.
    for (const guild of client.guilds.cache.values()) {
      const transition = posture.tick(guild.id, {
        recoveryQueueEmpty: coordinator.isRecoveryEmpty(guild.id),
        now,
      });
      if (transition) {
        logger.info(guild.id, 'POSTURE_CHANGE', `${transition.prev} -> ${transition.next}`);
      }
      if (posture.get(guild.id, now) === POSTURES.RECOVERY && antiRaid.getIncidentLockState(guild.id)) {
        const current = await actions.fetchCurrentIncidents(guild, { forceRefresh: true });
        const liftPayload = antiRaid.planIncidentLift(guild.id, current);
        if (liftPayload && (await actions.setIncidentActions(guild, liftPayload, 'RAID_INCIDENT_LIFT'))) {
          antiRaid.clearIncidentLock(guild.id);
        }
      }
      await coordinator.processRecoveryTick(guild, now);
    }

    // 3. Smooth slowmode decay & restore even in completely quiet channels.
    for (const rec of slowmode.getTrackedChannels()) {
      const guild = client.guilds.cache.get(rec.guildId);
      const channel = guild?.channels?.cache?.get(rec.channelId);
      if (!channel) {
        slowmode.deleteByChannel(rec.guildId, rec.channelId);
        continue;
      }
      const raidFloor = antiRaid.isRaidActive(rec.guildId, now) ? POLICY.SLOWMODE.RAID_FLOOR_TIER : 0;
      const decision = slowmode.evaluateChannel({
        guildId: rec.guildId,
        channelId: rec.channelId,
        currentSlowmode: channel.rateLimitPerUser ?? 0,
        raidFloorTier: raidFloor,
        now,
      });
      if (decision) {
        const code = decision.isRestore ? 'AUTO_SLOWMODE_RESTORE' : 'AUTO_SLOWMODE_STEP';
        if (await actions.setChannelSlowmode(channel, decision.desired, code)) {
          slowmode.markApplied(rec.guildId, rec.channelId, decision.original, decision.desired, decision.tier, now);
        } else {
          slowmode.markFailed(rec.channelId, now);
        }
      }
    }

    // 4. Expire thread & parent external-app locks only AFTER REST unlock succeeds.
    for (const lock of antiSpam.listExpiredExtAppLocks(now)) {
      const guild = client.guilds.cache.get(lock.guildId);
      const ch = guild?.channels?.cache?.get(lock.channelId);
      if (!ch) {
        antiSpam.clearExtAppLock(lock.channelId);
        continue;
      }
      if (lock.kind === 'thread') {
        if (await actions.lockThread(ch, false, 'EXT_APP_THREAD_UNLOCK')) {
          antiSpam.clearExtAppLock(lock.channelId);
        }
      } else {
        const existingOw = ch.permissionOverwrites?.cache?.get(guild.id);
        const stillDenied = Boolean(existingOw?.deny?.has(PermissionFlagsBits.UseExternalApps));
        if (!stillDenied) {
          antiSpam.clearExtAppLock(lock.channelId);
        } else if (await actions.setExtAppOverwrite(ch, lock.priorState, 'EXT_APP_PARENT_UNLOCK')) {
          antiSpam.clearExtAppLock(lock.channelId);
        }
      }
    }

    // 5. Sweep all bounded caches & idle windows.
    correlator.sweep(now);
    webhooks.sweep(now);
    profiler.sweep(now);
    antiNuke.sweep(now);
    antiEscalation.sweep(now);
    riskHeat.sweep(now);
    antiRaid.sweep(now);
    antiSpam.sweep(now);
    slowmode.sweep(now);
    coordinator.sweep(now);
    lastAuditFallback.sweep(now);
  };
}

module.exports = { createTickLoop };
