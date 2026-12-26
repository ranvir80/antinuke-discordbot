/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PerGuildBoundedMap } = require('../primitives/guildPartitionedMap');
const { POLICY } = require('../policy');

const MUTABLE_CATEGORIES = new Set([
  'roleUpdate',
  'channelOverwrite',
  'memberRoleUpdate',
  'guildUpdate',
  'autoModUpdate',
]);

/**
 * Guild-partitioned bidirectional correlator between state events and audit logs.
 *
 * - Partitioned per guild so floods in Guild A never evict Guild B's slots.
 * - Mutable categories (roleUpdate, channelOverwrite, memberRoleUpdate, guildUpdate,
 *   autoModUpdate) are automatically cleared once both state and audit have been
 *   processed so a repeat escalation inside 6s always opens a fresh slot!
 */
class PendingIncidentCorrelator {
  constructor({
    windowMs = POLICY.CORRELATOR_WINDOW_MS,
    fallbackMs = POLICY.CORRELATOR_AUDIT_FALLBACK_MS,
    maxGuilds = POLICY.LIMITS.MAX_GUILDS,
    maxPerGuild = POLICY.LIMITS.CORRELATOR_PER_GUILD,
  } = {}) {
    this.windowMs = windowMs;
    this.fallbackMs = fallbackMs;
    this._slots = new PerGuildBoundedMap({
      maxGuilds,
      maxPerGuild,
      defaultTtlMs: windowMs * 2,
    });
  }

  _key(category, targetId) {
    return `${category}:${targetId || 'guild'}`;
  }

  _ensureSlot(guildId, category, targetId, now) {
    const key = this._key(category, targetId);
    let slot = this._slots.get(guildId, key, now);
    if (!slot) {
      slot = {
        key,
        guildId,
        category,
        targetId: targetId || 'guild',
        state: null,
        audit: null,
        openedAt: now,
        fallbackRequested: false,
        auditHandled: false,
        recoveryHandled: false,
        resolved: false,
      };
    }
    return slot;
  }

  attachState(guildId, category, targetId, statePayload, now = Date.now()) {
    const slot = this._ensureSlot(guildId, category, targetId, now);
    slot.state = statePayload;
    slot.resolved = Boolean(slot.state && slot.audit);
    this._slots.set(guildId, slot.key, slot, this.windowMs * 2, now);
    return { slot, isComplete: slot.resolved };
  }

  attachAudit(guildId, category, targetId, auditPayload, now = Date.now()) {
    const slot = this._ensureSlot(guildId, category, targetId, now);
    slot.audit = auditPayload;
    slot.resolved = Boolean(slot.state && slot.audit);
    this._slots.set(guildId, slot.key, slot, this.windowMs * 2, now);
    return { slot, isComplete: slot.resolved };
  }

  claimAudit(guildId, category, targetId, now = Date.now()) {
    const slot = this._slots.peek(guildId, this._key(category, targetId), now);
    if (!slot || !slot.audit || slot.auditHandled) return false;
    slot.auditHandled = true;
    return true;
  }

  claimRecovery(guildId, category, targetId, now = Date.now()) {
    const slot = this._slots.peek(guildId, this._key(category, targetId), now);
    if (!slot || !slot.audit || !slot.state || slot.recoveryHandled) return false;
    slot.recoveryHandled = true;
    return true;
  }

  /**
   * Releases mutable category slots once both phases completed so a second
   * escalation on the same entity within 6s is never dropped.
   */
  completeIfDone(guildId, category, targetId, now = Date.now()) {
    if (!MUTABLE_CATEGORIES.has(category)) return false;
    const key = this._key(category, targetId);
    const slot = this._slots.peek(guildId, key, now);
    if (slot && slot.auditHandled && slot.recoveryHandled) {
      this._slots.delete(guildId, key);
      return true;
    }
    return false;
  }

  listNeedingFallback(now = Date.now()) {
    const out = [];
    for (const [, , slot] of this._slots.allEntries(now)) {
      if (
        slot.state &&
        !slot.audit &&
        !slot.auditHandled &&
        !slot.fallbackRequested &&
        now - slot.openedAt >= this.fallbackMs
      ) {
        out.push(slot);
      }
    }
    return out;
  }

  consumeState(guildId, category, targetId, now = Date.now()) {
    const key = this._key(category, targetId);
    const slot = this._slots.peek(guildId, key, now);
    if (!slot) return null;
    this._slots.delete(guildId, key);
    return slot.state || null;
  }

  markFallbackRequested(slot) {
    if (slot) slot.fallbackRequested = true;
  }

  deleteByGuild(guildId) {
    this._slots.deleteGuild(guildId);
  }

  sweep(now = Date.now()) {
    return this._slots.sweep(now);
  }

  get size() {
    return this._slots.size;
  }
}

module.exports = { PendingIncidentCorrelator, MUTABLE_CATEGORIES };
