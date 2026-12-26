/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('../primitives/boundedMap');
const { POLICY } = require('../policy');

function recoveryDedupeKey(job) {
  switch (job.kind) {
    case 'revertRolePerms':
      return `revertRolePerms:${job.roleId}`;
    case 'revertOverwrite':
      return `revertOverwrite:${job.channelId}:${job.targetId}`;
    case 'revertGuild':
      return 'revertGuild';
    case 'revertMemberRoles':
      return `revertMemberRoles:${job.memberId}`;
    case 'recreateChannel':
      return job.snap?.id ? `recreateChannel:${job.snap.id}` : null;
    case 'recreateAutoMod':
      return job.snap?.id ? `recreateAutoMod:${job.snap.id}` : null;
    default:
      return null;
  }
}

/**
 * Coordinates P0 (stop attacker) -> P1 (containment) -> P2 (gated recovery) -> P3 (cleanup).
 *
 * Recovery deduplication always preserves the EARLIEST pre-attack snapshot value so
 * rapid double-edits never revert back to an intermediate escalated state.
 */
class EnforcementCoordinator {
  constructor({ actions, posture, logger, antiNuke = null }) {
    this.actions = actions;
    this.posture = posture;
    this.logger = logger;
    this.antiNuke = antiNuke;

    this._inFlight = new Map();
    this._cooldowns = new BoundedMap(POLICY.LIMITS.COOLDOWNS, POLICY.ACTION_COOLDOWN_MS);
    this._recoveryQueues = new Map();
    this._channelRecreateHistory = new Map();
    this._guildBackoffUntil = new Map();
  }

  async _coalesce(key, cooldownMs, fn, now = Date.now()) {
    if ((this._cooldowns.peek(key, now) || 0) > now) return false;
    if (this._inFlight.has(key)) return this._inFlight.get(key);

    const promise = (async () => {
      try {
        const result = await fn();
        if (result) {
          this._cooldowns.set(key, Date.now() + cooldownMs, cooldownMs);
        }
        return result;
      } finally {
        this._inFlight.delete(key);
      }
    })();

    this._inFlight.set(key, promise);
    return promise;
  }

  async stopActor({ guild, userId, mode, code, memberHint = null }) {
    if (!guild || !userId || userId === guild.ownerId || userId === guild.client?.user?.id) {
      return false;
    }

    return this._coalesce(`${guild.id}:${userId}:${mode}`, POLICY.ACTION_COOLDOWN_MS, async () => {
      const member = memberHint || (await this.actions.fetchMember(guild, userId));

      if (mode === 'CONTAIN_BOT') {
        let stillDangerous = false;
        if (member) {
          await this.actions.stripBotIntegrationPerms(guild, member, code);
          const extra = await this.actions.stripDangerousRoles(guild, member, code);
          stillDangerous = extra.stillDangerous;
          if (!stillDangerous) return true;
        }
        if (member) {
          const kicked = await this.actions.kickTarget(guild, member, code);
          if (kicked) {
            this.antiNuke?.markKick(guild.id, userId);
            return true;
          }
        }
        const banned = await this.actions.banTarget(guild, userId, code);
        if (banned) this.antiNuke?.markBan(guild.id, userId);
        return banned;
      }

      let alreadyStripped = false;
      if (mode === 'QUARANTINE') {
        if (member) {
          alreadyStripped = true;
          const { stripped, stillDangerous } = await this.actions.stripDangerousRoles(guild, member, code);
          if (stripped && !stillDangerous) return true;
          if (!stillDangerous) return stripped;
          this.logger.warn(guild.id, 'QUARANTINE_ESCALATED', 'dangerous perms remain after strip; escalating', {
            userId,
            code,
          });
        }
      }

      const banned = await this.actions.banTarget(guild, userId, code);
      if (banned) {
        this.antiNuke?.markBan(guild.id, userId);
        return true;
      }
      if (member) {
        if (!alreadyStripped) await this.actions.stripDangerousRoles(guild, member, code);
        const kicked = await this.actions.kickTarget(guild, member, code);
        if (kicked) {
          this.antiNuke?.markKick(guild.id, userId);
          return true;
        }
      }
      return false;
    });
  }

  enqueueRecovery(guildId, job, now = Date.now()) {
    let queue = this._recoveryQueues.get(guildId);
    if (!queue) {
      queue = [];
      this._recoveryQueues.set(guildId, queue);
    }

    const dedupeKey = recoveryDedupeKey(job);
    if (dedupeKey) {
      const existing = queue.find((j) => j._dedupeKey === dedupeKey);
      if (existing) {
        // Keep earliest pre-attack state for reverts; only merge newly added keys/roles.
        if (job.kind === 'revertGuild' && job.revert) {
          existing.revert = { ...job.revert, ...existing.revert };
        } else if (job.kind === 'revertMemberRoles' && Array.isArray(job.roleIds)) {
          existing.roleIds = [...new Set([...(existing.roleIds || []), ...job.roleIds])];
        }
        return false;
      }
    }

    if (queue.length >= POLICY.LIMITS.RECOVERY_QUEUE_PER_GUILD) {
      this.logger.warn(guildId, 'RECOVERY_QUEUE_FULL', 'dropping oldest recovery job to preserve bounds');
      queue.shift();
    }
    queue.push({
      ...job,
      _dedupeKey: dedupeKey,
      enqueuedAt: now,
      eligibleAt: now + POLICY.RECOVERY.CALM_GRACE_MS,
      retries: 0,
    });
    return true;
  }

  isRecoveryEmpty(guildId) {
    const q = this._recoveryQueues.get(guildId);
    return !q || q.length === 0;
  }

  async _runRecoveryJob(guild, job) {
    switch (job.kind) {
      case 'recreateChannel':
        return this.actions.recreateChannelShell(guild, job.snap, job.code);
      case 'revertRolePerms':
        return this.actions.revertRolePermissions(guild, job.roleId, job.oldPerms, job.code);
      case 'revertOverwrite':
        return this.actions.revertChannelOverwrite(
          guild,
          job.channelId,
          job.targetId,
          job.oldAllow,
          job.oldDeny,
          job.type,
          job.code
        );
      case 'revertMemberRoles':
        return this.actions.removeMemberRoles(guild, job.memberId, job.roleIds, job.code);
      case 'revertGuild':
        return this.actions.revertGuildSettings(guild, job.revert, job.code);
      case 'recreateAutoMod':
        return this.actions.recreateAutoModRule(guild, job.snap, job.code);
      default:
        return { ok: true, retryAfterMs: 0 };
    }
  }

  async processRecoveryTick(guild, now = Date.now()) {
    if (!guild?.id) return 0;
    const queue = this._recoveryQueues.get(guild.id);
    if (!queue || queue.length === 0) return 0;

    if ((this._guildBackoffUntil.get(guild.id) || 0) > now) return 0;
    if (!this.posture.isDestructiveCalm(guild.id, POLICY.RECOVERY.CALM_GRACE_MS, now)) {
      return 0;
    }

    let chanHistory = this._channelRecreateHistory.get(guild.id);
    if (!chanHistory) {
      chanHistory = [];
      this._channelRecreateHistory.set(guild.id, chanHistory);
    }
    const minCutoff = now - 60_000;
    while (chanHistory.length > 0 && chanHistory[0] < minCutoff) chanHistory.shift();

    let chanDone = 0;
    let otherDone = 0;
    let executed = 0;
    const keep = [];

    // Prioritize category recreation (type === 4) before child channels so parentId exists.
    queue.sort((a, b) => {
      const aCat = a.kind === 'recreateChannel' && a.snap?.type === 4 ? 0 : 1;
      const bCat = b.kind === 'recreateChannel' && b.snap?.type === 4 ? 0 : 1;
      return aCat - bCat;
    });

    for (let i = 0; i < queue.length; i++) {
      const job = queue[i];
      if (job.eligibleAt > now) {
        keep.push(job);
        continue;
      }

      const isChan = job.kind === 'recreateChannel';
      if (
        isChan &&
        (chanDone >= POLICY.RECOVERY.MAX_CHANNELS_PER_TICK ||
          chanHistory.length >= POLICY.RECOVERY.MAX_CHANNELS_PER_MIN)
      ) {
        keep.push(job);
        continue;
      }
      if (!isChan && otherDone >= POLICY.RECOVERY.MAX_OTHER_PER_TICK) {
        keep.push(job);
        continue;
      }

      const res = await this._runRecoveryJob(guild, job);
      if (res.rateLimited) {
        this._guildBackoffUntil.set(guild.id, now + res.retryAfterMs);
        keep.push(job, ...queue.slice(i + 1));
        break;
      }
      if (res.ok) {
        if (isChan) {
          chanDone++;
          chanHistory.push(now);
        } else {
          otherDone++;
        }
        executed++;
      } else if (job.retries < POLICY.RECOVERY.MAX_RETRIES) {
        job.retries++;
        job.eligibleAt = now + POLICY.RECOVERY.RETRY_BACKOFF_MS;
        keep.push(job);
      } else {
        this.logger.warn(guild.id, 'RECOVERY_DROPPED', 'recovery job exhausted retries', {
          kind: job.kind,
          code: job.code,
          retries: job.retries,
        });
      }
    }

    if (keep.length === 0) this._recoveryQueues.delete(guild.id);
    else this._recoveryQueues.set(guild.id, keep);
    return executed;
  }

  deleteByGuild(guildId) {
    this._recoveryQueues.delete(guildId);
    this._channelRecreateHistory.delete(guildId);
    this._guildBackoffUntil.delete(guildId);
    this._cooldowns.deleteByPrefix(`${guildId}:`);
  }

  sweep(now = Date.now()) {
    this._cooldowns.sweep(now);
  }
}

module.exports = { EnforcementCoordinator };
