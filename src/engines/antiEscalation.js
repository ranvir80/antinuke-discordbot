/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PerGuildSlidingWindow } = require('../primitives/slidingWindow');
const { BoundedMap } = require('../primitives/boundedMap');
const { POLICY } = require('../policy');
const { POSTURES } = require('./posture');

/**
 * Engine 2: Guards privilege escalation vectors before a nuke starts:
 *   - RoleUpdate dangerous perm grants
 *   - ChannelOverwrite dangerous allow grants
 *   - MemberRoleUpdate dangerous role assignments
 *   - BotAdd (including pre-granted Administrator on join)
 *   - AutoMod rule deletion/disabling
 *   - GuildUpdate security downgrades / vanity hijacks
 */
const ESCALATION_HEAT_CATEGORY = Object.freeze({
  ROLE_PERM_GRANT: 'rolePermGrant',
  CHANNEL_OVERWRITE_GRANT: 'overwriteGrant',
  MEMBER_ROLE_ESCALATION: 'memberRoleEscalation',
});

class AntiEscalationEngine {
  constructor({ posture, profiler, riskHeat = null }) {
    this.posture = posture;
    this.profiler = profiler;
    this.riskHeat = riskHeat;
    this.windows = new PerGuildSlidingWindow({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxKeysPerGuild: 300,
      maxEventsPerKey: 64,
      idleTtlMs: POLICY.TTLS.WINDOW_IDLE_MS,
    });
    this._botAdders = new BoundedMap(POLICY.LIMITS.BOT_ADDER_CACHE, POLICY.TTLS.BOT_ADDER_MS);
    this._seenBotJoins = new BoundedMap(POLICY.LIMITS.BOT_ADDER_CACHE, POLICY.ESCALATION.BOT_ADD_BURST_WINDOW_MS * 2);
  }

  recordBotAdder(guildId, botId, adderId, now = Date.now()) {
    if (!guildId || !botId || !adderId) return;
    this._botAdders.set(`${guildId}:${botId}`, { adderId, at: now }, POLICY.TTLS.BOT_ADDER_MS, now);
  }

  getBotAdder(guildId, botId, now = Date.now()) {
    return this._botAdders.get(`${guildId}:${botId}`, now)?.adderId || null;
  }

  evaluatePermEscalation({ guildId, profile, kind, critical = false, now = Date.now() }) {
    if (!profile || profile.isImmune) return { action: 'ALLOW', code: 'IMMUNE' };

    const count = this.windows.record(guildId, `esc:${profile.id}`, now, POLICY.ESCALATION.PERM_ESCALATION_WINDOW_MS).length;
    this.profiler.setProbation(guildId, profile.id, `esc:${kind}`, POLICY.TTLS.PROBATION_LONG_MS, now);
    this.posture.markHostile(guildId, critical ? POSTURES.LOCKDOWN : POSTURES.HEIGHTENED, `ESC_${kind}`, {
      destructive: critical,
      now,
    });

    const heatCategory = ESCALATION_HEAT_CATEGORY[kind] || 'rolePermGrant';
    const heat = this.riskHeat
      ? this.riskHeat.recordNukeEvent({ guildId, actorId: profile.id, category: heatCategory, now })
      : { actorHeat: 0, guildHeat: 0, actorAction: 'ALLOW', guildLevel: 'ALLOW', contributors: [] };

    if (heat.guildLevel === 'LOCKDOWN_QUARANTINE' || heat.guildLevel === 'LOCKDOWN_BAN') {
      this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_GUILD_HEAT_LOCKDOWN', {
        destructive: true,
        now,
      });
    }

    const shouldBan =
      count >= POLICY.ESCALATION.PERM_ESCALATION_BAN_COUNT ||
      (critical && profile.onProbation) ||
      heat.actorAction === 'BAN';

    return {
      action: shouldBan ? 'BAN' : 'QUARANTINE',
      priority: 'P0',
      code: shouldBan ? `ESC_BAN_${kind}` : `ESC_QUARANTINE_${kind}`,
      executorId: profile.id,
      count,
      actorHeat: heat.actorHeat,
      guildHeat: heat.guildHeat,
      circuitTargets: heat.contributors.length > 0 ? heat.contributors : null,
    };
  }

  evaluateGuildHijack({ guildId, profile, diff, now = Date.now() }) {
    if (!diff || diff.classification !== 'escalation') {
      return { action: 'ALLOW', code: 'GUILD_COSMETIC' };
    }
    if (!profile || profile.isImmune) return { action: 'ALLOW', code: 'IMMUNE' };

    const count = this.windows.record(guildId, `ghijack:${profile.id}`, now, POLICY.ESCALATION.GUILD_HIJACK_WINDOW_MS).length;
    this.profiler.setProbation(guildId, profile.id, 'guild_hijack', POLICY.TTLS.PROBATION_LONG_MS, now);
    this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'ESC_GUILD_UPDATE', { destructive: false, now });

    const heat = this.riskHeat
      ? this.riskHeat.recordNukeEvent({ guildId, actorId: profile.id, category: 'guildDowngrade', now })
      : { actorHeat: 0, guildHeat: 0, actorAction: 'ALLOW', guildLevel: 'ALLOW', contributors: [] };

    if (heat.guildLevel === 'LOCKDOWN_QUARANTINE' || heat.guildLevel === 'LOCKDOWN_BAN') {
      this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_GUILD_HEAT_LOCKDOWN', {
        destructive: true,
        now,
      });
    }

    const isVanity = diff.changes.includes('vanity_url_code');
    const action =
      count >= POLICY.ESCALATION.GUILD_HIJACK_BAN_COUNT || isVanity || heat.actorAction === 'BAN'
        ? 'BAN'
        : 'QUARANTINE';
    return {
      action,
      priority: 'P0',
      code: isVanity ? 'ESC_VANITY_HIJACK' : 'ESC_GUILD_DOWNGRADE',
      executorId: profile.id,
      changes: diff.changes,
      revert: diff.revert,
      count,
      actorHeat: heat.actorHeat,
      guildHeat: heat.guildHeat,
      circuitTargets: heat.contributors.length > 0 ? heat.contributors : null,
    };
  }

  evaluateAutoModTamper({ guildId, profile, op, ruleSnap = null, now = Date.now() }) {
    if (!profile || profile.isImmune) return { action: 'ALLOW', code: 'IMMUNE' };
    if (profile.hasAutoModBadge && op === 'update') {
      return { action: 'LOG', code: 'AUTOMOD_BADGED_APP_UPDATE' };
    }

    const count = this.windows.record(guildId, `automod:${profile.id}`, now, POLICY.ESCALATION.AUTOMOD_WINDOW_MS).length;
    this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'ESC_AUTOMOD_TAMPER', { now });
    this.profiler.setProbation(guildId, profile.id, 'automod_tamper', POLICY.TTLS.PROBATION_LONG_MS, now);

    const heat = this.riskHeat
      ? this.riskHeat.recordNukeEvent({ guildId, actorId: profile.id, category: 'autoModTamper', now })
      : { actorHeat: 0, guildHeat: 0, actorAction: 'ALLOW', guildLevel: 'ALLOW', contributors: [] };

    if (heat.guildLevel === 'LOCKDOWN_QUARANTINE' || heat.guildLevel === 'LOCKDOWN_BAN') {
      this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_GUILD_HEAT_LOCKDOWN', {
        destructive: true,
        now,
      });
    }

    const shouldBan = heat.actorAction === 'BAN';
    const shouldQuarantine =
      shouldBan ||
      count >= POLICY.ESCALATION.AUTOMOD_DELETE_QUARANTINE_COUNT ||
      heat.actorAction === 'QUARANTINE';

    return {
      action: shouldBan ? 'BAN' : shouldQuarantine ? 'QUARANTINE' : 'REVERT',
      priority: shouldQuarantine ? 'P0' : 'P2',
      code: op === 'delete' ? 'ESC_AUTOMOD_DELETE' : 'ESC_AUTOMOD_DISABLE',
      executorId: profile.id,
      ruleSnap,
      count,
      actorHeat: heat.actorHeat,
      guildHeat: heat.guildHeat,
      circuitTargets: heat.contributors.length > 0 ? heat.contributors : null,
    };
  }

  /**
   * Evaluates a bot join immediately (on guildMemberAdd) and again once BotAdd
   * audit attribution arrives.
   *
   * Deduplicates burst counting per botId so guildMemberAdd + AE.BotAdd for the
   * same bot count as 1 (never 2). Defers burst containment until inviter is
   * attributed so owner multi-bot invites are never killed before AE.BotAdd lands.
   */
  evaluateBotAdd({ guildId, botProfile, inviterProfile = null, canReadAudit = true, now = Date.now() }) {
    if (!botProfile) return { action: 'ALLOW', code: 'NO_BOT' };
    if (botProfile.isTrustedBot) {
      return { action: 'LOG', code: 'BOT_TRUSTED_JOIN' };
    }

    const seenKey = `${guildId}:${botProfile.id}`;
    let burstCount;
    if (!this._seenBotJoins.has(seenKey, now)) {
      this._seenBotJoins.set(seenKey, now, POLICY.ESCALATION.BOT_ADD_BURST_WINDOW_MS * 2, now);
      burstCount = this.windows.record(
        guildId,
        'botadd_g:',
        now,
        POLICY.ESCALATION.BOT_ADD_BURST_WINDOW_MS
      ).length;
    } else {
      burstCount = this.windows.count(guildId, 'botadd_g:', POLICY.ESCALATION.BOT_ADD_BURST_WINDOW_MS, now);
    }

    const isBurst = burstCount >= POLICY.ESCALATION.BOT_ADD_BURST_COUNT;
    const isFresh = botProfile.accountAgeMs < POLICY.ESCALATION.FRESH_BOT_AGE_MS;
    const hasRiskyPerms = botProfile.hasDangerousPerms;

    if (inviterProfile?.id) {
      this.recordBotAdder(guildId, botProfile.id, inviterProfile.id, now);
    }

    if (inviterProfile?.isOwner) {
      return { action: 'LOG', code: 'BOT_OWNER_ADDED', isFresh, hasRiskyPerms };
    }

    // If ViewAuditLog is missing, do not wait forever during an active bot-add burst.
    if (!inviterProfile) {
      if (isBurst && !canReadAudit) {
        this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'ESC_BOT_ADD_BURST_NO_AUDIT', { now });
        this.profiler.setProbation(guildId, botProfile.id, 'bot_add_burst', POLICY.TTLS.PROBATION_LONG_MS, now);
        return {
          action: 'CONTAIN_BOT',
          priority: 'P0',
          code: 'ESC_BOT_ADD_BURST_NO_AUDIT',
          botId: botProfile.id,
          inviterId: null,
          quarantineInviter: false,
          banInviter: false,
          circuitTargets: null,
        };
      }
      if (isFresh && hasRiskyPerms && !botProfile.isVerifiedBot) {
        this.profiler.setProbation(guildId, botProfile.id, 'fresh_admin_bot', POLICY.TTLS.PROBATION_LONG_MS, now);
      }
      return {
        action: 'AWAIT_ATTRIBUTION',
        code: isBurst ? 'ESC_BOT_ADD_BURST_PENDING' : 'ESC_BOT_ADD_PENDING',
        botId: botProfile.id,
        isBurst,
        isFresh,
        hasRiskyPerms,
      };
    }

    if (isBurst || (inviterProfile.onProbation && hasRiskyPerms)) {
      this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'ESC_BOT_ADD_BURST', { now });
      this.profiler.setProbation(guildId, botProfile.id, 'bot_add_burst', POLICY.TTLS.PROBATION_LONG_MS, now);
      if (!inviterProfile.isImmune) {
        this.profiler.setProbation(guildId, inviterProfile.id, 'bot_add_burst', POLICY.TTLS.PROBATION_LONG_MS, now);
      }
      const heat = this.riskHeat && !inviterProfile.isImmune
        ? this.riskHeat.recordNukeEvent({ guildId, actorId: inviterProfile.id, category: 'botAddBurst', now })
        : { actorHeat: 0, guildHeat: 0, actorAction: 'ALLOW', guildLevel: 'ALLOW', contributors: [] };
      if (heat.guildLevel === 'LOCKDOWN_QUARANTINE' || heat.guildLevel === 'LOCKDOWN_BAN') {
        this.posture.markHostile(guildId, POSTURES.LOCKDOWN, 'NUKE_GUILD_HEAT_LOCKDOWN', {
          destructive: true,
          now,
        });
      }
      return {
        action: 'CONTAIN_BOT',
        priority: 'P0',
        code: isBurst ? 'ESC_BOT_ADD_BURST' : 'ESC_PROBATION_BOT_ADD',
        botId: botProfile.id,
        inviterId: inviterProfile.id,
        quarantineInviter: !inviterProfile.isImmune,
        banInviter: !inviterProfile.isImmune && heat.actorAction === 'BAN',
        actorHeat: heat.actorHeat,
        guildHeat: heat.guildHeat,
        circuitTargets: heat.contributors.length > 0 ? heat.contributors : null,
      };
    }

    // Fresh unverified bot with dangerous perms: watch tightly.
    if (isFresh && hasRiskyPerms && !botProfile.isVerifiedBot) {
      this.profiler.setProbation(guildId, botProfile.id, 'fresh_admin_bot', POLICY.TTLS.PROBATION_LONG_MS, now);
      this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'ESC_FRESH_ADMIN_BOT', { now });
      return {
        action: 'PROBATION',
        code: 'ESC_FRESH_UNVERIFIED_ADMIN_BOT',
        botId: botProfile.id,
        inviterId: inviterProfile.id,
      };
    }

    return { action: 'LOG', code: 'BOT_NORMAL_JOIN', isFresh, hasRiskyPerms };
  }

  deleteByGuild(guildId) {
    this.windows.deleteGuild(guildId);
    this._botAdders.deleteByPrefix(`${guildId}:`);
    this._seenBotJoins.deleteByPrefix(`${guildId}:`);
  }

  sweep(now = Date.now()) {
    this.windows.sweep(now);
    this._botAdders.sweep(now);
    this._seenBotJoins.sweep(now);
  }
}

module.exports = { AntiEscalationEngine };
