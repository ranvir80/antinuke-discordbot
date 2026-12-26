/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { ENUMS } = require('../policy');
const {
  diffRolePermissions,
  diffChannelOverwrites,
  diffGuildSettings,
  diffMemberRoles,
  diffAutoModRule,
} = require('../discord/diffInspector');

const AE = ENUMS.AuditLogEvent;

const AUDIT_TO_NUKE_CATEGORY = Object.freeze({
  [AE.MemberBanAdd]: 'memberBan',
  [AE.MemberKick]: 'memberKick',
  [AE.MemberPrune]: 'memberPrune',
  [AE.ChannelCreate]: 'channelCreate',
  [AE.RoleCreate]: 'roleCreate',
  [AE.WebhookCreate]: 'webhookCreate',
  [AE.WebhookDelete]: 'webhookDelete',
  [AE.ThreadDelete]: 'threadDelete',
  [AE.ChannelOverwriteDelete]: 'channelOverwriteDelete',
  [AE.InviteCreate]: 'inviteCreate',
  [AE.InviteDelete]: 'inviteDelete',
  [AE.GuildScheduledEventDelete]: 'scheduledEventDelete',
  [AE.MemberDisconnect]: 'memberDisconnect',
  [AE.MemberMove]: 'memberMove',
  [AE.EmojiDelete]: 'emojiDelete',
  [AE.StickerDelete]: 'stickerDelete',
});

const AUDIT_TO_CORRELATED_CATEGORY = Object.freeze({
  [AE.ChannelDelete]: 'channelDelete',
  [AE.RoleDelete]: 'roleDelete',
  [AE.RoleUpdate]: 'roleUpdate',
  [AE.ChannelOverwriteCreate]: 'channelOverwrite',
  [AE.ChannelOverwriteUpdate]: 'channelOverwrite',
  [AE.MemberRoleUpdate]: 'memberRoleUpdate',
  [AE.GuildUpdate]: 'guildUpdate',
  [AE.AutoModerationRuleDelete]: 'autoModDelete',
  [AE.AutoModerationRuleUpdate]: 'autoModUpdate',
  [AE.BotAdd]: 'botAdd',
});

const FALLBACK_AUDIT_TYPES = Object.freeze({
  channelDelete: [AE.ChannelDelete],
  roleDelete: [AE.RoleDelete],
  roleUpdate: [AE.RoleUpdate],
  channelOverwrite: [AE.ChannelOverwriteUpdate, AE.ChannelOverwriteCreate],
  memberRoleUpdate: [AE.MemberRoleUpdate],
  guildUpdate: [AE.GuildUpdate],
  autoModDelete: [AE.AutoModerationRuleDelete],
  autoModUpdate: [AE.AutoModerationRuleUpdate],
  botAdd: [AE.BotAdd],
});

function extractWebhookTypeFromChanges(changes) {
  if (!Array.isArray(changes)) return null;
  const typeChange = changes.find((c) => c.key === 'type');
  const val = typeChange?.new;
  return typeof val === 'number' ? val : null;
}

function parseOverwriteType(raw) {
  if (raw === 0 || raw === 1) return raw;
  if (raw === '0' || raw === 'role') return 0;
  if (raw === '1' || raw === 'member') return 1;
  return undefined;
}

/**
 * Creates the two-phase correlated event resolver.
 * Diff validation runs BEFORE claiming audit/recovery flags so an audit-first
 * event whose `changes` omit the escalating field (e.g. AutoMod keyword clearing)
 * never silently burns P0 enforcement before the state event arrives.
 */
function createCorrelatedHandler({
  correlator,
  snapshots,
  antiNuke,
  antiEscalation,
  coordinator,
  profileExecutor,
  applyNukeVerdict,
  logger,
}) {
  function claimFlags(guildId, category, targetId, now) {
    const shouldAudit = correlator.claimAudit(guildId, category, targetId, now);
    const shouldRecover = correlator.claimRecovery(guildId, category, targetId, now);
    return { shouldAudit, shouldRecover };
  }

  async function applyCircuitTargets(guild, targets) {
    if (!Array.isArray(targets) || targets.length === 0) return;
    await Promise.allSettled(
      targets.map((t) =>
        coordinator.stopActor({
          guild,
          userId: t.actorId,
          mode: t.mode === 'BAN' ? 'BAN' : 'QUARANTINE',
          code: t.mode === 'BAN' ? 'NUKE_GUILD_HEAT_BAN' : 'NUKE_GUILD_HEAT_QUARANTINE',
        })
      )
    );
  }

  async function resolveSlot(guild, category, targetId, slot, now = Date.now()) {
    if (!slot?.audit?.executorId) return;

    if (category === 'channelDelete') {
      const { shouldAudit, shouldRecover } = claimFlags(guild.id, category, targetId, now);
      if (!shouldAudit && !shouldRecover) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      if (shouldAudit) {
        const verdict = antiNuke.evaluate({ guildId: guild.id, category: 'channelDelete', profile, targetId, now });
        await applyNukeVerdict(guild, verdict);
      }
      if (shouldRecover && slot.state?.snap) {
        coordinator.enqueueRecovery(
          guild.id,
          { kind: 'recreateChannel', snap: slot.state.snap, code: 'RECOVERY_CHANNEL_SHELL' },
          now
        );
      }
      return;
    }

    if (category === 'roleDelete') {
      if (!correlator.claimAudit(guild.id, category, targetId, now)) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      const verdict = antiNuke.evaluate({ guildId: guild.id, category: 'roleDelete', profile, targetId, now });
      await applyNukeVerdict(guild, verdict);
      return;
    }

    if (category === 'roleUpdate') {
      const diff = diffRolePermissions(slot.state?.oldSnap, slot.state?.newSnap, slot.audit.changes);
      if (diff.classification !== 'escalation') return;
      const { shouldAudit, shouldRecover } = claimFlags(guild.id, category, targetId, now);
      if (!shouldAudit && !shouldRecover) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      if (shouldAudit) {
        const verdict = antiEscalation.evaluatePermEscalation({
          guildId: guild.id,
          profile,
          kind: 'ROLE_PERM_GRANT',
          critical: diff.critical,
          now,
        });
        await coordinator.stopActor({
          guild,
          userId: profile.id,
          mode: verdict.action === 'BAN' ? 'BAN' : 'QUARANTINE',
          code: verdict.code,
        });
        await applyCircuitTargets(guild, verdict.circuitTargets);
      }
      const canRecover = shouldRecover || (!slot.state && shouldAudit);
      if (canRecover && diff.oldPerms !== undefined) {
        coordinator.enqueueRecovery(
          guild.id,
          { kind: 'revertRolePerms', roleId: targetId, oldPerms: diff.oldPerms, code: 'ESC_ROLE_PERM_GRANT' },
          now
        );
      }
      correlator.completeIfDone(guild.id, category, targetId, now);
      return;
    }

    if (category === 'channelOverwrite') {
      // Support composite key `${channelId}:${owTargetId}` so concurrent edits to different
      // overwrites on the same channel never collide or cross-match.
      const sepIdx = String(targetId).indexOf(':');
      const channelId = sepIdx >= 0 ? String(targetId).slice(0, sepIdx) : targetId;
      const keyOwTargetId = sepIdx >= 0 ? String(targetId).slice(sepIdx + 1) : null;
      const owTargetId = keyOwTargetId || slot.audit.extra?.id || slot.audit.options?.id || null;
      const owType = parseOverwriteType(slot.audit.extra?.type ?? slot.audit.options?.type);
      const diff =
        slot.state?.diff || diffChannelOverwrites(null, null, slot.audit.changes, owTargetId);
      if (diff.classification !== 'escalation') return;
      const { shouldAudit, shouldRecover } = claimFlags(guild.id, category, targetId, now);
      if (!shouldAudit && !shouldRecover) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      if (shouldAudit) {
        const critical = diff.escalations.some((e) => e.critical);
        const verdict = antiEscalation.evaluatePermEscalation({
          guildId: guild.id,
          profile,
          kind: 'CHANNEL_OVERWRITE_GRANT',
          critical,
          now,
        });
        await coordinator.stopActor({
          guild,
          userId: profile.id,
          mode: verdict.action === 'BAN' ? 'BAN' : 'QUARANTINE',
          code: verdict.code,
        });
        await applyCircuitTargets(guild, verdict.circuitTargets);
      }
      const canRecover = shouldRecover || (!slot.state && shouldAudit);
      if (canRecover) {
        for (const esc of diff.escalations) {
          if (esc.targetId) {
            coordinator.enqueueRecovery(
              guild.id,
              {
                kind: 'revertOverwrite',
                channelId,
                targetId: esc.targetId,
                oldAllow: esc.oldAllow,
                oldDeny: esc.oldDeny ?? 0n,
                type: esc.type ?? owType,
                code: 'ESC_CHANNEL_OVERWRITE_GRANT',
              },
              now
            );
          }
        }
      }
      correlator.completeIfDone(guild.id, category, targetId, now);
      return;
    }

    if (category === 'memberRoleUpdate') {
      let diff = slot.state?.diff;
      if (!diff && Array.isArray(slot.audit.changes)) {
        const addChange = slot.audit.changes.find((c) => c.key === '$add' && Array.isArray(c.new));
        if (addChange) {
          diff = diffMemberRoles(
            [],
            addChange.new.map((r) => r.id).filter(Boolean),
            (rid) => guild.roles?.cache?.get(rid) || snapshots.getRole(guild.id, rid)
          );
        }
      }
      if (diff?.classification !== 'escalation') return;
      const { shouldAudit, shouldRecover } = claimFlags(guild.id, category, targetId, now);
      if (!shouldAudit && !shouldRecover) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      if (shouldAudit) {
        const verdict = antiEscalation.evaluatePermEscalation({
          guildId: guild.id,
          profile,
          kind: 'MEMBER_ROLE_ESCALATION',
          critical: diff.critical,
          now,
        });
        await coordinator.stopActor({
          guild,
          userId: profile.id,
          mode: verdict.action === 'BAN' ? 'BAN' : 'QUARANTINE',
          code: verdict.code,
        });
        await applyCircuitTargets(guild, verdict.circuitTargets);
      }
      if (shouldRecover || (!slot.state && shouldAudit)) {
        const roleIds = diff.addedDangerousRoles.filter((r) => !r.managed).map((r) => r.id);
        if (roleIds.length > 0 && targetId !== guild.ownerId) {
          coordinator.enqueueRecovery(
            guild.id,
            { kind: 'revertMemberRoles', memberId: targetId, roleIds, code: 'ESC_MEMBER_ROLE_ESCALATION' },
            now
          );
        }
      }
      correlator.completeIfDone(guild.id, category, targetId, now);
      return;
    }

    if (category === 'guildUpdate') {
      const diff = diffGuildSettings(slot.state?.oldSnap, slot.state?.newSnap, slot.audit.changes);
      if (diff.classification !== 'escalation') return;
      const { shouldAudit, shouldRecover } = claimFlags(guild.id, category, targetId, now);
      if (!shouldAudit && !shouldRecover) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      if (shouldAudit) {
        const verdict = antiEscalation.evaluateGuildHijack({ guildId: guild.id, profile, diff, now });
        await coordinator.stopActor({
          guild,
          userId: profile.id,
          mode: verdict.action === 'BAN' ? 'BAN' : 'QUARANTINE',
          code: verdict.code,
        });
        await applyCircuitTargets(guild, verdict.circuitTargets);
      }
      const canRecover = shouldRecover || (!slot.state && shouldAudit);
      if (canRecover && diff.revert && Object.keys(diff.revert).length > 0) {
        coordinator.enqueueRecovery(
          guild.id,
          { kind: 'revertGuild', revert: diff.revert, code: 'ESC_GUILD_UPDATE' },
          now
        );
      }
      correlator.completeIfDone(guild.id, category, targetId, now);
      return;
    }

    if (category === 'autoModDelete' || category === 'autoModUpdate') {
      const op = category === 'autoModDelete' ? 'delete' : 'update';
      if (op === 'update') {
        const diff =
          slot.state?.diff || diffAutoModRule(slot.state?.oldSnap, slot.state?.newSnap, slot.audit.changes);
        if (diff.classification !== 'escalation') return;
      }
      const { shouldAudit, shouldRecover } = claimFlags(guild.id, category, targetId, now);
      if (!shouldAudit && !shouldRecover) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      if (shouldAudit) {
        const verdict = antiEscalation.evaluateAutoModTamper({
          guildId: guild.id,
          profile,
          op,
          ruleSnap: slot.state?.ruleSnap || null,
          now,
        });
        if (verdict.action === 'BAN' || verdict.action === 'QUARANTINE') {
          await coordinator.stopActor({
            guild,
            userId: profile.id,
            mode: verdict.action === 'BAN' ? 'BAN' : 'QUARANTINE',
            code: verdict.code,
          });
          await applyCircuitTargets(guild, verdict.circuitTargets);
        }
      }
      if (shouldRecover && op === 'delete' && slot.state?.ruleSnap) {
        coordinator.enqueueRecovery(
          guild.id,
          { kind: 'recreateAutoMod', snap: slot.state.ruleSnap, code: 'ESC_AUTOMOD_DELETE' },
          now
        );
      }
      correlator.completeIfDone(guild.id, category, targetId, now);
      return;
    }

    if (category === 'channelUpdateReverse') {
      const kind = slot.state?.kind;
      if (kind !== 'massLockdownDeny' && kind !== 'massRename') return;
      if (!correlator.claimAudit(guild.id, category, targetId, now)) return;
      correlator.consumeState(guild.id, category, targetId, now);
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      const verdict = antiNuke.evaluate({ guildId: guild.id, category: kind, profile, targetId, now });
      await applyNukeVerdict(guild, verdict);
      return;
    }

    if (category === 'botAdd') {
      if (!correlator.claimAudit(guild.id, category, targetId, now)) return;
      const profile = await profileExecutor(guild, slot.audit.executorId);
      if (profile.isImmune) return;

      antiEscalation.recordBotAdder(guild.id, targetId, slot.audit.executorId, now);
      const botProfile = slot.state?.botProfile || (await profileExecutor(guild, targetId));
      const verdict = antiEscalation.evaluateBotAdd({ guildId: guild.id, botProfile, inviterProfile: profile, now });
      if (verdict.action === 'CONTAIN_BOT') {
        await coordinator.stopActor({
          guild,
          userId: verdict.botId,
          mode: 'CONTAIN_BOT',
          code: verdict.code,
          memberHint: slot.state?.member || null,
        });
        if (verdict.quarantineInviter && verdict.inviterId) {
          await coordinator.stopActor({
            guild,
            userId: verdict.inviterId,
            mode: verdict.banInviter ? 'BAN' : 'QUARANTINE',
            code: verdict.code,
          });
        }
        await applyCircuitTargets(guild, verdict.circuitTargets);
      } else if (verdict.action === 'PROBATION' || verdict.action === 'LOG') {
        logger.info(guild.id, verdict.code, 'bot join evaluated', {
          botId: targetId,
          inviterId: slot.audit.executorId,
          action: verdict.action,
        });
      }
    }
  }

  return { resolveSlot };
}

module.exports = {
  AUDIT_TO_NUKE_CATEGORY,
  AUDIT_TO_CORRELATED_CATEGORY,
  FALLBACK_AUDIT_TYPES,
  extractWebhookTypeFromChanges,
  createCorrelatedHandler,
};
