/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PermissionFlagsBits } = require('discord.js');
const { ENUMS, POLICY } = require('../policy');
const { POSTURES } = require('../engines/posture');
const { supportsSlowmode } = require('../enforce/actions');

/**
 * Handles messageCreate and messageUpdate across external apps, webhooks,
 * bots, and humans with surgical containment and adaptive slowmode step-up.
 */
function createMessagePipeline({
  getSelfId,
  actions,
  webhooks,
  profiler,
  posture,
  antiEscalation,
  antiRaid,
  antiSpam,
  slowmode,
  coordinator,
  logger,
}) {
  return async function processMessageEvent(rawMsg, isEdit) {
    if (!rawMsg?.guildId) return;
    let msg = rawMsg;
    if (msg.partial) {
      const fetched = await actions.exec(msg.guildId, 'fetchPartialMsg', () => msg.fetch());
      if (!fetched.ok) return;
      msg = fetched.value;
    }
    const selfId = getSelfId();
    if (!msg?.guild || !msg.author || msg.system || msg.author.id === selfId) return;

    const now = Date.now();
    const guild = msg.guild;
    const channelId = msg.channelId;

    if (!isEdit && supportsSlowmode(msg.channel)) {
      slowmode.recordMessage(guild.id, channelId, now);
    }

    // 1. User-Installed External App check ("1" only, no "0").
    const owners = msg.interactionMetadata?.authorizingIntegrationOwners;
    if (owners) {
      const hasUserInstall = Boolean(owners[ENUMS.IntegrationType.UserInstall]);
      const hasGuildInstall = Boolean(owners[ENUMS.IntegrationType.GuildInstall]);
      if (hasUserInstall && !hasGuildInstall) {
        const invokerId = msg.interactionMetadata.user?.id;
        if (!invokerId) return;
        const invokerMember = await actions.fetchMember(guild, invokerId);
        const invokerProfile = profiler.profileUserOrMember({
          guild,
          member: invokerMember,
          userId: invokerId,
          selfId,
          now,
        });
        const isThread = Boolean(msg.channel?.isThread?.());
        const verdict = antiSpam.evaluateExternalAppMessage({
          guildId: guild.id,
          channelId,
          parentChannelId: isThread ? msg.channel.parentId : channelId,
          isThread,
          msg,
          invokerProfile,
          isEdit,
          now,
        });
        if (verdict.action === 'EXT_APP_CONTAIN') {
          await actions.bulkDeleteMessages(msg.channel, verdict.deleteMessageIds, verdict.code);
          if (invokerMember) await actions.timeoutTarget(guild, invokerMember, verdict.durationMs, verdict.code);
          if (verdict.lockThread && isThread) {
            if (!antiSpam.isExtAppLocked(msg.channel.id)) {
              if (await actions.lockThread(msg.channel, true, 'EXT_APP_THREAD_LOCK')) {
                antiSpam.recordExtAppLock(guild.id, msg.channel.id, 'thread', null, now);
              }
            }
          }
          // Independent check (not else-if) so hitting parent threshold from one thread still locks parent.
          if (verdict.lockParent) {
            const targetChan = isThread ? msg.channel.parent : msg.channel;
            if (targetChan?.permissionOverwrites && !antiSpam.isExtAppLocked(targetChan.id)) {
              const existingOw = targetChan.permissionOverwrites.cache?.get(guild.id);
              const priorState = existingOw?.allow?.has(PermissionFlagsBits.UseExternalApps)
                ? true
                : existingOw?.deny?.has(PermissionFlagsBits.UseExternalApps)
                  ? false
                  : null;
              if (await actions.setExtAppOverwrite(targetChan, false, 'EXT_APP_PARENT_CIRCUIT')) {
                antiSpam.recordExtAppLock(guild.id, targetChan.id, 'parent', priorState, now);
              }
            }
          }
        }
        return;
      }
    }

    // 2. Webhook check (coalesced API resolution; never trusts spoofed username).
    if (msg.webhookId) {
      const whMeta = await webhooks.resolve(guild, msg.webhookId, now);
      const whProfile = profiler.profileWebhook({ guild, webhookMeta: whMeta, now });
      const verdict = antiSpam.evaluateWebhookMessage({ guildId: guild.id, channelId, msg, whProfile, isEdit, now });
      if (verdict.action === 'DELETE_WH_BURST' || verdict.action === 'KILL_WEBHOOK') {
        await actions.bulkDeleteMessages(msg.channel, verdict.deleteMessageIds, verdict.code);
        if (verdict.alertOwner) {
          logger.error(guild.id, verdict.code, 'anomalous webhook flood detected (owner/follower protected)', {
            webhookId: verdict.webhookId,
            channelId,
          });
        }
        if (verdict.deleteWebhook) {
          if (await actions.deleteWebhook(guild, verdict.webhookId, verdict.code)) {
            webhooks.delete(verdict.webhookId);
          }
          if (verdict.ownerId && !profiler.isImmune(guild, verdict.ownerId, selfId)) {
            profiler.setProbation(guild.id, verdict.ownerId, 'rogue_webhook_spam', POLICY.TTLS.PROBATION_LONG_MS, now);
            posture.markHostile(guild.id, POSTURES.HEIGHTENED, 'ROGUE_WEBHOOK_OWNER', { now });
          }
        }
      }
      return;
    }

    // 3. Human & Guild-Installed Bot check.
    const profile = profiler.profileUserOrMember({
      guild,
      member: msg.member,
      user: msg.author,
      selfId,
      now,
    });
    const verdict = antiSpam.evaluateMessage({ guildId: guild.id, channelId, msg, profile, isEdit, now });

    if (verdict.action === 'TIMEOUT_AND_DELETE') {
      await actions.bulkDeleteMessages(msg.channel, verdict.deleteMessageIds, verdict.code);
      const target = msg.member || (await actions.fetchMember(guild, profile.id));
      if (target) await actions.timeoutTarget(guild, target, verdict.durationMs, verdict.code);
    } else if (verdict.action === 'BAN_BOT') {
      await actions.bulkDeleteMessages(msg.channel, verdict.deleteMessageIds, verdict.code);
      await coordinator.stopActor({
        guild,
        userId: profile.id,
        mode: 'BAN',
        code: verdict.code,
        memberHint: msg.member,
      });
      const adderId = antiEscalation.getBotAdder(guild.id, profile.id, now);
      if (adderId && !profiler.isImmune(guild, adderId, selfId)) {
        profiler.setProbation(guild.id, adderId, 'spamming_bot_added', POLICY.TTLS.PROBATION_LONG_MS, now);
      }
    }

    if (!isEdit && supportsSlowmode(msg.channel)) {
      const raidFloor = antiRaid.isRaidActive(guild.id, now) ? POLICY.SLOWMODE.RAID_FLOOR_TIER : 0;
      const currentSlowmode = msg.channel.rateLimitPerUser ?? 0;
      const decision = slowmode.evaluateChannel({
        guildId: guild.id,
        channelId,
        currentSlowmode,
        raidFloorTier: raidFloor,
        now,
      });
      if (decision && !decision.isRestore) {
        if (await actions.setChannelSlowmode(msg.channel, decision.desired, 'AUTO_SLOWMODE_UP')) {
          slowmode.markApplied(guild.id, channelId, decision.original, decision.desired, decision.tier, now);
        } else {
          slowmode.markFailed(channelId, now);
        }
      }
    }
  };
}

module.exports = { createMessagePipeline };
