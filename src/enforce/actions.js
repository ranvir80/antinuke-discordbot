/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { Routes, ChannelType } = require('discord.js');
const { DANGEROUS_PERMS, POLICY } = require('../policy');

const IGNORED_REST_CODES = new Set([
  10003, // Unknown Channel
  10004, // Unknown Guild
  10007, // Unknown Member
  10008, // Unknown Message
  10011, // Unknown Role
  10015, // Unknown Webhook
  50001, // Missing Access
  50013, // Missing Permissions
  50035, // Invalid Form Body
]);

function formatReason(code) {
  return `[antinuke | ranvirpardeshi.vercel.app] ${code}`.slice(0, POLICY.LIMITS.AUDIT_REASON_MAX_LEN);
}

function supportsSlowmode(channel) {
  return Boolean(
    channel &&
      typeof channel.setRateLimitPerUser === 'function' &&
      (channel.type === ChannelType.GuildText ||
        channel.type === ChannelType.GuildAnnouncement ||
        channel.isThread?.())
  );
}

function resolveTopPosition(caps, guild) {
  return caps?.topPosition ?? guild?.members?.me?.roles?.highest?.position ?? 0;
}

function createDiscordActions({ logger, capabilities, dryRun = false }) {
  async function exec(guildId, label, fn) {
    try {
      return { ok: true, value: await fn(), retryAfterMs: 0 };
    } catch (err) {
      if (err?.status === 429) {
        const retryMs = Math.max(1_000, Math.ceil((err.retryAfter ?? err.rawError?.retry_after ?? 2) * 1000));
        logger.warn(guildId, 'RATE_LIMITED', `${label} hit 429`, { retryMs });
        return { ok: false, value: null, retryAfterMs: retryMs, rateLimited: true };
      }
      if (err?.status === 403 || err?.status === 404 || IGNORED_REST_CODES.has(err?.code)) {
        logger.debug(guildId, 'REST_IGNORED', `${label} skipped`, { code: err?.code, status: err?.status });
        return { ok: false, value: null, retryAfterMs: 0, ignored: true, status: err?.status, code: err?.code };
      }
      logger.error(guildId, 'REST_ERROR', `${label} failed`, {
        code: err?.code,
        status: err?.status,
        error: err?.message || String(err),
      });
      return { ok: false, value: null, retryAfterMs: 0 };
    }
  }

  async function fetchMember(guild, userId) {
    if (!guild || !userId) return null;
    const cached = guild.members?.cache?.get(userId);
    if (cached && !cached.partial) return cached;
    const res = await exec(guild.id, 'fetchMember', () => guild.members.fetch(userId));
    return res.ok ? res.value : null;
  }

  async function stripDangerousRoles(guild, member, code) {
    if (!guild || !member) return { stripped: false, stillDangerous: false };
    const caps = capabilities.get(guild.id);
    if ((caps && !caps.manageRoles) || member.manageable === false) {
      return { stripped: false, stillDangerous: true };
    }

    const myTop = resolveTopPosition(caps, guild);
    const toRemove = member.roles.cache.filter(
      (role) =>
        role.id !== guild.id &&
        !role.managed &&
        role.position < myTop &&
        (BigInt(role.permissions?.bitfield ?? 0n) & DANGEROUS_PERMS) !== 0n
    );

    if (toRemove.size === 0) {
      const remaining = BigInt(member.permissions?.bitfield ?? 0n) & DANGEROUS_PERMS;
      return { stripped: false, stillDangerous: remaining !== 0n };
    }

    logger.warn(guild.id, code, 'stripping dangerous roles', {
      userId: member.id,
      roles: [...toRemove.keys()],
    });
    if (dryRun) return { stripped: true, stillDangerous: false };

    const res = await exec(guild.id, 'stripRoles', () => member.roles.remove(toRemove, formatReason(code)));
    if (!res.ok) return { stripped: false, stillDangerous: true };

    let remainingDangerous = false;
    for (const role of member.roles.cache.values()) {
      if (toRemove.has(role.id)) continue;
      if ((BigInt(role.permissions?.bitfield ?? 0n) & DANGEROUS_PERMS) !== 0n) {
        remainingDangerous = true;
        break;
      }
    }
    return { stripped: true, stillDangerous: remainingDangerous };
  }

  async function removeMemberRoles(guild, memberId, roleIds, code) {
    if (!guild || !memberId || !Array.isArray(roleIds) || roleIds.length === 0) {
      return { ok: true, retryAfterMs: 0 };
    }
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageRoles) return { ok: false, retryAfterMs: 0 };
    const member = await fetchMember(guild, memberId);
    if (!member || member.manageable === false) return { ok: false, retryAfterMs: 0 };

    const myTop = resolveTopPosition(caps, guild);
    const removable = roleIds.filter((id) => {
      const role = guild.roles?.cache?.get(id);
      return role && !role.managed && role.position < myTop;
    });
    if (removable.length === 0) return { ok: true, retryAfterMs: 0 };

    logger.warn(guild.id, code, 'reverting escalated roles on target member', {
      memberId,
      roles: removable,
    });
    if (dryRun) return { ok: true, retryAfterMs: 0 };
    return exec(guild.id, 'revertMemberRoles', () => member.roles.remove(removable, formatReason(code)));
  }

  async function stripBotIntegrationPerms(guild, member, code) {
    if (!guild || !member) return false;
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageRoles) return false;
    const myTop = resolveTopPosition(caps, guild);

    const botRole = member.roles.cache.find(
      (r) => r.managed && r.tags?.botId === member.id && r.position < myTop
    );
    if (!botRole) return false;
    const current = BigInt(botRole.permissions?.bitfield ?? 0n);
    const cleaned = current & ~DANGEROUS_PERMS;
    if (cleaned === current) return false;

    logger.warn(guild.id, code, 'stripping dangerous perms from bot integration role', {
      botId: member.id,
      roleId: botRole.id,
    });
    if (dryRun) return true;
    const res = await exec(guild.id, 'editBotRole', () => botRole.setPermissions(cleaned, formatReason(code)));
    return res.ok;
  }

  async function banTarget(guild, userId, code, { deleteMessageSeconds = POLICY.NUKE.DELETE_MSG_SECONDS } = {}) {
    const caps = capabilities.get(guild.id);
    if (caps && !caps.banMembers) return false;
    logger.warn(guild.id, code, 'banning target', { userId });
    if (dryRun) return true;
    const res = await exec(guild.id, 'banMember', () =>
      guild.members.ban(userId, { deleteMessageSeconds, reason: formatReason(code) })
    );
    return res.ok;
  }

  async function kickTarget(guild, member, code) {
    if (!member || member.kickable === false) return false;
    const caps = capabilities.get(guild.id);
    if (caps && !caps.kickMembers) return false;
    logger.warn(guild.id, code, 'kicking target', { userId: member.id });
    if (dryRun) return true;
    const res = await exec(guild.id, 'kickMember', () => member.kick(formatReason(code)));
    return res.ok;
  }

  async function timeoutTarget(guild, member, durationMs, code) {
    if (!member || member.moderatable === false) return false;
    const caps = capabilities.get(guild.id);
    if (caps && !caps.moderateMembers) return false;
    logger.info(guild.id, code, 'timing out target', { userId: member.id, durationMs });
    if (dryRun) return true;
    const res = await exec(guild.id, 'timeoutMember', () => member.timeout(durationMs, formatReason(code)));
    return res.ok;
  }

  async function bulkDeleteMessages(channel, messageIds, code) {
    if (!channel || !Array.isArray(messageIds) || messageIds.length === 0) return false;
    const caps = capabilities.get(channel.guildId);
    if (caps && !caps.manageMessages) return false;

    logger.info(channel.guildId, code, 'deleting spam burst', {
      channelId: channel.id,
      count: messageIds.length,
    });
    if (dryRun) return true;

    if (messageIds.length === 1 && typeof channel.messages?.delete === 'function') {
      const res = await exec(channel.guildId, 'deleteMessage', () => channel.messages.delete(messageIds[0]));
      return res.ok;
    }
    if (typeof channel.bulkDelete === 'function') {
      const res = await exec(channel.guildId, 'bulkDelete', () => channel.bulkDelete(messageIds, true));
      if (res.ok) return true;
      // Do not storm individual DELETE calls after 403 or 429.
      if (res.rateLimited || res.status === 403) return false;
    }
    let deletedAny = false;
    for (const id of messageIds) {
      const res = await exec(channel.guildId, 'deleteMessage', () => channel.messages.delete(id));
      if (res.rateLimited || res.status === 403) break;
      if (res.ok) deletedAny = true;
    }
    return deletedAny;
  }

  async function deleteWebhook(guild, webhookId, code) {
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageWebhooks) return false;
    logger.warn(guild.id, code, 'deleting rogue webhook', { webhookId });
    if (dryRun) return true;
    const res = await exec(guild.id, 'deleteWebhook', () =>
      guild.client.rest.delete(Routes.webhook(webhookId), { reason: formatReason(code) })
    );
    return res.ok;
  }

  async function setIncidentActions(guild, payload, code) {
    if (!guild || !payload) return false;
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageGuild) return false;
    logger.warn(guild.id, code, 'updating guild incident-actions', payload);
    if (dryRun) return true;

    if (typeof guild.setIncidentActions === 'function') {
      const res = await exec(guild.id, 'setIncidentActions', () =>
        guild.setIncidentActions({ ...payload, reason: formatReason(code) })
      );
      return res.ok;
    }

    const body = {};
    if ('invitesDisabledUntil' in payload) body.invites_disabled_until = payload.invitesDisabledUntil;
    if ('dmsDisabledUntil' in payload) body.dms_disabled_until = payload.dmsDisabledUntil;
    const res = await exec(guild.id, 'setIncidentActions', () =>
      guild.client.rest.put(Routes.guildIncidentActions(guild.id), { body, reason: formatReason(code) })
    );
    if (res.ok && res.value) {
      guild.incidentsData = {
        invitesDisabledUntil: res.value.invites_disabled_until ?? null,
        dmsDisabledUntil: res.value.dms_disabled_until ?? null,
        dmSpamDetectedAt: res.value.dm_spam_detected_at ?? null,
        raidDetectedAt: res.value.raid_detected_at ?? null,
      };
    }
    return res.ok;
  }

  async function fetchCurrentIncidents(guild, { forceRefresh = false } = {}) {
    if (!guild) return null;
    if (!forceRefresh && guild.incidentsData) return guild.incidentsData;
    const res = await exec(guild.id, 'fetchGuild', () => guild.fetch());
    return res.ok ? res.value?.incidentsData ?? null : null;
  }

  async function setChannelSlowmode(channel, seconds, code) {
    if (!supportsSlowmode(channel)) return false;
    const caps = capabilities.get(channel.guildId);
    // Threads require ManageThreads; standard text/announcement channels require ManageChannels.
    const isThread = Boolean(channel.isThread?.());
    if (caps && (isThread ? !caps.manageThreads : !caps.manageChannels)) return false;
    logger.info(channel.guildId, code, 'setting channel slowmode', { channelId: channel.id, seconds });
    if (dryRun) return true;
    const res = await exec(channel.guildId, 'setSlowmode', () =>
      channel.setRateLimitPerUser(seconds, formatReason(code))
    );
    return res.ok;
  }

  async function setExtAppOverwrite(channel, allowValue, code) {
    if (!channel?.permissionOverwrites?.edit) return false;
    const caps = capabilities.get(channel.guildId);
    if (caps && !caps.manageRoles) return false;
    logger.warn(channel.guildId, code, 'setting @everyone UseExternalApps overwrite', {
      channelId: channel.id,
      allowValue,
    });
    if (dryRun) return true;
    const res = await exec(channel.guildId, 'setExtAppOverwrite', () =>
      channel.permissionOverwrites.edit(
        channel.guildId,
        { UseExternalApps: allowValue },
        { reason: formatReason(code) }
      )
    );
    return res.ok;
  }

  async function lockThread(thread, locked, code) {
    if (!thread?.isThread?.() || typeof thread.setLocked !== 'function') return false;
    const caps = capabilities.get(thread.guildId);
    if (caps && !caps.manageThreads) return false;
    logger.warn(thread.guildId, code, locked ? 'locking abusive thread' : 'unlocking thread', {
      threadId: thread.id,
    });
    if (dryRun) return true;
    const res = await exec(thread.guildId, 'lockThread', () => thread.setLocked(locked, formatReason(code)));
    return res.ok;
  }

  async function revertRolePermissions(guild, roleId, oldPerms, code) {
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageRoles) return { ok: false, retryAfterMs: 0 };
    const role = guild.roles?.cache?.get(roleId);
    if (!role) return { ok: true, retryAfterMs: 0 };
    if (role.managed || role.position >= resolveTopPosition(caps, guild)) {
      return { ok: true, retryAfterMs: 0 };
    }
    if (BigInt(role.permissions?.bitfield ?? 0n) === BigInt(oldPerms)) return { ok: true, retryAfterMs: 0 };
    logger.warn(guild.id, code, 'reverting role permissions', { roleId });
    if (dryRun) return { ok: true, retryAfterMs: 0 };
    return exec(guild.id, 'revertRolePerms', () => role.setPermissions(BigInt(oldPerms), formatReason(code)));
  }

  /**
   * Reverts ONLY the single target permission overwrite via REST PUT/DELETE so
   * concurrent or uncached overwrites on the same channel are never wiped.
   */
  async function revertChannelOverwrite(guild, channelId, targetId, oldAllow, oldDeny, type, code) {
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageRoles) return { ok: false, retryAfterMs: 0 };
    const channel = guild.channels?.cache?.get(channelId);
    if (!channel || !targetId) return { ok: true, retryAfterMs: 0 };
    logger.warn(guild.id, code, 'reverting channel overwrite escalation', { channelId, targetId });
    if (dryRun) return { ok: true, retryAfterMs: 0 };

    const allow = BigInt(oldAllow ?? 0n);
    const deny = BigInt(oldDeny ?? 0n);
    if (allow === 0n && deny === 0n) {
      if (typeof channel.permissionOverwrites?.delete === 'function') {
        return exec(guild.id, 'deleteOverwrite', () =>
          channel.permissionOverwrites.delete(targetId, formatReason(code))
        );
      }
      return exec(guild.id, 'deleteOverwrite', () =>
        guild.client.rest.delete(Routes.channelPermission(channelId, targetId), { reason: formatReason(code) })
      );
    }

    const existing = channel.permissionOverwrites?.cache?.get(targetId);
    return exec(guild.id, 'revertOverwrite', () =>
      guild.client.rest.put(Routes.channelPermission(channelId, targetId), {
        body: {
          allow: allow.toString(),
          deny: deny.toString(),
          type: type ?? existing?.type ?? 0,
        },
        reason: formatReason(code),
      })
    );
  }

  /**
   * Splits vanityURLCode (separate Discord REST route) from guild.edit() fields so
   * an invalid/rejected vanity update never breaks security-setting reverts.
   */
  async function revertGuildSettings(guild, revertPayload, code) {
    if (!revertPayload || Object.keys(revertPayload).length === 0) return { ok: true, retryAfterMs: 0 };
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageGuild) return { ok: false, retryAfterMs: 0 };
    logger.warn(guild.id, code, 'reverting guild settings', revertPayload);
    if (dryRun) return { ok: true, retryAfterMs: 0 };

    const { vanityURLCode, ...guildFields } = revertPayload;
    let overall = { ok: true, retryAfterMs: 0 };

    if (Object.keys(guildFields).length > 0) {
      const res = await exec(guild.id, 'revertGuild', () =>
        guild.edit({ ...guildFields, reason: formatReason(code) })
      );
      if (!res.ok) overall = res;
    }

    if (vanityURLCode !== undefined && guild.client?.rest) {
      const vRes = await exec(guild.id, 'revertVanity', () =>
        guild.client.rest.patch(Routes.guildVanityUrl(guild.id), {
          body: { code: vanityURLCode },
          reason: formatReason(code),
        })
      );
      if (!vRes.ok && overall.ok) overall = vRes;
    }

    return overall;
  }

  async function recreateChannelShell(guild, snap, code) {
    if (!guild || !snap) return { ok: true, retryAfterMs: 0 };
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageChannels) return { ok: false, retryAfterMs: 0 };
    const now = Date.now();
    const dup = guild.channels?.cache?.find(
      (c) =>
        c.name === snap.name &&
        c.type === snap.type &&
        (c.parentId ?? null) === (snap.parentId ?? null) &&
        now - (c.createdTimestamp ?? 0) < POLICY.RECOVERY.CHANNEL_DUPLICATE_WINDOW_MS
    );
    if (dup) {
      logger.info(guild.id, 'RECOVERY_SKIPPED_EXISTS', 'matching channel already exists', {
        name: snap.name,
        existingId: dup.id,
      });
      return { ok: true, retryAfterMs: 0 };
    }

    logger.warn(guild.id, code, 'recreating deleted channel shell', { name: snap.name, type: snap.type });
    if (dryRun) return { ok: true, retryAfterMs: 0 };

    const validParent = snap.parentId && guild.channels?.cache?.has(snap.parentId) ? snap.parentId : undefined;
    // Preserve member overwrites (type === 1) even when uncached; verify role overwrites exist.
    const overwrites = (snap.permissionOverwrites || [])
      .filter((ow) => ow.id === guild.id || ow.type === 1 || guild.roles?.cache?.has(ow.id))
      .map((ow) => ({ id: ow.id, type: ow.type, allow: ow.allow, deny: ow.deny }));

    const isVoiceLike = snap.type === ChannelType.GuildVoice || snap.type === ChannelType.GuildStageVoice;
    const payload = {
      name: snap.name,
      type: snap.type,
      topic: snap.topic || undefined,
      nsfw: snap.nsfw,
      parent: validParent,
      position: snap.position,
      rateLimitPerUser: snap.rateLimitPerUser || undefined,
      permissionOverwrites: overwrites,
      reason: formatReason(code),
    };
    if (isVoiceLike) {
      if (snap.bitrate) payload.bitrate = snap.bitrate;
      if (typeof snap.userLimit === 'number') payload.userLimit = snap.userLimit;
    }

    const res = await exec(guild.id, 'recreateChannel', () => guild.channels.create(payload));
    // If a departed member overwrite triggers 50035, retry once keeping only role/@everyone/cached members.
    if (!res.ok && res.code === 50035 && overwrites.some((ow) => ow.type === 1)) {
      const safeOverwrites = overwrites.filter(
        (ow) => ow.id === guild.id || ow.type !== 1 || guild.members?.cache?.has(ow.id)
      );
      logger.warn(guild.id, 'RECOVERY_RETRY_SAFE_OW', 'retrying channel recreate without uncached member overwrites', {
        name: snap.name,
      });
      return exec(guild.id, 'recreateChannelSafe', () =>
        guild.channels.create({ ...payload, permissionOverwrites: safeOverwrites })
      );
    }
    return res;
  }

  async function recreateAutoModRule(guild, snap, code) {
    if (!guild || !snap || !guild.autoModerationRules?.create) return { ok: true, retryAfterMs: 0 };
    const caps = capabilities.get(guild.id);
    if (caps && !caps.manageGuild) return { ok: false, retryAfterMs: 0 };
    const exists = guild.autoModerationRules.cache?.find(
      (r) => r.name === snap.name && r.triggerType === snap.triggerType
    );
    if (exists) return { ok: true, retryAfterMs: 0 };

    logger.warn(guild.id, code, 'recreating deleted AutoMod rule', { name: snap.name });
    if (dryRun) return { ok: true, retryAfterMs: 0 };
    return exec(guild.id, 'recreateAutoMod', () =>
      guild.autoModerationRules.create({
        name: snap.name,
        eventType: snap.eventType,
        triggerType: snap.triggerType,
        triggerMetadata: snap.triggerMetadata,
        actions: snap.actions,
        enabled: snap.enabled,
        exemptRoles: snap.exemptRoles,
        exemptChannels: snap.exemptChannels,
        reason: formatReason(code),
      })
    );
  }

  async function fetchAuditLogEntries(guild, type, limit = 10) {
    const caps = capabilities.get(guild.id);
    if (caps && !caps.viewAuditLog) return [];
    const res = await exec(guild.id, 'fetchAuditLogs', () => guild.fetchAuditLogs({ type, limit }));
    return res.ok ? [...res.value.entries.values()] : [];
  }

  return {
    exec,
    fetchMember,
    stripDangerousRoles,
    removeMemberRoles,
    stripBotIntegrationPerms,
    banTarget,
    kickTarget,
    timeoutTarget,
    bulkDeleteMessages,
    deleteWebhook,
    setIncidentActions,
    fetchCurrentIncidents,
    setChannelSlowmode,
    setExtAppOverwrite,
    lockThread,
    revertRolePermissions,
    revertChannelOverwrite,
    revertGuildSettings,
    recreateChannelShell,
    recreateAutoModRule,
    fetchAuditLogEntries,
    supportsSlowmode,
  };
}

module.exports = { createDiscordActions, formatReason, supportsSlowmode };
