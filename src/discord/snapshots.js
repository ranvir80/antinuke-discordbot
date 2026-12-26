/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { BoundedMap } = require('../primitives/boundedMap');
const { POLICY } = require('../policy');

function serializeOverwrites(channel) {
  const result = [];
  const cache = channel?.permissionOverwrites?.cache;
  if (!cache) return result;
  for (const ow of cache.values()) {
    result.push({
      id: ow.id,
      type: ow.type,
      allow: BigInt(ow.allow?.bitfield ?? ow.allow ?? 0n),
      deny: BigInt(ow.deny?.bitfield ?? ow.deny ?? 0n),
    });
  }
  return result;
}

function snapshotChannel(channel) {
  if (!channel?.id) return null;
  return {
    id: channel.id,
    guildId: channel.guildId,
    name: channel.name,
    type: channel.type,
    topic: channel.topic ?? null,
    nsfw: Boolean(channel.nsfw),
    parentId: channel.parentId ?? null,
    position: channel.position ?? channel.rawPosition ?? 0,
    rateLimitPerUser: channel.rateLimitPerUser ?? 0,
    bitrate: channel.bitrate ?? null,
    userLimit: channel.userLimit ?? null,
    permissionOverwrites: serializeOverwrites(channel),
    updatedAt: Date.now(),
  };
}

function snapshotRole(role) {
  if (!role?.id) return null;
  return {
    id: role.id,
    guildId: role.guild?.id ?? role.guildId,
    name: role.name,
    color: role.color ?? 0,
    hoist: Boolean(role.hoist),
    mentionable: Boolean(role.mentionable),
    position: role.position ?? role.rawPosition ?? 0,
    permissions: BigInt(role.permissions?.bitfield ?? role.permissions ?? 0n),
    managed: Boolean(role.managed),
    tags: role.tags
      ? {
          botId: role.tags.botId || null,
          integrationId: role.tags.integrationId || null,
          premiumSubscriberRole: Boolean(role.tags.premiumSubscriberRole),
        }
      : null,
    updatedAt: Date.now(),
  };
}

function snapshotGuild(guild) {
  if (!guild?.id) return null;
  return {
    id: guild.id,
    verificationLevel: guild.verificationLevel ?? 0,
    defaultMessageNotifications: guild.defaultMessageNotifications ?? 0,
    explicitContentFilter: guild.explicitContentFilter ?? 0,
    mfaLevel: guild.mfaLevel ?? 0,
    vanityURLCode: guild.vanityURLCode ?? null,
    updatedAt: Date.now(),
  };
}

function safeClone(value, fallback) {
  if (!value) return fallback;
  try {
    return structuredClone(value);
  } catch {
    try {
      return JSON.parse(JSON.stringify(value));
    } catch {
      return fallback;
    }
  }
}

function snapshotAutoModRule(rule) {
  if (!rule?.id) return null;
  return {
    id: rule.id,
    guildId: rule.guildId ?? rule.guild?.id,
    name: rule.name,
    enabled: Boolean(rule.enabled),
    eventType: rule.eventType,
    triggerType: rule.triggerType,
    triggerMetadata: safeClone(rule.triggerMetadata, {}),
    actions: Array.isArray(rule.actions) ? safeClone(rule.actions, []) : [],
    exemptRoles: rule.exemptRoles ? [...(rule.exemptRoles.keys ? rule.exemptRoles.keys() : rule.exemptRoles)] : [],
    exemptChannels: rule.exemptChannels
      ? [...(rule.exemptChannels.keys ? rule.exemptChannels.keys() : rule.exemptChannels)]
      : [],
    updatedAt: Date.now(),
  };
}

/**
 * Maintains bounded in-memory baselines of channels, roles, guild settings,
 * and AutoMod rules so state events always have a reliable 'old' snapshot.
 */
class GuildSnapshots {
  constructor() {
    this._guilds = new Map();
    this._channels = new Map();
    this._roles = new Map();
    this._autoMod = new Map();
  }

  _ensureMap(root, guildId, maxSize) {
    let m = root.get(guildId);
    if (!m) {
      m = new BoundedMap(maxSize, 0);
      root.set(guildId, m);
    }
    return m;
  }

  bootstrapGuild(guild) {
    if (!guild?.id) return;
    this.setGuild(guild);

    if (guild.channels?.cache) {
      const chMap = this._ensureMap(this._channels, guild.id, POLICY.LIMITS.SNAP_CHANNELS_PER_GUILD);
      for (const ch of guild.channels.cache.values()) {
        const snap = snapshotChannel(ch);
        if (snap) chMap.set(snap.id, snap);
      }
    }
    if (guild.roles?.cache) {
      const rMap = this._ensureMap(this._roles, guild.id, POLICY.LIMITS.SNAP_ROLES_PER_GUILD);
      for (const role of guild.roles.cache.values()) {
        const snap = snapshotRole(role);
        if (snap) rMap.set(snap.id, snap);
      }
    }
    if (guild.autoModerationRules?.cache) {
      const amMap = this._ensureMap(this._autoMod, guild.id, POLICY.LIMITS.SNAP_AUTOMOD_PER_GUILD);
      for (const rule of guild.autoModerationRules.cache.values()) {
        const snap = snapshotAutoModRule(rule);
        if (snap) amMap.set(snap.id, snap);
      }
    }
  }

  setGuild(guild) {
    const snap = snapshotGuild(guild);
    if (snap) this._guilds.set(snap.id, snap);
    return snap;
  }

  getGuild(guildId) {
    return this._guilds.get(guildId) || null;
  }

  setChannel(channel) {
    const snap = snapshotChannel(channel);
    if (!snap) return null;
    this._ensureMap(this._channels, snap.guildId, POLICY.LIMITS.SNAP_CHANNELS_PER_GUILD).set(snap.id, snap);
    return snap;
  }

  getChannel(guildId, channelId) {
    return this._channels.get(guildId)?.get(channelId) || null;
  }

  deleteChannel(guildId, channelId) {
    const map = this._channels.get(guildId);
    if (!map) return null;
    const snap = map.peek(channelId) || null;
    map.delete(channelId);
    return snap;
  }

  setRole(role) {
    const snap = snapshotRole(role);
    if (!snap) return null;
    this._ensureMap(this._roles, snap.guildId, POLICY.LIMITS.SNAP_ROLES_PER_GUILD).set(snap.id, snap);
    return snap;
  }

  getRole(guildId, roleId) {
    return this._roles.get(guildId)?.get(roleId) || null;
  }

  deleteRole(guildId, roleId) {
    const map = this._roles.get(guildId);
    if (!map) return null;
    const snap = map.peek(roleId) || null;
    map.delete(roleId);
    return snap;
  }

  setAutoModRule(rule) {
    const snap = snapshotAutoModRule(rule);
    if (!snap) return null;
    this._ensureMap(this._autoMod, snap.guildId, POLICY.LIMITS.SNAP_AUTOMOD_PER_GUILD).set(snap.id, snap);
    return snap;
  }

  getAutoModRule(guildId, ruleId) {
    return this._autoMod.get(guildId)?.get(ruleId) || null;
  }

  deleteAutoModRule(guildId, ruleId) {
    const map = this._autoMod.get(guildId);
    if (!map) return null;
    const snap = map.peek(ruleId) || null;
    map.delete(ruleId);
    return snap;
  }

  deleteByGuild(guildId) {
    this._guilds.delete(guildId);
    this._channels.delete(guildId);
    this._roles.delete(guildId);
    this._autoMod.delete(guildId);
  }
}

module.exports = {
  GuildSnapshots,
  serializeOverwrites,
  snapshotChannel,
  snapshotRole,
  snapshotGuild,
  snapshotAutoModRule,
};
