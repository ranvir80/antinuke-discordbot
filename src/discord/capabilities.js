/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { ENUMS } = require('../policy');

const P = ENUMS.PermissionFlagsBits;

/**
 * Tracks the bot's own effective permissions and highest role position per guild.
 * Updated live on clientReady, guildCreate, roleUpdate, and self guildMemberUpdate.
 */
class GuildCapabilities {
  constructor() {
    this._cache = new Map();
  }

  update(guild, me) {
    if (!guild || !me) return null;
    const perms = me.permissions;
    const has = (bit) => Boolean(perms?.has ? perms.has(bit) : (BigInt(perms?.bitfield ?? 0n) & bit) !== 0n);

    const caps = Object.freeze({
      guildId: guild.id,
      topPosition: me.roles?.highest?.position ?? 0,
      administrator: has(P.Administrator),
      banMembers: has(P.BanMembers),
      kickMembers: has(P.KickMembers),
      manageRoles: has(P.ManageRoles),
      manageChannels: has(P.ManageChannels),
      manageWebhooks: has(P.ManageWebhooks),
      manageGuild: has(P.ManageGuild),
      manageMessages: has(P.ManageMessages),
      manageThreads: has(P.ManageThreads),
      moderateMembers: has(P.ModerateMembers),
      viewAuditLog: has(P.ViewAuditLog),
      updatedAt: Date.now(),
    });
    this._cache.set(guild.id, caps);
    return caps;
  }

  get(guildId) {
    return this._cache.get(guildId) || null;
  }

  missingRecommended(caps) {
    if (!caps) return ['all'];
    const checks = [
      ['BanMembers', caps.banMembers],
      ['KickMembers', caps.kickMembers],
      ['ManageRoles', caps.manageRoles],
      ['ManageChannels', caps.manageChannels],
      ['ManageWebhooks', caps.manageWebhooks],
      ['ManageGuild', caps.manageGuild],
      ['ManageMessages', caps.manageMessages],
      ['ManageThreads', caps.manageThreads],
      ['ModerateMembers', caps.moderateMembers],
      ['ViewAuditLog', caps.viewAuditLog],
    ];
    return checks.filter(([, ok]) => !ok).map(([name]) => name);
  }

  delete(guildId) {
    this._cache.delete(guildId);
  }

  clear() {
    this._cache.clear();
  }
}

module.exports = { GuildCapabilities };
