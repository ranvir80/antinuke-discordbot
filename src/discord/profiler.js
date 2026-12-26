/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PerGuildBoundedMap } = require('../primitives/guildPartitionedMap');
const { snowflakeAgeMs } = require('../primitives/snowflake');
const { DANGEROUS_PERMS, ENUMS, POLICY } = require('../policy');

const UF = ENUMS.UserFlags;
const MF = ENUMS.GuildMemberFlags;
const AF = ENUMS.ApplicationFlags;

function hasBit(bits, mask) {
  return (BigInt(bits ?? 0) & BigInt(mask)) !== 0n;
}

function getFlagBitfield(flagsObj) {
  if (!flagsObj) return 0;
  if (typeof flagsObj === 'number' || typeof flagsObj === 'bigint') return Number(flagsObj);
  return Number(flagsObj.bitfield ?? 0);
}

/**
 * Profiles any Discord entity into a structured, zero-blind-trust record.
 * Manages decaying per-actor probation (no permanent grudges).
 */
class ActorProfiler {
  constructor({ trustedBotIds = new Set() } = {}) {
    this.trustedBotIds = new Set(trustedBotIds);
    this._probation = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: POLICY.LIMITS.PROBATION_PER_GUILD,
      defaultTtlMs: POLICY.TTLS.PROBATION_LONG_MS,
    });
  }

  setProbation(guildId, actorId, reason, durationMs = POLICY.TTLS.PROBATION_SHORT_MS, now = Date.now()) {
    if (!guildId || !actorId) return;
    const prev = this._probation.peek(guildId, actorId, now);
    const until = Math.max(prev?.until ?? 0, now + durationMs);
    this._probation.set(guildId, actorId, { reason, until, strikes: (prev?.strikes ?? 0) + 1 }, until - now, now);
  }

  getProbation(guildId, actorId, now = Date.now()) {
    const entry = this._probation.peek(guildId, actorId, now);
    if (!entry || entry.until <= now) return null;
    return entry;
  }

  isTrustedBot(userId) {
    return Boolean(userId && this.trustedBotIds.has(userId));
  }

  isImmune(guild, userId, selfId) {
    if (!guild || !userId) return true;
    return userId === guild.ownerId || (Boolean(selfId) && userId === selfId);
  }

  profileUserOrMember({
    guild,
    member = null,
    user = null,
    userId = null,
    selfId = null,
    applicationFlags = 0,
    now = Date.now(),
  }) {
    const resolvedUser = user || member?.user || null;
    const id = userId || member?.id || resolvedUser?.id || null;
    const ownerId = guild?.ownerId || null;

    const isOwner = Boolean(id && ownerId && id === ownerId);
    const isSelf = Boolean(id && selfId && id === selfId);
    const isBot = Boolean(resolvedUser?.bot);

    const userFlags = getFlagBitfield(resolvedUser?.flags ?? resolvedUser?.publicFlags);
    const memberFlags = getFlagBitfield(member?.flags);
    // Read only explicitly supplied target app flags — never client.application (which is self!).
    const appFlags = getFlagBitfield(applicationFlags);
    const permBits = BigInt(member?.permissions?.bitfield ?? member?.permissions ?? 0n);

    const isVerifiedBot = isBot && (userFlags & UF.VerifiedBot) !== 0;
    const isTrustedBot = isBot && this.isTrustedBot(id);
    const hasAutoModBadge = isBot && (appFlags & AF.AutoModBadge) !== 0;

    const accountAgeMs = id ? snowflakeAgeMs(id, now) : Infinity;
    const joinedAt = member?.joinedTimestamp ?? null;
    const tenureMs = joinedAt ? Math.max(0, now - joinedAt) : null;

    const avatarHash = resolvedUser?.avatar || null;
    const hasDefaultAvatar = !avatarHash;
    const completedOnboarding = (memberFlags & MF.CompletedOnboarding) !== 0;
    const bypassesVerification = (memberFlags & MF.BypassesVerification) !== 0;
    const automodQuarantined =
      (memberFlags &
        (MF.AutomodQuarantinedUsernameOrGuildNickname |
          MF.AutomodQuarantinedBio |
          MF.AutoModQuarantinedGuildTag)) !== 0;

    let actorType = 'human';
    if (isOwner) actorType = 'owner';
    else if (isSelf) actorType = 'self';
    else if (isBot) actorType = 'bot';

    const probation = guild?.id && id ? this.getProbation(guild.id, id, now) : null;

    return {
      id,
      actorType,
      isOwner,
      isSelf,
      isImmune: isOwner || isSelf,
      isBot,
      isVerifiedBot,
      isTrustedBot,
      hasAutoModBadge,
      hasDangerousPerms: hasBit(permBits, DANGEROUS_PERMS),
      permBits,
      accountAgeMs,
      tenureMs,
      avatarHash,
      hasDefaultAvatar,
      completedOnboarding,
      bypassesVerification,
      automodQuarantined,
      onProbation: Boolean(probation),
      probation,
    };
  }

  profileWebhook({ guild, webhookMeta, now = Date.now() }) {
    const id = webhookMeta?.id || null;
    const ownerId = webhookMeta?.ownerId || null;
    const type = webhookMeta?.type ?? null;
    const ageMs = id ? snowflakeAgeMs(id, now) : Infinity;
    const ownerIsGuildOwner = Boolean(ownerId && guild?.ownerId && ownerId === guild.ownerId);

    let actorType = 'webhook_unknown';
    if (type === ENUMS.WebhookType.ChannelFollower) actorType = 'webhook_follower';
    else if (type === ENUMS.WebhookType.Application) actorType = 'webhook_app';
    else if (type === ENUMS.WebhookType.Incoming) actorType = 'webhook_incoming';

    return {
      id,
      actorType,
      type,
      ownerId,
      ownerIsGuildOwner,
      ageMs,
      isFresh: ageMs < POLICY.SPAM.WEBHOOK_FRESH_AGE_MS,
      onProbation: Boolean(guild?.id && id && this.getProbation(guild.id, `wh:${id}`, now)),
      source: webhookMeta?.source || 'unknown',
    };
  }

  deleteByGuild(guildId) {
    this._probation.deleteGuild(guildId);
  }

  sweep(now = Date.now()) {
    return this._probation.sweep(now);
  }

  get probationCount() {
    return this._probation.size;
  }
}

module.exports = { ActorProfiler };
