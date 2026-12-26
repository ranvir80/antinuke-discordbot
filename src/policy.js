/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const {
  AuditLogEvent,
  PermissionFlagsBits,
  UserFlags,
  ApplicationFlags,
  GuildMemberFlags,
  ApplicationIntegrationType,
  WebhookType,
} = require('discord.js');

const DISCORD_EPOCH_MS = 1420070400000n;

const DANGEROUS_PERMS =
  PermissionFlagsBits.Administrator |
  PermissionFlagsBits.ManageGuild |
  PermissionFlagsBits.ManageChannels |
  PermissionFlagsBits.ManageRoles |
  PermissionFlagsBits.ManageWebhooks |
  PermissionFlagsBits.BanMembers |
  PermissionFlagsBits.KickMembers |
  PermissionFlagsBits.MentionEveryone;

const CRITICAL_ESCALATION_PERMS =
  PermissionFlagsBits.Administrator |
  PermissionFlagsBits.ManageGuild |
  PermissionFlagsBits.ManageRoles |
  PermissionFlagsBits.ManageChannels |
  PermissionFlagsBits.ManageWebhooks;

const DANGEROUS_PERM_NAMES = Object.freeze([
  ['Administrator', PermissionFlagsBits.Administrator],
  ['ManageGuild', PermissionFlagsBits.ManageGuild],
  ['ManageChannels', PermissionFlagsBits.ManageChannels],
  ['ManageRoles', PermissionFlagsBits.ManageRoles],
  ['ManageWebhooks', PermissionFlagsBits.ManageWebhooks],
  ['BanMembers', PermissionFlagsBits.BanMembers],
  ['KickMembers', PermissionFlagsBits.KickMembers],
  ['MentionEveryone', PermissionFlagsBits.MentionEveryone],
]);

// Verified against discord.js v14.29.0 exact flag keys and bit values.
const ENUMS = Object.freeze({
  AuditLogEvent,
  PermissionFlagsBits,
  UserFlags: Object.freeze({
    VerifiedBot: UserFlags.VerifiedBot ?? (1 << 16),
  }),
  ApplicationFlags: Object.freeze({
    AutoModBadge: ApplicationFlags.ApplicationAutoModerationRuleCreateBadge ?? (1 << 6),
  }),
  GuildMemberFlags: Object.freeze({
    CompletedOnboarding: GuildMemberFlags.CompletedOnboarding ?? (1 << 1),
    BypassesVerification: GuildMemberFlags.BypassesVerification ?? (1 << 2),
    AutomodQuarantinedUsernameOrGuildNickname:
      GuildMemberFlags.AutomodQuarantinedUsernameOrGuildNickname ?? (1 << 7),
    AutomodQuarantinedBio: GuildMemberFlags.AutomodQuarantinedBio ?? (1 << 8),
    AutoModQuarantinedGuildTag: GuildMemberFlags.AutoModQuarantinedGuildTag ?? (1 << 10),
  }),
  IntegrationType: Object.freeze({
    GuildInstall: String(ApplicationIntegrationType?.GuildInstall ?? 0),
    UserInstall: String(ApplicationIntegrationType?.UserInstall ?? 1),
  }),
  WebhookType: Object.freeze({
    Incoming: WebhookType?.Incoming ?? 1,
    ChannelFollower: WebhookType?.ChannelFollower ?? 2,
    Application: WebhookType?.Application ?? 3,
  }),
});

const POLICY = Object.freeze({
  TICK_INTERVAL_MS: 5_000,
  ACTION_COOLDOWN_MS: 4_000,
  CORRELATOR_WINDOW_MS: 3_000,
  CORRELATOR_AUDIT_FALLBACK_MS: 1_500,
  AUDIT_STALE_MS: 15_000,
  AUDIT_FETCH_COOLDOWN_MS: 8_000,
  WEBHOOK_FETCH_COOLDOWN_MS: 10_000,
  WEBHOOK_UNKNOWN_FORCE_COOLDOWN_MS: 2_000,
  DEDUP_REMOVE_TTL_MS: 10_000,

  LIMITS: Object.freeze({
    MAX_GUILDS: 500,
    CORRELATOR_PER_GUILD: 200,
    WEBHOOK_CACHE_PER_GUILD: 100,
    WEBHOOK_GUILD_FETCH_CACHE: 2_000,
    BOT_ADDER_CACHE: 5_000,
    RECENT_MSG_PER_GUILD: 1_000,
    ACTOR_SPAM_STATE: 10_000,
    STRIKES_PER_GUILD: 1_000,
    CHANNEL_STATE: 5_000,
    WINDOW_TRACKER: 15_000,
    PROBATION_PER_GUILD: 500,
    RECOVERY_QUEUE_PER_GUILD: 100,
    SNAP_CHANNELS_PER_GUILD: 500,
    SNAP_ROLES_PER_GUILD: 250,
    SNAP_AUTOMOD_PER_GUILD: 20,
    JOIN_RING_PER_GUILD: 60,
    DEDUP_RING_SIZE: 5,
    DELETE_ID_RING_SIZE: 6,
    COOLDOWNS: 10_000,
    RECENT_REMOVALS: 10_000,
    AUDIT_FALLBACK_CACHE: 2_000,
    AUDIT_REASON_MAX_LEN: 480,
    HEAT_ACTORS_PER_GUILD: 500,
    HEAT_GUILDS: 2_000,
    HEAT_CREDITED_PER_GUILD: 500,
  }),

  TTLS: Object.freeze({
    WEBHOOK_CACHE_MS: 6 * 3600_000,
    BOT_ADDER_MS: 24 * 3600_000,
    RECENT_MSG_MS: 15 * 60_000,
    ACTOR_SPAM_MS: 15 * 60_000,
    PROBATION_SHORT_MS: 5 * 60_000,
    PROBATION_LONG_MS: 15 * 60_000,
    STRIKE_MS: 30 * 60_000,
    WINDOW_IDLE_MS: 15 * 60_000,
  }),

  POSTURE: Object.freeze({
    HEIGHTENED_CALM_EXIT_MS: 3 * 60_000,
    LOCKDOWN_CALM_EXIT_MS: 5 * 60_000,
    RECOVERY_DURATION_MS: 2 * 60_000,
    HEIGHTENED_LIMIT_SCALE: 0.65,
    PROBATION_LIMIT_SCALE: 0.5,
    LOCKDOWN_DESTRUCTIVE_LIMIT: 1,
  }),

  NUKE: Object.freeze({
    PRUNE_ONE_SHOT_IMMEDIATE: true,
    SILENT_PRUNE_REMOVE_COUNT: 10,
    SILENT_PRUNE_WINDOW_MS: 10_000,
    DELETE_MSG_SECONDS: 3600,
    SCRIPTED_CADENCE_MIN_COUNT: 3,
    SCRIPTED_AVG_INTERVAL_MS: 650,
    SCRIPTED_MAX_STDDEV_MS: 250,

    GUILD_CIRCUIT: Object.freeze({
      DESTRUCTIVE_WINDOW_MS: 10_000,
      PROVISIONAL_DESTRUCTIVE_LIMIT: 3,
      SINGLE_ACTOR_DESTRUCTIVE_LIMIT: 8,
      MULTI_ACTOR_WINDOW_MS: 12_000,
      MULTI_ACTOR_MIN_ACTORS: 2,
      MULTI_ACTOR_COMBINED_LIMIT: 4,
    }),

    LIMITS: Object.freeze({
      channelDelete: Object.freeze({
        fast: { count: 3, banAt: 4, windowMs: 10_000 },
        slow: { count: 5, banAt: 7, windowMs: 5 * 60_000 },
      }),
      roleDelete: Object.freeze({
        fast: { count: 3, banAt: 4, windowMs: 10_000 },
        slow: { count: 5, banAt: 7, windowMs: 5 * 60_000 },
      }),
      memberBan: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 10_000 },
        slow: { count: 8, banAt: 12, windowMs: 5 * 60_000 },
        // VerifiedBot gets a modest buffer (NOT a 35/5m free pass); only TRUSTED_BOT_IDS gets full sweep.
        verifiedBotFast: { count: 6, banAt: 10, windowMs: 10_000 },
        verifiedBotSlow: { count: 14, banAt: 22, windowMs: 5 * 60_000 },
        trustedBotFast: { count: 18, banAt: 28, windowMs: 10_000 },
        trustedBotSlow: { count: 45, banAt: 65, windowMs: 5 * 60_000 },
      }),
      memberKick: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 10_000 },
        slow: { count: 8, banAt: 12, windowMs: 5 * 60_000 },
        verifiedBotFast: { count: 6, banAt: 10, windowMs: 10_000 },
        verifiedBotSlow: { count: 14, banAt: 22, windowMs: 5 * 60_000 },
        trustedBotFast: { count: 18, banAt: 28, windowMs: 10_000 },
        trustedBotSlow: { count: 45, banAt: 65, windowMs: 5 * 60_000 },
      }),
      channelCreate: Object.freeze({
        fast: { count: 5, banAt: 8, windowMs: 10_000 },
        slow: { count: 12, banAt: 18, windowMs: 2 * 60_000 },
      }),
      roleCreate: Object.freeze({
        fast: { count: 5, banAt: 8, windowMs: 10_000 },
        slow: { count: 12, banAt: 18, windowMs: 2 * 60_000 },
      }),
      webhookCreate: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 15_000 },
        slow: { count: 8, banAt: 12, windowMs: 5 * 60_000 },
      }),
      webhookDelete: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 15_000 },
        slow: { count: 8, banAt: 12, windowMs: 5 * 60_000 },
      }),
      threadDelete: Object.freeze({
        fast: { count: 5, banAt: 8, windowMs: 15_000 },
        slow: { count: 10, banAt: 16, windowMs: 5 * 60_000 },
      }),
      channelOverwriteDelete: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 15_000 },
        slow: { count: 8, banAt: 12, windowMs: 5 * 60_000 },
      }),
      inviteCreate: Object.freeze({
        fast: { count: 6, banAt: 10, windowMs: 15_000 },
        slow: { count: 14, banAt: 22, windowMs: 5 * 60_000 },
      }),
      inviteDelete: Object.freeze({
        fast: { count: 6, banAt: 10, windowMs: 15_000 },
        slow: { count: 14, banAt: 22, windowMs: 5 * 60_000 },
      }),
      scheduledEventDelete: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 15_000 },
        slow: { count: 8, banAt: 12, windowMs: 5 * 60_000 },
      }),
      memberDisconnect: Object.freeze({
        fast: { count: 6, banAt: 10, windowMs: 10_000 },
        slow: { count: 14, banAt: 22, windowMs: 2 * 60_000 },
      }),
      memberMove: Object.freeze({
        fast: { count: 8, banAt: 14, windowMs: 10_000 },
        slow: { count: 18, banAt: 28, windowMs: 2 * 60_000 },
      }),
      emojiDelete: Object.freeze({
        fast: { count: 6, banAt: 10, windowMs: 15_000 },
        slow: { count: 12, banAt: 20, windowMs: 5 * 60_000 },
      }),
      stickerDelete: Object.freeze({
        fast: { count: 6, banAt: 10, windowMs: 15_000 },
        slow: { count: 12, banAt: 20, windowMs: 5 * 60_000 },
      }),
      massLockdownDeny: Object.freeze({
        fast: { count: 4, banAt: 6, windowMs: 15_000 },
        slow: { count: 8, banAt: 12, windowMs: 2 * 60_000 },
      }),
      massRename: Object.freeze({
        fast: { count: 5, banAt: 8, windowMs: 15_000 },
        slow: { count: 10, banAt: 16, windowMs: 2 * 60_000 },
      }),
    }),
  }),

  // Isolated exponential-decay heat lanes (never mixes normal chat with nuke/raid math).
  HEAT: Object.freeze({
    ENABLED: true,
    CREDITED_TARGET_TTL_MS: 15_000,
    VERIFIED_BOT_MOD_SCALE: 0.5,
    ACTOR_NUKE: Object.freeze({
      // 120s half-life catches slow-drip attacks even at ~110s spacing while allowing spaced cleanup.
      HALF_LIFE_MS: 120_000,
      MAX: 220,
      QUARANTINE_AT: 72,
      BAN_AT: 100,
    }),
    GUILD_NUKE: Object.freeze({
      HALF_LIFE_MS: 45_000,
      MAX: 320,
      HEIGHTENED_AT: 65,
      LOCKDOWN_QUARANTINE_AT: 110,
      LOCKDOWN_BAN_AT: 175,
      CONTRIBUTOR_WINDOW_MS: 60_000,
      HEAVY_CONTRIBUTOR_HEAT: 40,
      HEAVY_CONTRIBUTOR_COUNT: 2,
    }),
    ACTOR_SPAM: Object.freeze({
      HALF_LIFE_MS: 30_000,
      MAX: 160,
      TIMEOUT_AT: 65,
    }),
    NUKE_WEIGHTS: Object.freeze({
      channelDelete: 40,
      roleDelete: 40,
      rolePermGrant: 45,
      overwriteGrant: 45,
      memberRoleEscalation: 45,
      guildDowngrade: 40,
      autoModTamper: 35,
      webhookCreate: 25,
      webhookDelete: 20,
      threadDelete: 15,
      channelOverwriteDelete: 20,
      massLockdownDeny: 22,
      massRename: 16,
      botAddBurst: 30,
      memberBan: 20,
      memberKick: 15,
      memberDisconnect: 12,
      memberMove: 10,
      channelCreate: 12,
      roleCreate: 12,
      inviteCreate: 10,
      inviteDelete: 10,
      scheduledEventDelete: 18,
      emojiDelete: 10,
      stickerDelete: 10,
    }),
    SPAM_WEIGHTS: Object.freeze({
      invite: 35,
      everyone: 40,
      maskedLink: 35,
      massMention: 30,
      duplicate: 35,
      crossChannelDupe: 35,
    }),
  }),

  ESCALATION: Object.freeze({
    FRESH_BOT_AGE_MS: 7 * 24 * 3600_000,
    BOT_ADD_BURST_COUNT: 2,
    BOT_ADD_BURST_WINDOW_MS: 30_000,
    AUTOMOD_DELETE_QUARANTINE_COUNT: 2,
    AUTOMOD_WINDOW_MS: 5 * 60_000,
    PERM_ESCALATION_BAN_COUNT: 2,
    PERM_ESCALATION_WINDOW_MS: 30_000,
    GUILD_HIJACK_BAN_COUNT: 2,
    GUILD_HIJACK_WINDOW_MS: 60_000,
  }),

  RAID: Object.freeze({
    JOIN_WINDOW_MS: 15_000,
    SLOW_JOIN_WINDOW_MS: 60_000,
    SLOW_JOIN_MIN_THRESHOLD: 12,
    JOIN_MIN_THRESHOLD: 6,
    JOIN_MAX_THRESHOLD: 40,
    EMA_MULTIPLIER: 3.5,
    EMA_MIN_FLOOR: 6,
    EMA_ALPHA: 0.12,
    EMA_MAX_CAP_PER_MIN: 120,
    NEW_ACC_BAN_MS: 6 * 3600_000,
    NEW_ACC_KICK_MS: 48 * 3600_000,
    YOUNG_ACC_MS: 7 * 24 * 3600_000,
    SHARED_AVATAR_THRESHOLD: 3,
    CREATED_CLUSTER_COUNT: 4,
    CREATED_CLUSTER_SPAN_MS: 10 * 60_000,
    PREFIX_CLUSTER_COUNT: 4,
    DEFAULT_AVATAR_RATIO_BOOST: 0.65,
    AGED_JOIN_TIMEOUT_MS: 10 * 60_000,
    INCIDENT_LOCK_DURATION_MS: 30 * 60_000,
    INCIDENT_MATCH_TOLERANCE_MS: 5_000,
    ACTION_CONCURRENCY: 4,
  }),

  SPAM: Object.freeze({
    USER_FLOOD_COUNT: 7,
    USER_FLOOD_WINDOW_MS: 4_000,
    USER_DUPE_COUNT: 4,
    USER_DUPE_WINDOW_MS: 12_000,
    USER_INVITE_COUNT: 2,
    USER_INVITE_WINDOW_MS: 20_000,
    CROSS_CHANNEL_DUPE_COUNT: 3,
    CROSS_CHANNEL_WINDOW_MS: 15_000,
    MASS_MENTION_PER_MSG: 5,
    MASS_MENTION_WINDOW_COUNT: 2,
    MASS_MENTION_WINDOW_MS: 10_000,
    NEW_JOINER_TENURE_MS: 10 * 60_000,
    NEW_JOINER_INVITE_COUNT: 1,
    OLD_UNCACHED_EDIT_MS: 10 * 60_000,
    WEBHOOK_APP_FLOOD_COUNT: 10,
    WEBHOOK_APP_FLOOD_WINDOW_MS: 4_000,
    WEBHOOK_APP_EVERYONE_COUNT: 4,
    WEBHOOK_APP_EVERYONE_WINDOW_MS: 6_000,
    MSG_ID_RING_TTL_MS: 30_000,
    MAX_TRACKED_CHANNELS_PER_ACTOR: 6,
    BOT_SPAM_COUNT: 5,
    BOT_SPAM_WINDOW_MS: 8_000,
    BOT_FLOOD_COUNT: 12,
    BOT_FLOOD_WINDOW_MS: 5_000,
    WEBHOOK_FRESH_AGE_MS: 5 * 60_000,
    WEBHOOK_ABUSE_COUNT: 3,
    WEBHOOK_ABUSE_WINDOW_MS: 10_000,
    WEBHOOK_FLOOD_COUNT: 8,
    WEBHOOK_FLOOD_WINDOW_MS: 4_000,
    OWNER_WEBHOOK_HIJACK_COUNT: 4,
    OWNER_WEBHOOK_HIJACK_WINDOW_MS: 6_000,
    FOLLOWER_FLOOD_COUNT: 10,
    FOLLOWER_FLOOD_WINDOW_MS: 5_000,
    TIMEOUT_LADDER_MS: Object.freeze([60_000, 10 * 60_000, 60 * 60_000]),
    EXT_APP_USER_FLOOD_COUNT: 4,
    EXT_APP_PROBATION_FLOOD_COUNT: 3,
    EXT_APP_THREAD_LOCK_USERS: 2,
    EXT_APP_PARENT_LOCK_USERS: 4,
    EXT_APP_LOCK_WINDOW_MS: 30_000,
    EXT_APP_UNLOCK_MS: 10 * 60_000,
  }),

  SLOWMODE: Object.freeze({
    RATE_WINDOW_MS: 5_000,
    CHANGE_COOLDOWN_MS: 12_000,
    RECOVERY_HOLD_MS: 20_000,
    SYNC_GRACE_MS: 5_000,
    FAIL_BACKOFF_MS: 30_000,
    RAID_FLOOR_TIER: 2,
    TIERS: Object.freeze([
      { tier: 0, msgsPerWindow: 0, slowmode: 0 },
      { tier: 1, msgsPerWindow: 8, slowmode: 5 },
      { tier: 2, msgsPerWindow: 15, slowmode: 15 },
      { tier: 3, msgsPerWindow: 25, slowmode: 60 },
    ]),
  }),

  RECOVERY: Object.freeze({
    CALM_GRACE_MS: 4_000,
    MAX_CHANNELS_PER_TICK: 2,
    MAX_CHANNELS_PER_MIN: 10,
    MAX_OTHER_PER_TICK: 4,
    RETRY_BACKOFF_MS: 10_000,
    MAX_RETRIES: 3,
    CHANNEL_DUPLICATE_WINDOW_MS: 60_000,
    SHUTDOWN_RESTORE_TIMEOUT_MS: 4_000,
  }),
});

module.exports = {
  DISCORD_EPOCH_MS,
  DANGEROUS_PERMS,
  CRITICAL_ESCALATION_PERMS,
  DANGEROUS_PERM_NAMES,
  ENUMS,
  POLICY,
};
