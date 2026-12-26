/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { Client, GatewayIntentBits, Partials, Options, PermissionFlagsBits } = require('discord.js');

const { ENUMS, POLICY } = require('./policy');
const { BoundedMap } = require('./primitives/boundedMap');
const { GuildCapabilities } = require('./discord/capabilities');
const { PendingIncidentCorrelator } = require('./discord/correlator');
const { WebhookResolver } = require('./discord/webhookResolver');
const { GuildSnapshots } = require('./discord/snapshots');
const { ActorProfiler } = require('./discord/profiler');
const {
  diffRolePermissions,
  diffChannelOverwrites,
  diffGuildSettings,
  diffMemberRoles,
  diffAutoModRule,
  isEveryoneLockdownDeny,
} = require('./discord/diffInspector');
const { GuildPosture } = require('./engines/posture');
const { RiskHeatTracker } = require('./engines/riskHeat');
const { AntiNukeEngine } = require('./engines/antiNuke');
const { AntiEscalationEngine } = require('./engines/antiEscalation');
const { AntiRaidEngine } = require('./engines/antiRaid');
const { AntiSpamEngine } = require('./engines/antiSpam');
const { SlowmodeController } = require('./engines/slowmode');
const { createDiscordActions } = require('./enforce/actions');
const { EnforcementCoordinator } = require('./enforce/coordinator');
const {
  AUDIT_TO_NUKE_CATEGORY,
  AUDIT_TO_CORRELATED_CATEGORY,
  extractWebhookTypeFromChanges,
  createCorrelatedHandler,
} = require('./handlers/correlatedEvents');
const { createMessagePipeline } = require('./handlers/messagePipeline');
const { createTickLoop } = require('./handlers/tickLoop');

const AE = ENUMS.AuditLogEvent;

function createGuardBot(config, logger, { clientOverride = null } = {}) {
  const client =
    clientOverride ||
    new Client({
      // Privileged intents required in Developer Portal: GuildMembers, MessageContent.
      intents: [
        GatewayIntentBits.Guilds,
        GatewayIntentBits.GuildMembers,
        GatewayIntentBits.GuildModeration,
        GatewayIntentBits.GuildWebhooks,
        GatewayIntentBits.GuildMessages,
        GatewayIntentBits.MessageContent,
        GatewayIntentBits.AutoModerationConfiguration,
      ],
      partials: [
        Partials.Message,
        Partials.Channel,
        Partials.GuildMember,
        Partials.User,
      ],
      makeCache: Options.cacheWithLimits({
        MessageManager: 0,
        ReactionManager: 0,
        ReactionUserManager: 0,
        PresenceManager: 0,
        VoiceStateManager: 0,
        StageInstanceManager: 0,
        GuildStickerManager: 0,
        GuildEmojiManager: 0,
        BaseGuildEmojiManager: 0,
        GuildScheduledEventManager: 0,
        GuildBanManager: 0,
        GuildInviteManager: 0,
        ThreadMemberManager: 0,
        ApplicationCommandManager: 0,
        ThreadManager: { maxSize: 100 },
        GuildMemberManager: {
          maxSize: 300,
          keepOverLimit: (m) => m.id === m.client.user?.id,
        },
        UserManager: {
          maxSize: 300,
          keepOverLimit: (u) => u.id === u.client.user?.id,
        },
      }),
    });

  const capabilities = new GuildCapabilities();
  const correlator = new PendingIncidentCorrelator();
  const snapshots = new GuildSnapshots();
  const webhooks = new WebhookResolver({ logger, capabilities });
  const profiler = new ActorProfiler({ trustedBotIds: config.trustedBotIds });
  const posture = new GuildPosture();
  const riskHeat = new RiskHeatTracker();
  const antiNuke = new AntiNukeEngine({ posture, profiler, riskHeat });
  const antiEscalation = new AntiEscalationEngine({ posture, profiler, riskHeat });
  const antiRaid = new AntiRaidEngine({ posture });
  const antiSpam = new AntiSpamEngine({ posture, profiler, riskHeat });
  const slowmode = new SlowmodeController();

  const actions = createDiscordActions({ logger, capabilities, dryRun: config.dryRun });
  const coordinator = new EnforcementCoordinator({ actions, posture, logger, antiNuke });
  const lastAuditFallback = new BoundedMap(POLICY.LIMITS.AUDIT_FALLBACK_CACHE, POLICY.AUDIT_FETCH_COOLDOWN_MS * 2);

  let tickTimer = null;
  let tickRunning = false;
  let shuttingDown = false;

  function inferGuildId(eventName, args) {
    const first = args[0];
    const second = args[1];
    if (eventName === 'guildAuditLogEntryCreate') return second?.id || null;
    if (eventName === 'guildCreate' || eventName === 'guildDelete' || eventName === 'guildUpdate') {
      return first?.id || second?.id || null;
    }
    return first?.guildId || first?.guild?.id || second?.guildId || second?.guild?.id || null;
  }

  function safeOn(eventName, handler) {
    client.on(eventName, (...args) => {
      if (shuttingDown) return;
      Promise.resolve()
        .then(() => handler(...args))
        .catch((err) => {
          logger.error(inferGuildId(eventName, args), 'EVENT_HANDLER_ERROR', `error in ${eventName}`, {
            error: err?.message || String(err),
          });
        });
    });
  }

  async function bootstrapGuild(guild) {
    snapshots.bootstrapGuild(guild);
    const me = guild.members?.me || (await actions.exec(guild.id, 'fetchMe', () => guild.members.fetchMe())).value;
    const caps = me ? capabilities.update(guild, me) : null;
    if (caps) {
      const missing = capabilities.missingRecommended(caps);
      if (missing.length) {
        logger.warn(guild.id, 'PERM_AUDIT', 'missing recommended permissions', { missing });
      }
      if (caps.manageGuild && typeof guild.autoModerationRules?.fetch === 'function') {
        const res = await actions.exec(guild.id, 'fetchAutoMod', () => guild.autoModerationRules.fetch());
        if (res.ok && res.value) {
          for (const rule of res.value.values()) snapshots.setAutoModRule(rule);
        }
      }
    }
  }

  async function profileExecutor(guild, executorId, memberHint = null) {
    const member = memberHint || (executorId ? await actions.fetchMember(guild, executorId) : null);
    return profiler.profileUserOrMember({ guild, member, userId: executorId, selfId: client.user?.id });
  }

  async function applyNukeVerdict(guild, verdict, memberHint = null) {
    if (!verdict || verdict.action === 'ALLOW' || verdict.action === 'LOG') return;
    logger.warn(guild.id, verdict.code, `nuke verdict: ${verdict.action}`, {
      executorId: verdict.executorId,
      actorHeat: verdict.actorHeat ?? 0,
      guildHeat: verdict.guildHeat ?? 0,
    });
    await coordinator.stopActor({
      guild,
      userId: verdict.executorId,
      mode: verdict.action === 'BAN' ? 'BAN' : 'QUARANTINE',
      code: verdict.code,
      memberHint,
    });
    if (Array.isArray(verdict.circuitTargets) && verdict.circuitTargets.length > 0) {
      await Promise.allSettled(
        verdict.circuitTargets.map((t) =>
          coordinator.stopActor({
            guild,
            userId: t.actorId,
            mode: t.mode === 'BAN' ? 'BAN' : 'QUARANTINE',
            code: t.mode === 'BAN' ? 'NUKE_GUILD_HEAT_BAN' : 'NUKE_MULTI_ACTOR_CIRCUIT',
          })
        )
      );
    }
  }

  const { resolveSlot } = createCorrelatedHandler({
    correlator,
    snapshots,
    antiNuke,
    antiEscalation,
    coordinator,
    profileExecutor,
    applyNukeVerdict,
    logger,
  });

  const processMessageEvent = createMessagePipeline({
    getSelfId: () => client.user?.id,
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
  });

  async function runRaidBatch(guild, raidVerdict, joiningMember) {
    const targets = raidVerdict.targets || [];
    const chunkSize = POLICY.RAID.ACTION_CONCURRENCY;
    for (let i = 0; i < targets.length; i += chunkSize) {
      const slice = targets.slice(i, i + chunkSize);
      await Promise.allSettled(
        slice.map(async (target) => {
          const targetMember =
            target.userId === joiningMember.id ? joiningMember : await actions.fetchMember(guild, target.userId);
          if (!targetMember || profiler.isImmune(guild, target.userId, client.user?.id)) return;
          if (target.decision === 'BAN') {
            await coordinator.stopActor({
              guild,
              userId: target.userId,
              mode: 'BAN',
              code: raidVerdict.code,
              memberHint: targetMember,
            });
          } else if (target.decision === 'KICK') {
            if (await actions.kickTarget(guild, targetMember, raidVerdict.code)) {
              antiNuke.markKick(guild.id, target.userId);
            }
          } else if (target.decision === 'TIMEOUT') {
            await actions.timeoutTarget(guild, targetMember, POLICY.RAID.AGED_JOIN_TIMEOUT_MS, raidVerdict.code);
          }
        })
      );
    }
  }

  // --- Gateway Event Wiring ---

  client.once('clientReady', async () => {
    logger.info(null, 'READY', `logged in as ${client.user.tag}`, {
      brand: 'Rp Dev Studios (https://ranvirpardeshi.vercel.app)',
      guilds: client.guilds.cache.size,
      dryRun: config.dryRun,
    });
    startTick();
    const guilds = [...client.guilds.cache.values()];
    for (let i = 0; i < guilds.length; i += 4) {
      await Promise.allSettled(guilds.slice(i, i + 4).map((g) => bootstrapGuild(g)));
    }
  });

  safeOn('guildCreate', (guild) => bootstrapGuild(guild));

  safeOn('guildDelete', (guild) => {
    const id = guild.id;
    capabilities.delete(id);
    correlator.deleteByGuild(id);
    snapshots.deleteByGuild(id);
    webhooks.deleteByGuild(id);
    profiler.deleteByGuild(id);
    posture.delete(id);
    riskHeat.deleteByGuild(id);
    antiNuke.deleteByGuild(id);
    antiEscalation.deleteByGuild(id);
    antiRaid.deleteByGuild(id);
    antiSpam.deleteByGuild(id);
    slowmode.deleteByGuild(id);
    coordinator.deleteByGuild(id);
    lastAuditFallback.deleteByPrefix(`${id}:`);
  });

  safeOn('channelCreate', (channel) => {
    if (channel?.guildId) snapshots.setChannel(channel);
  });

  safeOn('channelDelete', async (channel) => {
    if (!channel?.guildId) return;
    const snap = snapshots.deleteChannel(channel.guildId, channel.id) || null;
    antiSpam.deleteByChannel(channel.guildId, channel.id);
    slowmode.deleteByChannel(channel.guildId, channel.id);

    const now = Date.now();
    const prov = antiNuke.recordProvisionalDestructive(channel.guildId, 'channelDelete', channel.id, now);
    if (prov.action === 'LOCKDOWN') {
      logger.warn(channel.guildId, prov.code, 'provisional circuit breaker triggered', {
        count: prov.count,
        guildHeat: prov.guildHeat,
      });
    }

    const { slot, isComplete } = correlator.attachState(channel.guildId, 'channelDelete', channel.id, { snap }, now);
    if (isComplete && channel.guild) {
      await resolveSlot(channel.guild, 'channelDelete', channel.id, slot, now);
    }
  });

  safeOn('channelUpdate', async (_oldCh, newCh) => {
    if (!newCh?.guildId) return;
    const oldSnap = snapshots.getChannel(newCh.guildId, newCh.id);
    const newSnap = snapshots.setChannel(newCh);
    const diff = diffChannelOverwrites(oldSnap, newSnap);
    if (diff.classification === 'escalation') {
      // Key each escalated overwrite independently so concurrent edits never collide.
      for (const esc of diff.escalations) {
        const slotTarget = esc.targetId ? `${newCh.id}:${esc.targetId}` : newCh.id;
        const { slot, isComplete } = correlator.attachState(newCh.guildId, 'channelOverwrite', slotTarget, {
          oldSnap,
          newSnap,
          diff: { classification: 'escalation', escalations: [esc], source: diff.source },
        });
        if (isComplete && newCh.guild) {
          await resolveSlot(newCh.guild, 'channelOverwrite', slotTarget, slot);
        }
      }
    }

    // Check reverse-nuke independently (NOT else-if) so simultaneous allow+deny cannot bypass!
    const reverseDenyMask =
      PermissionFlagsBits.ViewChannel |
      PermissionFlagsBits.SendMessages |
      PermissionFlagsBits.SendMessagesInThreads |
      PermissionFlagsBits.Connect;
    let reverseKind = null;
    if (oldSnap && newSnap && isEveryoneLockdownDeny(oldSnap, newSnap, newCh.guildId, reverseDenyMask)) {
      reverseKind = 'massLockdownDeny';
    } else if (oldSnap && newSnap && (oldSnap.name !== newSnap.name || oldSnap.topic !== newSnap.topic)) {
      reverseKind = 'massRename';
    }
    if (reverseKind) {
      const { slot, isComplete } = correlator.attachState(newCh.guildId, 'channelUpdateReverse', newCh.id, {
        kind: reverseKind,
      });
      if (isComplete && newCh.guild) {
        await resolveSlot(newCh.guild, 'channelUpdateReverse', newCh.id, slot);
      }
    }
  });

  safeOn('roleCreate', (role) => {
    if (role?.guild?.id) snapshots.setRole(role);
  });

  safeOn('roleDelete', async (role) => {
    if (!role?.guild?.id) return;
    snapshots.deleteRole(role.guild.id, role.id);
    const prov = antiNuke.recordProvisionalDestructive(role.guild.id, 'roleDelete', role.id);
    if (prov.action === 'LOCKDOWN') {
      logger.warn(role.guild.id, prov.code, 'provisional circuit breaker triggered', {
        count: prov.count,
        guildHeat: prov.guildHeat,
      });
    }
    const { slot, isComplete } = correlator.attachState(role.guild.id, 'roleDelete', role.id, {});
    if (isComplete) await resolveSlot(role.guild, 'roleDelete', role.id, slot);
  });

  safeOn('roleUpdate', async (_oldRole, newRole) => {
    if (!newRole?.guild?.id) return;
    const guild = newRole.guild;
    const oldSnap = snapshots.getRole(guild.id, newRole.id);
    const newSnap = snapshots.setRole(newRole);
    if (guild.members?.me) capabilities.update(guild, guild.members.me);

    const diff = diffRolePermissions(oldSnap, newSnap);
    if (diff.classification === 'escalation') {
      const { slot, isComplete } = correlator.attachState(guild.id, 'roleUpdate', newRole.id, { oldSnap, newSnap });
      if (isComplete) await resolveSlot(guild, 'roleUpdate', newRole.id, slot);
    } else if (oldSnap && newSnap && oldSnap.name !== newSnap.name) {
      const { slot, isComplete } = correlator.attachState(guild.id, 'channelUpdateReverse', newRole.id, {
        kind: 'massRename',
      });
      if (isComplete) await resolveSlot(guild, 'channelUpdateReverse', newRole.id, slot);
    }
  });

  safeOn('guildUpdate', async (_oldGuild, newGuild) => {
    if (!newGuild?.id) return;
    const oldSnap = snapshots.getGuild(newGuild.id);
    const newSnap = snapshots.setGuild(newGuild);
    const diff = diffGuildSettings(oldSnap, newSnap);
    if (diff.classification === 'escalation') {
      const { slot, isComplete } = correlator.attachState(newGuild.id, 'guildUpdate', newGuild.id, { oldSnap, newSnap });
      if (isComplete) await resolveSlot(newGuild, 'guildUpdate', newGuild.id, slot);
    }
  });

  safeOn('autoModerationRuleCreate', (rule) => snapshots.setAutoModRule(rule));

  safeOn('autoModerationRuleUpdate', async (_oldRule, newRule) => {
    const oldSnap = snapshots.getAutoModRule(newRule.guildId, newRule.id);
    const newSnap = snapshots.setAutoModRule(newRule);
    const diff = diffAutoModRule(oldSnap, newSnap);
    if (diff.classification === 'escalation') {
      const { slot, isComplete } = correlator.attachState(newRule.guildId, 'autoModUpdate', newRule.id, {
        oldSnap,
        newSnap,
        diff,
        ruleSnap: oldSnap,
      });
      if (isComplete && newRule.guild) {
        await resolveSlot(newRule.guild, 'autoModUpdate', newRule.id, slot);
      }
    }
  });

  safeOn('autoModerationRuleDelete', async (rule) => {
    const ruleSnap = snapshots.deleteAutoModRule(rule.guildId, rule.id);
    const { slot, isComplete } = correlator.attachState(rule.guildId, 'autoModDelete', rule.id, { ruleSnap });
    if (isComplete && rule.guild) {
      await resolveSlot(rule.guild, 'autoModDelete', rule.id, slot);
    }
  });

  safeOn('guildBanAdd', (ban) => {
    if (ban?.guild?.id && ban?.user?.id) antiNuke.markBan(ban.guild.id, ban.user.id);
  });

  safeOn('guildMemberUpdate', async (oldMember, newMember) => {
    if (!newMember?.guild?.id) return;
    if (newMember.id === client.user?.id) {
      const caps = capabilities.update(newMember.guild, newMember);
      const missing = capabilities.missingRecommended(caps);
      if (missing.length) {
        logger.warn(newMember.guild.id, 'PERM_AUDIT', 'missing recommended permissions', { missing });
      }
      return;
    }
    // Partial oldMember has an empty roles.cache; never treat existing roles as newly granted!
    if (!oldMember || oldMember.partial) return;
    const oldRoleIds = [...oldMember.roles.cache.keys()];
    const diff = diffMemberRoles(oldRoleIds, [...newMember.roles.cache.keys()], (rid) =>
      newMember.guild.roles.cache.get(rid)
    );
    if (diff.classification === 'escalation') {
      const { slot, isComplete } = correlator.attachState(newMember.guild.id, 'memberRoleUpdate', newMember.id, {
        diff,
      });
      if (isComplete) await resolveSlot(newMember.guild, 'memberRoleUpdate', newMember.id, slot);
    }
  });

  safeOn('guildMemberAdd', async (member) => {
    if (!member?.guild?.id) return;
    const guild = member.guild;
    const now = Date.now();
    const profile = profiler.profileUserOrMember({
      guild,
      member,
      user: member.user,
      selfId: client.user?.id,
      now,
    });

    if (profile.isBot) {
      // Default canReadAudit to true when caps aren't loaded yet so owner bot adds
      // during startup or fresh guildCreate never trigger ESC_BOT_ADD_BURST_NO_AUDIT.
      const caps = capabilities.get(guild.id);
      const canReadAudit = caps ? caps.viewAuditLog : true;
      const verdict = antiEscalation.evaluateBotAdd({
        guildId: guild.id,
        botProfile: profile,
        canReadAudit,
        now,
      });
      logger.info(guild.id, verdict.code, 'bot joined guild', { botId: profile.id, action: verdict.action });
      const { slot, isComplete } = correlator.attachState(
        guild.id,
        'botAdd',
        profile.id,
        { botProfile: profile, member },
        now
      );
      if (verdict.action === 'CONTAIN_BOT') {
        await coordinator.stopActor({
          guild,
          userId: profile.id,
          mode: 'CONTAIN_BOT',
          code: verdict.code,
          memberHint: member,
        });
      } else if (isComplete) {
        await resolveSlot(guild, 'botAdd', profile.id, slot, now);
      }
      return;
    }

    const raidVerdict = antiRaid.recordJoin({
      guildId: guild.id,
      memberCount: guild.memberCount,
      profile,
      username: member.user?.username || '',
      now,
    });

    if (raidVerdict.enableIncidentLock) {
      const current = await actions.fetchCurrentIncidents(guild, { forceRefresh: true });
      const plan = antiRaid.planIncidentLock(guild.id, current, POLICY.RAID.INCIDENT_LOCK_DURATION_MS, now);
      if (plan && (await actions.setIncidentActions(guild, plan.payload, 'RAID_INCIDENT_LOCK'))) {
        antiRaid.commitIncidentLock(guild.id, plan.nextState);
      }
    }

    if (raidVerdict.action === 'RAID_ACTION') {
      await runRaidBatch(guild, raidVerdict, member);
    }
  });

  safeOn('guildMemberRemove', async (member) => {
    if (!member?.guild?.id || !member.id) return;
    const check = antiNuke.recordMemberRemove(member.guild.id, member.id);
    if (check.action !== 'CHECK_PRUNE') return;

    const now = Date.now();
    const key = `${member.guild.id}:${AE.MemberPrune}`;
    if ((lastAuditFallback.peek(key, now) || 0) > now) return;
    lastAuditFallback.set(key, now + POLICY.AUDIT_FETCH_COOLDOWN_MS, POLICY.AUDIT_FETCH_COOLDOWN_MS, now);

    const entries = await actions.fetchAuditLogEntries(member.guild, AE.MemberPrune, 5);
    const fresh = entries.find((e) => now - (e.createdTimestamp ?? 0) <= POLICY.AUDIT_STALE_MS);
    if (fresh?.executorId) {
      const profile = await profileExecutor(member.guild, fresh.executorId);
      const verdict = antiNuke.evaluate({ guildId: member.guild.id, category: 'memberPrune', profile, now });
      await applyNukeVerdict(member.guild, verdict);
    }
  });

  safeOn('guildAuditLogEntryCreate', async (entry, guild) => {
    if (!entry || !guild?.id || !entry.executorId) return;
    const now = Date.now();
    if (entry.createdTimestamp && now - entry.createdTimestamp > POLICY.AUDIT_STALE_MS) return;

    if (entry.action === AE.WebhookCreate && entry.targetId) {
      const realType = extractWebhookTypeFromChanges(entry.changes);
      webhooks.recordFromAudit(guild.id, entry.targetId, entry.executorId, realType, now);
    } else if (entry.action === AE.MemberBanAdd && entry.targetId) {
      antiNuke.markBan(guild.id, entry.targetId, now);
    } else if (entry.action === AE.MemberKick && entry.targetId) {
      antiNuke.markKick(guild.id, entry.targetId, now);
    }

    if (entry.action === AE.ChannelUpdate && entry.targetId) {
      const { slot } = correlator.attachAudit(
        guild.id,
        'channelUpdateReverse',
        entry.targetId,
        { executorId: entry.executorId, changes: entry.changes },
        now
      );
      await resolveSlot(guild, 'channelUpdateReverse', entry.targetId, slot, now);
      return;
    }

    const correlatedCategory = AUDIT_TO_CORRELATED_CATEGORY[entry.action];
    if (correlatedCategory) {
      let targetId = correlatedCategory === 'guildUpdate' ? guild.id : entry.targetId;
      if (correlatedCategory === 'channelOverwrite') {
        const owTargetId = entry.extra?.id ?? entry.options?.id ?? null;
        if (owTargetId) targetId = `${entry.targetId}:${owTargetId}`;
      }
      const { slot } = correlator.attachAudit(
        guild.id,
        correlatedCategory,
        targetId,
        { executorId: entry.executorId, changes: entry.changes, extra: entry.extra, options: entry.options },
        now
      );
      await resolveSlot(guild, correlatedCategory, targetId, slot, now);
      return;
    }

    const category = AUDIT_TO_NUKE_CATEGORY[entry.action];
    if (!category) return;

    const profile = await profileExecutor(guild, entry.executorId);
    const verdict = antiNuke.evaluate({ guildId: guild.id, category, profile, targetId: entry.targetId, now });
    await applyNukeVerdict(guild, verdict);
  });

  safeOn('messageCreate', (msg) => processMessageEvent(msg, false));
  safeOn('messageUpdate', (_oldMsg, newMsg) => processMessageEvent(newMsg, true));

  client.on('error', (err) => logger.error(null, 'CLIENT_ERROR', err?.message || String(err)));
  client.on('warn', (msg) => logger.warn(null, 'CLIENT_WARN', msg));

  const executeTick = createTickLoop({
    client,
    correlator,
    lastAuditFallback,
    actions,
    posture,
    riskHeat,
    antiNuke,
    antiEscalation,
    antiRaid,
    antiSpam,
    slowmode,
    coordinator,
    webhooks,
    profiler,
    resolveSlot,
    logger,
  });

  async function runTick() {
    if (shuttingDown || tickRunning) return;
    tickRunning = true;
    try {
      await executeTick();
    } finally {
      tickRunning = false;
    }
  }

  function startTick() {
    if (tickTimer) return;
    tickTimer = setInterval(() => {
      runTick().catch((err) => logger.error(null, 'TICK_ERROR', err?.message || String(err)));
    }, POLICY.TICK_INTERVAL_MS);
    tickTimer.unref?.();
  }

  async function shutdown(signal) {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info(null, 'SHUTDOWN', `received ${signal}`);
    if (tickTimer) clearInterval(tickTimer);

    const restores = [];
    for (const rec of slowmode.getTrackedChannels()) {
      const guild = client.guilds.cache.get(rec.guildId);
      const ch = guild?.channels?.cache?.get(rec.channelId);
      if (ch && (ch.rateLimitPerUser ?? 0) === rec.lastSetByBot && rec.lastSetByBot !== rec.original) {
        restores.push(actions.setChannelSlowmode(ch, rec.original, 'SHUTDOWN_RESTORE'));
      }
    }
    if (restores.length > 0) {
      await Promise.race([
        Promise.allSettled(restores),
        new Promise((resolve) => setTimeout(resolve, POLICY.RECOVERY.SHUTDOWN_RESTORE_TIMEOUT_MS).unref?.()),
      ]);
    }
    await actions.exec(null, 'destroy', () => client.destroy());
  }

  return {
    client,
    startTick,
    shutdown,
    runTick,
    state: {
      capabilities,
      correlator,
      snapshots,
      webhooks,
      profiler,
      posture,
      riskHeat,
      antiNuke,
      antiEscalation,
      antiRaid,
      antiSpam,
      slowmode,
      coordinator,
    },
  };
}

module.exports = { createGuardBot };
