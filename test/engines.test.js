'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { GuildPosture, POSTURES } = require('../src/engines/posture');
const { RiskHeatTracker } = require('../src/engines/riskHeat');
const { ActorProfiler } = require('../src/discord/profiler');
const { AntiNukeEngine } = require('../src/engines/antiNuke');
const { AntiEscalationEngine } = require('../src/engines/antiEscalation');
const { AntiRaidEngine } = require('../src/engines/antiRaid');
const { AntiSpamEngine } = require('../src/engines/antiSpam');
const { SlowmodeController } = require('../src/engines/slowmode');
const { WebhookResolver } = require('../src/discord/webhookResolver');
const { EnforcementCoordinator } = require('../src/enforce/coordinator');
const { createLogger } = require('../src/primitives/logger');
const { DISCORD_EPOCH_MS, ENUMS, POLICY } = require('../src/policy');

function makeSnowflake(createdAtMs) {
  return String((BigInt(createdAtMs) - DISCORD_EPOCH_MS) << 22n);
}

function makeStack(opts = {}) {
  const posture = new GuildPosture();
  const riskHeat = new RiskHeatTracker();
  const profiler = new ActorProfiler(opts);
  const antiNuke = new AntiNukeEngine({ posture, profiler, riskHeat });
  const antiEscalation = new AntiEscalationEngine({ posture, profiler, riskHeat });
  const antiRaid = new AntiRaidEngine({ posture });
  const antiSpam = new AntiSpamEngine({ posture, profiler, riskHeat });
  const slowmode = new SlowmodeController();
  return { posture, riskHeat, profiler, antiNuke, antiEscalation, antiRaid, antiSpam, slowmode };
}

test('AntiNuke: admin gets NO discount on MemberPrune, blitz delete, or slow-drip delete', () => {
  const { antiNuke, profiler, posture } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const admin = profiler.profileUserOrMember({
    guild,
    userId: 'admin1',
    member: { permissions: { bitfield: ENUMS.PermissionFlagsBits.Administrator } },
  });

  // MemberPrune = 1-strike BAN + LOCKDOWN even for admin
  const prune = antiNuke.evaluate({ guildId: 'g1', category: 'memberPrune', profile: admin, now: 1000 });
  assert.equal(prune.action, 'BAN');
  assert.equal(posture.get('g1'), POSTURES.LOCKDOWN);

  // Separate guild: slow-drip deletes spaced 30s apart (120s half-life quarantines on #2, bans on #3)
  const d1 = antiNuke.evaluate({ guildId: 'g2', category: 'channelDelete', profile: admin, targetId: 'c1', now: 10_000 });
  const d2 = antiNuke.evaluate({ guildId: 'g2', category: 'channelDelete', profile: admin, targetId: 'c2', now: 40_000 });
  const d3 = antiNuke.evaluate({ guildId: 'g2', category: 'channelDelete', profile: admin, targetId: 'c3', now: 70_000 });
  assert.equal(d1.action, 'ALLOW');
  assert.equal(d2.action, 'QUARANTINE');
  assert.equal(d3.action, 'BAN');
});

test('AntiNuke: multi-admin coordinated wave triggers circuit breaker', () => {
  const { antiNuke, profiler, posture } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const a1 = profiler.profileUserOrMember({ guild, userId: 'a1' });
  const a2 = profiler.profileUserOrMember({ guild, userId: 'a2' });
  const a3 = profiler.profileUserOrMember({ guild, userId: 'a3' });

  antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a1, now: 1000 });
  antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a2, now: 1500 });
  antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a3, now: 2000 });
  const v = antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a1, now: 2500 });
  assert.equal(posture.get('g1'), POSTURES.LOCKDOWN);
  assert.notEqual(v.action, 'ALLOW');
  assert.ok(Array.isArray(v.circuitActors) && v.circuitActors.length >= 1);
});

test('AntiNuke: guildMemberRemove deduplicates bans and flags silent prunes', () => {
  const { antiNuke } = makeStack();
  antiNuke.markBan('g1', 'u1', 1000);
  assert.equal(antiNuke.recordMemberRemove('g1', 'u1', 1500).action, 'IGNORE');

  let res;
  for (let i = 0; i < POLICY.NUKE.SILENT_PRUNE_REMOVE_COUNT; i++) {
    res = antiNuke.recordMemberRemove('g1', `p${i}`, 2000 + i * 100);
  }
  assert.equal(res.action, 'CHECK_PRUNE');
});

test('AntiNuke: TRUSTED_BOT_IDS gets wider ban budget, still capped on channelDelete', () => {
  const { antiNuke, profiler } = makeStack({ trustedBotIds: new Set(['modbot']) });
  const guild = { id: 'g1', ownerId: 'owner1' };
  const bot = profiler.profileUserOrMember({
    guild,
    user: { id: 'modbot', bot: true, flags: { bitfield: ENUMS.UserFlags.VerifiedBot } },
  });

  // 10 bans in 5s allowed for trusted mod bot
  for (let i = 0; i < 10; i++) {
    assert.equal(antiNuke.evaluate({ guildId: 'g1', category: 'memberBan', profile: bot, now: 1000 + i * 400 }).action, 'ALLOW');
  }
  // 2 channel deletes still trigger quarantine
  antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: bot, now: 10_000 });
  assert.equal(antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: bot, now: 11_000 }).action, 'QUARANTINE');
});

test('AntiEscalation: BotAdd distinguishes owner, fresh non-owner admin bot, and burst', () => {
  const { antiEscalation, profiler } = makeStack();
  const now = Date.UTC(2026, 11, 26);
  const guild = { id: 'g1', ownerId: 'owner1' };

  const freshBot = profiler.profileUserOrMember({
    guild,
    user: { id: makeSnowflake(now - 3600_000), bot: true },
    member: { permissions: { bitfield: ENUMS.PermissionFlagsBits.Administrator } },
    now,
  });
  const owner = profiler.profileUserOrMember({ guild, userId: 'owner1', now });
  const mod = profiler.profileUserOrMember({ guild, userId: 'mod1', now });

  assert.equal(antiEscalation.evaluateBotAdd({ guildId: 'g1', botProfile: freshBot, inviterProfile: owner, now }).action, 'LOG');
  assert.equal(antiEscalation.evaluateBotAdd({ guildId: 'g2', botProfile: freshBot, inviterProfile: mod, now }).action, 'PROBATION');
  // Re-evaluating the EXACT SAME botId must NOT double-count as a burst!
  const sameBot = antiEscalation.evaluateBotAdd({ guildId: 'g2', botProfile: freshBot, inviterProfile: mod, now: now + 500 });
  assert.equal(sameBot.action, 'PROBATION');
  // Second DISTINCT bot added inside 30s = burst!
  const secondBot = profiler.profileUserOrMember({
    guild,
    user: { id: makeSnowflake(now - 1800_000), bot: true },
    member: { permissions: { bitfield: ENUMS.PermissionFlagsBits.Administrator } },
    now,
  });
  const burst = antiEscalation.evaluateBotAdd({ guildId: 'g2', botProfile: secondBot, inviterProfile: mod, now: now + 2000 });
  assert.equal(burst.action, 'CONTAIN_BOT');
  assert.equal(burst.quarantineInviter, true);
});

test('AntiRaid: active chat never triggers raid; mixed-age avatar cluster does retroactively', () => {
  const { antiRaid, antiSpam, profiler, posture } = makeStack();
  const now = Date.UTC(2026, 11, 26);
  const guild = { id: 'g1', ownerId: 'owner1' };

  // 500 messages from regular chatters at 5 msgs/sec -> zero raid triggers
  for (let i = 0; i < 100; i++) {
    const p = profiler.profileUserOrMember({ guild, userId: `u${i % 40}`, member: { joinedTimestamp: now - 86_400_000 * 30 }, now: now + i * 200 });
    antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: `m${i}`, content: `chat message ${i}` }, profile: p, now: now + i * 200 });
  }
  assert.equal(antiRaid.isRaidActive('g1', now + 20_000), false);
  assert.equal(posture.get('g1'), POSTURES.NORMAL);

  // Raid mixing <6h, <48h, and >1y aged accounts sharing an avatar hash
  const ages = [3600_000, 3600_000, 24 * 3600_000, 400 * 86_400_000, 400 * 86_400_000, 400 * 86_400_000];
  let incidentLockCalls = 0;
  const decisions = new Set();
  let last;
  for (let i = 0; i < ages.length; i++) {
    const uid = makeSnowflake(now - ages[i]);
    const p = profiler.profileUserOrMember({
      guild,
      user: { id: uid, avatar: 'clonehash999' },
      now: now + i * 500,
    });
    last = antiRaid.recordJoin({ guildId: 'g1', memberCount: 500, profile: p, username: `raider${i}`, now: now + i * 500 });
    if (last.enableIncidentLock) incidentLockCalls++;
    for (const t of last.targets || []) decisions.add(t.decision);
  }
  assert.equal(last.action, 'RAID_ACTION');
  assert.equal(last.highConfidence, true);
  assert.equal(incidentLockCalls, 1);
  assert.ok(decisions.has('BAN'));
  assert.ok(decisions.has('KICK'));
  assert.ok(decisions.has('TIMEOUT'));
});

test('AntiRaid: incident-actions never clears an admin-extended lock and commits only after REST success', () => {
  const { antiRaid } = makeStack();
  const now = 1_000_000;
  const plan = antiRaid.planIncidentLock('g1', null, 30 * 60_000, now);
  assert.ok(plan.payload.invitesDisabledUntil);
  assert.ok(plan.payload.dmsDisabledUntil);
  // Not committed yet -> no lock state stored
  assert.equal(antiRaid.getIncidentLockState('g1'), null);
  antiRaid.commitIncidentLock('g1', plan.nextState);

  // Simulate admin extending invitesDisabledUntil by 2 hours while dms stays bot-owned
  const lift = antiRaid.planIncidentLift('g1', {
    invitesDisabledUntil: new Date(now + 120 * 60_000).toISOString(),
    dmsDisabledUntil: plan.payload.dmsDisabledUntil,
  });
  assert.equal('invitesDisabledUntil' in lift, false);
  assert.equal(lift.dmsDisabledUntil, null);
  // Still retained until clearIncidentLock() is called after REST succeeds
  assert.ok(antiRaid.getIncidentLockState('g1'));
  antiRaid.clearIncidentLock('g1');
  assert.equal(antiRaid.getIncidentLockState('g1'), null);
});

test('AntiSpam: catches alternating A/B/A/B spam, cross-channel dupes, and edit-injected invites', () => {
  const { antiSpam, profiler } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const user = profiler.profileUserOrMember({ guild, userId: 'u1', member: { joinedTimestamp: 0 }, now: 10_000 });

  // Alternating A / B / A / B / A
  const seq = ['buy cheap', 'click now', 'buy cheap', 'click now', 'buy cheap'];
  let res;
  for (let i = 0; i < seq.length; i++) {
    res = antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: `m${i}`, content: seq[i] }, profile: user, now: 10_000 + i * 1000 });
  }
  assert.equal(res.action, 'TIMEOUT_AND_DELETE');
  assert.ok(res.code === 'SPAM_DUPLICATE_BURST' || res.code === 'SPAM_COMBO_HEAT');
  assert.ok(res.deleteMessageIds.length >= 4);

  // Cross-channel duplicate spam
  const user2 = profiler.profileUserOrMember({ guild, userId: 'u2', member: { joinedTimestamp: 0 }, now: 10_000 });
  antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: 'x1', content: 'same spam text' }, profile: user2, now: 10_000 });
  antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c2', msg: { id: 'x2', content: 'same spam text' }, profile: user2, now: 11_000 });
  const cross = antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c3', msg: { id: 'x3', content: 'same spam text' }, profile: user2, now: 12_000 });
  assert.equal(cross.code, 'SPAM_CROSS_CHANNEL_DUPE');

  // Edit benign -> invite caught immediately
  const user3 = profiler.profileUserOrMember({ guild, userId: 'u3', member: { joinedTimestamp: 0 }, now: 10_000 });
  antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: 'e1', content: 'nice weather' }, profile: user3, now: 10_000 });
  const editHit = antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: 'e1', content: 'discord.gg/scamlink' }, profile: user3, isEdit: true, now: 11_000 });
  assert.equal(editHit.action, 'TIMEOUT_AND_DELETE');
  assert.equal(editHit.code, 'SPAM_EDIT_INJECTED_THREAT');
});

test('WebhookResolver coalesces 50 unseen calls into 1 REST fetch; AntiSpam handles follower & hijacked owner webhook', async () => {
  let fetches = 0;
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    fetchWebhooks: async () => {
      fetches++;
      return new Map([
        ['wh1', { id: 'wh1', type: ENUMS.WebhookType.Incoming, owner: { id: 'attacker1' }, channelId: 'c1' }],
      ]);
    },
  };
  const resolver = new WebhookResolver({ logger: createLogger({ level: 'error', sink: () => {} }) });
  await Promise.all(Array.from({ length: 50 }, () => resolver.resolve(guild, 'wh1')));
  assert.equal(fetches, 1);

  const { antiSpam, profiler } = makeStack();
  const follower = profiler.profileWebhook({
    guild,
    webhookMeta: { id: makeSnowflake(Date.now() - 86_400_000), type: ENUMS.WebhookType.ChannelFollower, ownerId: 'mod1' },
  });
  assert.equal(antiSpam.evaluateWebhookMessage({ guildId: 'g1', channelId: 'c1', msg: { id: 'f1', content: '@everyone discord.gg/news' }, whProfile: follower }).action, 'ALLOW');

  // Owner webhook hijacked with rapid @everyone flood -> burst deleted + alert, webhook kept
  const ownerWh = profiler.profileWebhook({
    guild,
    webhookMeta: { id: makeSnowflake(Date.now() - 86_400_000), type: ENUMS.WebhookType.Incoming, ownerId: 'owner1' },
  });
  let out;
  for (let i = 0; i < POLICY.SPAM.OWNER_WEBHOOK_HIJACK_COUNT; i++) {
    out = antiSpam.evaluateWebhookMessage({ guildId: 'g1', channelId: 'c1', msg: { id: `ow${i}`, content: '@everyone free crypto' }, whProfile: ownerWh, now: 1000 + i * 300 });
  }
  assert.equal(out.action, 'DELETE_WH_BURST');
  assert.equal(out.deleteWebhook, false);
  assert.equal(out.alertOwner, true);
});

test('External app escalation is surgical and restores locks via tick', () => {
  const { antiSpam, profiler } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const makeUser = (id) => profiler.profileUserOrMember({ guild, userId: id });

  // Single abuser in thread: deletes + timeouts user, does NOT lock thread or parent
  const v1 = antiSpam.evaluateExternalAppMessage({
    guildId: 'g1', channelId: 't1', parentChannelId: 'p1', isThread: true,
    msg: { id: 'e1', content: 'discord.gg/spam' }, invokerProfile: makeUser('u1'), now: 1000,
  });
  assert.equal(v1.lockThread, false);
  assert.equal(v1.lockParent, false);

  // Second distinct abuser in same thread -> locks thread ONLY, parent untouched
  const v2 = antiSpam.evaluateExternalAppMessage({
    guildId: 'g1', channelId: 't1', parentChannelId: 'p1', isThread: true,
    msg: { id: 'e2', content: 'discord.gg/spam' }, invokerProfile: makeUser('u2'), now: 2000,
  });
  assert.equal(v2.lockThread, true);
  assert.equal(v2.lockParent, false);

  // 4 distinct abusers across parent -> last-resort parent lock
  antiSpam.evaluateExternalAppMessage({
    guildId: 'g1', channelId: 't2', parentChannelId: 'p1', isThread: true,
    msg: { id: 'e3', content: 'discord.gg/spam' }, invokerProfile: makeUser('u3'), now: 3000,
  });
  const v4 = antiSpam.evaluateExternalAppMessage({
    guildId: 'g1', channelId: 't2', parentChannelId: 'p1', isThread: true,
    msg: { id: 'e4', content: 'discord.gg/spam' }, invokerProfile: makeUser('u4'), now: 4000,
  });
  assert.equal(v4.lockParent, true);

  // Pagination edit ignored
  const pag = antiSpam.evaluateExternalAppMessage({
    guildId: 'g1', channelId: 't1', parentChannelId: 'p1', isThread: true,
    msg: { id: 'p_msg', content: 'Page 1/5' }, invokerProfile: makeUser('u9'), isEdit: false, now: 5000,
  });
  const pagEdit = antiSpam.evaluateExternalAppMessage({
    guildId: 'g1', channelId: 't1', parentChannelId: 'p1', isThread: true,
    msg: { id: 'p_msg', content: 'Page 2/5' }, invokerProfile: makeUser('u9'), isEdit: true, now: 6000,
  });
  assert.equal(pag.action, 'ALLOW');
  assert.equal(pagEdit.action, 'ALLOW');
});

test('Slowmode self-heals when quiet, respects manual overrides, and avoids retry storms', () => {
  const sm = new SlowmodeController();
  for (let i = 0; i < 10; i++) sm.recordMessage('g1', 'c1', 1000 + i * 200);
  const up = sm.evaluateChannel({ guildId: 'g1', channelId: 'c1', currentSlowmode: 0, now: 3000 });
  assert.equal(up.desired, 5);
  // Before markApplied, failed attempts back off cleanly
  sm.markFailed('c1', 3000);
  assert.equal(sm.evaluateChannel({ guildId: 'g1', channelId: 'c1', currentSlowmode: 0, now: 5000 }), null);

  sm.markApplied('g1', 'c1', 0, 5, up.tier, 3000);
  // Stale cache inside SYNC_GRACE_MS does NOT falsely drop tracking
  assert.equal(sm.evaluateChannel({ guildId: 'g1', channelId: 'c1', currentSlowmode: 0, now: 4000 }), null);
  assert.equal(sm.getTrackedChannels().length, 1);

  // Quiet channel starts hold timer, then restores
  assert.equal(sm.evaluateChannel({ guildId: 'g1', channelId: 'c1', currentSlowmode: 5, now: 15_000 }), null);
  const restore = sm.evaluateChannel({ guildId: 'g1', channelId: 'c1', currentSlowmode: 5, now: 40_000 });
  assert.equal(restore.isRestore, true);
  assert.equal(restore.desired, 0);

  // Manual staff override after sync grace drops bot tracking immediately
  assert.equal(sm.evaluateChannel({ guildId: 'g1', channelId: 'c1', currentSlowmode: 120, now: 45_000 }), null);
  assert.equal(sm.getTrackedChannels().length, 0);
});

test('EnforcementCoordinator gates P2 shell recreation behind calm grace and caps per tick', async () => {
  const posture = new GuildPosture();
  let recreated = 0;
  const actions = {
    recreateChannelShell: async () => { recreated++; return { ok: true, retryAfterMs: 0 }; },
    revertRolePermissions: async () => ({ ok: true, retryAfterMs: 0 }),
    revertGuildSettings: async () => ({ ok: true, retryAfterMs: 0 }),
    recreateAutoModRule: async () => ({ ok: true, retryAfterMs: 0 }),
  };
  const coord = new EnforcementCoordinator({
    actions,
    posture,
    logger: createLogger({ level: 'error', sink: () => {} }),
  });

  posture.markHostile('g1', POSTURES.LOCKDOWN, 'NUKE', { destructive: true, now: 1000 });
  for (let i = 0; i < 4; i++) {
    coord.enqueueRecovery('g1', { kind: 'recreateChannel', snap: { name: `c${i}` }, code: 'REC' }, 1000);
  }

  // Still inside calm grace -> 0 recreated
  assert.equal(await coord.processRecoveryTick({ id: 'g1' }, 3000), 0);
  // After calm grace -> capped at MAX_CHANNELS_PER_TICK (2)
  assert.equal(await coord.processRecoveryTick({ id: 'g1' }, 6000), 2);
  assert.equal(recreated, 2);
  assert.equal(await coord.processRecoveryTick({ id: 'g1' }, 11_000), 2);
  assert.equal(recreated, 4);
});

test('ActorProfiler never reads own client.application.flags as another bot badge', () => {
  const profiler = new ActorProfiler();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const fakeBot = {
    id: 'otherbot',
    bot: true,
    client: { application: { flags: { bitfield: ENUMS.ApplicationFlags.AutoModBadge } } },
  };
  const profile = profiler.profileUserOrMember({ guild, user: fakeBot });
  assert.equal(profile.hasAutoModBadge, false);

  const explicit = profiler.profileUserOrMember({
    guild,
    user: fakeBot,
    applicationFlags: ENUMS.ApplicationFlags.AutoModBadge,
  });
  assert.equal(explicit.hasAutoModBadge, true);
});

test('EnforcementCoordinator executes revertOverwrite and revertMemberRoles cleanly', async () => {
  const posture = new GuildPosture();
  const calls = [];
  const actions = {
    recreateChannelShell: async () => ({ ok: true, retryAfterMs: 0 }),
    revertRolePermissions: async () => ({ ok: true, retryAfterMs: 0 }),
    revertChannelOverwrite: async (...args) => { calls.push(['overwrite', args[1], args[2]]); return { ok: true, retryAfterMs: 0 }; },
    removeMemberRoles: async (...args) => { calls.push(['memberRoles', args[1], args[2]]); return { ok: true, retryAfterMs: 0 }; },
    revertGuildSettings: async () => ({ ok: true, retryAfterMs: 0 }),
    recreateAutoModRule: async () => ({ ok: true, retryAfterMs: 0 }),
  };
  const coord = new EnforcementCoordinator({
    actions,
    posture,
    logger: createLogger({ level: 'error', sink: () => {} }),
  });

  coord.enqueueRecovery('g1', { kind: 'revertOverwrite', channelId: 'c1', targetId: 'r1', oldAllow: 0n, oldDeny: 0n, type: 0, code: 'ESC' }, 1000);
  coord.enqueueRecovery('g1', { kind: 'revertMemberRoles', memberId: 'u9', roleIds: ['rAdmin'], code: 'ESC' }, 1000);
  const done = await coord.processRecoveryTick({ id: 'g1' }, 6000);
  assert.equal(done, 2);
  assert.deepEqual(calls, [
    ['overwrite', 'c1', 'r1'],
    ['memberRoles', 'u9', ['rAdmin']],
  ]);
});

test('AntiSpam: catches plain-text bot floods and uses compact edit cache', () => {
  const { antiSpam, profiler } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const bot = profiler.profileUserOrMember({ guild, user: { id: 'b1', bot: true } });

  let res;
  for (let i = 0; i < POLICY.SPAM.BOT_FLOOD_COUNT; i++) {
    res = antiSpam.evaluateMessage({
      guildId: 'g1',
      channelId: 'c1',
      msg: { id: `bm${i}`, content: `nuked plain text ${i}` },
      profile: bot,
      now: 10_000 + i * 200,
    });
  }
  assert.equal(res.action, 'BAN_BOT');
  assert.equal(res.code, 'SPAM_BOT_FLOOD');

  // Verify packed metadata does NOT retain raw message content strings
  const cached = antiSpam._recentMsgs.peek('g1', 'bm0', 15_000);
  assert.ok(cached && typeof cached.h === 'string' && typeof cached.f === 'number');
  assert.equal('normalized' in cached, false);
});

test('AntiRaid: snake_case incident-actions and onboarding bypass hardening', () => {
  const { antiRaid, profiler } = makeStack();
  const now = Date.UTC(2026, 11, 26);
  const guild = { id: 'g1', ownerId: 'owner1' };

  const plan = antiRaid.planIncidentLock('g1', {
    invites_disabled_until: new Date(now + 120 * 60_000).toISOString(),
  }, 30 * 60_000, now);
  // Admin snake_case lock is longer -> must NOT overwrite invites_disabled_until
  assert.equal('invitesDisabledUntil' in plan.payload, false);
  assert.ok(plan.payload.dmsDisabledUntil);

  // CompletedOnboarding should NOT bypass a high-confidence avatar-clone raid
  const ages = [3600_000, 3600_000, 3600_000, 3600_000, 3600_000];
  let hit;
  for (let i = 0; i < ages.length; i++) {
    const uid = makeSnowflake(now - ages[i]);
    const p = profiler.profileUserOrMember({
      guild,
      user: { id: uid, avatar: 'samehash' },
      member: { flags: { bitfield: ENUMS.GuildMemberFlags.CompletedOnboarding } },
      now: now + i * 300,
    });
    hit = antiRaid.recordJoin({ guildId: 'g2', memberCount: 500, profile: p, username: `bot${i}`, now: now + i * 300 });
  }
  assert.equal(hit.action, 'RAID_ACTION');
  assert.ok(hit.targets.length >= 5);

  // Sweep removes expired raid state
  antiRaid.sweep(now + POLICY.POSTURE.LOCKDOWN_CALM_EXIT_MS + 60_000);
  assert.equal(antiRaid.isRaidActive('g2', now + POLICY.POSTURE.LOCKDOWN_CALM_EXIT_MS + 60_000), false);
});

test('CONTAIN_BOT strips non-managed dangerous roles and escalates if perms remain', async () => {
  const posture = new GuildPosture();
  const calls = [];
  const actions = {
    fetchMember: async () => ({ id: 'b1' }),
    stripBotIntegrationPerms: async () => { calls.push('stripManaged'); return true; },
    stripDangerousRoles: async () => { calls.push('stripNonManaged'); return { stripped: false, stillDangerous: true }; },
    kickTarget: async () => { calls.push('kick'); return true; },
    banTarget: async () => { calls.push('ban'); return true; },
  };
  const coord = new EnforcementCoordinator({
    actions,
    posture,
    logger: createLogger({ level: 'error', sink: () => {} }),
  });
  const ok = await coord.stopActor({ guild: { id: 'g1', ownerId: 'owner1' }, userId: 'b1', mode: 'CONTAIN_BOT', code: 'ESC' });
  assert.equal(ok, true);
  assert.deepEqual(calls, ['stripManaged', 'stripNonManaged', 'kick']);
});

test('AntiSpam: catches bot edit-to-phish link and guards webhook_app abuse floods', () => {
  const { antiSpam, profiler } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const bot = profiler.profileUserOrMember({ guild, user: { id: 'b1', bot: true } });

  // Bot edits benign messages into non-invite phishing links
  let res;
  for (let i = 0; i < POLICY.SPAM.BOT_SPAM_COUNT; i++) {
    antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: `ph${i}`, content: 'hello' }, profile: bot, now: 1000 + i * 200 });
    res = antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: `ph${i}`, content: 'claim at https://phish.example' }, profile: bot, isEdit: true, now: 1100 + i * 200 });
  }
  assert.equal(res.action, 'BAN_BOT');

  // Application webhook flooding @everyone gets burst-deleted (webhook kept)
  const appWh = profiler.profileWebhook({
    guild,
    webhookMeta: { id: makeSnowflake(Date.now() - 86_400_000), type: ENUMS.WebhookType.Application, ownerId: 'app1' },
  });
  let whRes;
  for (let i = 0; i < POLICY.SPAM.WEBHOOK_APP_EVERYONE_COUNT; i++) {
    whRes = antiSpam.evaluateWebhookMessage({
      guildId: 'g1',
      channelId: 'c1',
      msg: { id: `aw${i}`, content: '@everyone spam' },
      whProfile: appWh,
      now: 2000 + i * 300,
    });
  }
  assert.equal(whRes.action, 'DELETE_WH_BURST');
  assert.equal(whRes.deleteWebhook, false);

  // Application webhook spamming invites also caught
  let whInv;
  for (let i = 0; i < POLICY.SPAM.WEBHOOK_ABUSE_COUNT; i++) {
    whInv = antiSpam.evaluateWebhookMessage({
      guildId: 'g2',
      channelId: 'c1',
      msg: { id: `ai${i}`, content: 'join discord.gg/promo' },
      whProfile: appWh,
      now: 5000 + i * 300,
    });
  }
  assert.equal(whInv.action, 'DELETE_WH_BURST');
  assert.equal(whInv.deleteWebhook, false);

  // Old uncached edit (>10m) injecting an invite MUST still be caught
  const oldMsgId = makeSnowflake(Date.now() - 20 * 60_000);
  const human = profiler.profileUserOrMember({ guild, userId: 'vet1', member: { joinedTimestamp: 0 }, now: Date.now() });
  const oldEdit = antiSpam.evaluateMessage({
    guildId: 'g3',
    channelId: 'c1',
    msg: { id: oldMsgId, content: 'join discord.gg/sneaky' },
    profile: human,
    isEdit: true,
    now: Date.now(),
  });
  assert.equal(oldEdit.action, 'TIMEOUT_AND_DELETE');
  assert.equal(oldEdit.code, 'SPAM_EDIT_INJECTED_THREAT');
});

test('EnforcementCoordinator creates categories (type 4) before child channels', async () => {
  const posture = new GuildPosture();
  const order = [];
  const actions = {
    recreateChannelShell: async (_g, snap) => { order.push(snap.id); return { ok: true, retryAfterMs: 0 }; },
    revertRolePermissions: async () => ({ ok: true, retryAfterMs: 0 }),
    revertChannelOverwrite: async () => ({ ok: true, retryAfterMs: 0 }),
    removeMemberRoles: async () => ({ ok: true, retryAfterMs: 0 }),
    revertGuildSettings: async () => ({ ok: true, retryAfterMs: 0 }),
    recreateAutoModRule: async () => ({ ok: true, retryAfterMs: 0 }),
  };
  const coord = new EnforcementCoordinator({
    actions,
    posture,
    logger: createLogger({ level: 'error', sink: () => {} }),
  });
  coord.enqueueRecovery('g1', { kind: 'recreateChannel', snap: { id: 'child1', type: 0, parentId: 'cat1' }, code: 'REC' }, 1000);
  coord.enqueueRecovery('g1', { kind: 'recreateChannel', snap: { id: 'cat1', type: 4 }, code: 'REC' }, 1000);
  await coord.processRecoveryTick({ id: 'g1' }, 6000);
  assert.deepEqual(order, ['cat1', 'child1']);
});

test('LOCKDOWN never bans bots or times out humans on 1 normal message', () => {
  const { posture, antiSpam, antiNuke, profiler } = makeStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  posture.markHostile('g1', POSTURES.LOCKDOWN, 'TEST_LOCKDOWN', { destructive: true, now: 1000 });

  const human = profiler.profileUserOrMember({ guild, userId: 'u1', member: { joinedTimestamp: 0 }, now: 2000 });
  const bot = profiler.profileUserOrMember({ guild, user: { id: 'b1', bot: true }, now: 2000 });

  assert.equal(
    antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: 'm1', content: 'hello' }, profile: human, now: 2000 }).action,
    'ALLOW'
  );
  assert.equal(
    antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: 'm2', content: 'status ok' }, profile: bot, now: 2000 }).action,
    'ALLOW'
  );
  // AntiNuke banAt honors floor: 2 even in LOCKDOWN
  const b1 = antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: bot, now: 2000 });
  assert.equal(b1.action, 'QUARANTINE');

  // Trusted/verified mod bot banning raiders during LOCKDOWN is NOT clamped to 1
  const { antiNuke: an2, profiler: p2, posture: pos2 } = makeStack({ trustedBotIds: new Set(['modbot']) });
  pos2.markHostile('g2', POSTURES.LOCKDOWN, 'RAID', { destructive: true, now: 1000 });
  const modBot = p2.profileUserOrMember({
    guild: { id: 'g2', ownerId: 'owner1' },
    user: { id: 'modbot', bot: true, flags: { bitfield: ENUMS.UserFlags.VerifiedBot } },
  });
  assert.equal(an2.evaluate({ guildId: 'g2', category: 'memberBan', profile: modBot, now: 2000 }).action, 'ALLOW');
  assert.equal(an2.evaluate({ guildId: 'g2', category: 'memberKick', profile: modBot, now: 2100 }).action, 'ALLOW');
  // Still clamped on channelDelete!
  assert.equal(an2.evaluate({ guildId: 'g2', category: 'channelDelete', profile: modBot, now: 2200 }).action, 'QUARANTINE');
});

test('EnforcementCoordinator deduplicates double-edits keeping earliest pre-attack state', async () => {
  const posture = new GuildPosture();
  const applied = [];
  const actions = {
    revertRolePermissions: async (_g, roleId, oldPerms) => { applied.push(['role', roleId, oldPerms]); return { ok: true, retryAfterMs: 0 }; },
    revertGuildSettings: async (_g, rev) => { applied.push(['guild', rev]); return { ok: true, retryAfterMs: 0 }; },
    revertMemberRoles: async () => ({ ok: true, retryAfterMs: 0 }),
    removeMemberRoles: async (_g, mid, rids) => { applied.push(['member', mid, rids]); return { ok: true, retryAfterMs: 0 }; },
    recreateChannelShell: async () => ({ ok: true, retryAfterMs: 0 }),
    revertChannelOverwrite: async () => ({ ok: true, retryAfterMs: 0 }),
    recreateAutoModRule: async () => ({ ok: true, retryAfterMs: 0 }),
  };
  const coord = new EnforcementCoordinator({
    actions,
    posture,
    logger: createLogger({ level: 'error', sink: () => {} }),
  });

  // Attacker escalates role twice: must revert back to 1n (original), NOT 3n!
  coord.enqueueRecovery('g1', { kind: 'revertRolePerms', roleId: 'r1', oldPerms: 1n, code: 'E1' }, 1000);
  coord.enqueueRecovery('g1', { kind: 'revertRolePerms', roleId: 'r1', oldPerms: 3n, code: 'E2' }, 1500);
  // Guild settings edited twice: keep earliest verificationLevel=3 and merge vanityURLCode!
  coord.enqueueRecovery('g1', { kind: 'revertGuild', revert: { verificationLevel: 3 }, code: 'G1' }, 1000);
  coord.enqueueRecovery('g1', { kind: 'revertGuild', revert: { verificationLevel: 1, vanityURLCode: 'orig' }, code: 'G2' }, 1500);
  // Member roles unioned
  coord.enqueueRecovery('g1', { kind: 'revertMemberRoles', memberId: 'u1', roleIds: ['rA'], code: 'M1' }, 1000);
  coord.enqueueRecovery('g1', { kind: 'revertMemberRoles', memberId: 'u1', roleIds: ['rB'], code: 'M2' }, 1500);

  await coord.processRecoveryTick({ id: 'g1' }, 6000);
  assert.deepEqual(applied, [
    ['role', 'r1', 1n],
    ['guild', { verificationLevel: 3, vanityURLCode: 'orig' }],
    ['member', 'u1', ['rA', 'rB']],
  ]);
});
