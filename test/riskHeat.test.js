'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { DecayCounter } = require('../src/primitives/decayCounter');
const { GuildPosture, POSTURES } = require('../src/engines/posture');
const { ActorProfiler } = require('../src/discord/profiler');
const { RiskHeatTracker } = require('../src/engines/riskHeat');
const { AntiNukeEngine } = require('../src/engines/antiNuke');
const { AntiEscalationEngine } = require('../src/engines/antiEscalation');
const { AntiSpamEngine } = require('../src/engines/antiSpam');
const { ENUMS } = require('../src/policy');

function makeHybridStack(opts = {}) {
  const posture = new GuildPosture();
  const profiler = new ActorProfiler(opts);
  const riskHeat = new RiskHeatTracker();
  const antiNuke = new AntiNukeEngine({ posture, profiler, riskHeat });
  const antiEscalation = new AntiEscalationEngine({ posture, profiler, riskHeat });
  const antiSpam = new AntiSpamEngine({ posture, profiler, riskHeat });
  return { posture, profiler, riskHeat, antiNuke, antiEscalation, antiSpam };
}

test('DecayCounter applies exponential half-life decay, max cap, and sweep', () => {
  const dc = new DecayCounter({ halfLifeMs: 1000, max: 100, maxKeys: 10, pruneFloor: 0.5 });
  assert.equal(dc.add('k', 80, 1000), 80);
  assert.equal(dc.add('k', 50, 1000), 100); // clamped to max
  assert.equal(Math.round(dc.read('k', 2000)), 50); // 1 half-life
  assert.equal(Math.round(dc.read('k', 3000)), 25); // 2 half-lives
  dc.sweep(15_000);
  assert.equal(dc.size, 0);
});

test('Hybrid AntiNuke catches fast combo nuke and slow-burn combo while allowing spaced cleanup', () => {
  const { antiNuke, profiler } = makeHybridStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const admin = profiler.profileUserOrMember({
    guild,
    userId: 'a1',
    member: { permissions: { bitfield: ENUMS.PermissionFlagsBits.Administrator } },
  });

  // Fast mixed-action combo: each single-category window is still at 1!
  assert.equal(antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: admin, targetId: 'c1', now: 1000 }).action, 'ALLOW');
  const q = antiNuke.evaluate({ guildId: 'g1', category: 'roleDelete', profile: admin, targetId: 'r1', now: 2000 });
  assert.equal(q.action, 'QUARANTINE');
  assert.equal(q.code, 'NUKE_COMBO_HEAT_roleDelete');
  const b = antiNuke.evaluate({ guildId: 'g1', category: 'webhookCreate', profile: admin, targetId: 'w1', now: 3000 });
  assert.equal(b.action, 'BAN');

  // Slow-burn attack across ~75s still accumulates enough heat to quarantine
  const s1 = antiNuke.evaluate({ guildId: 'g2', category: 'channelDelete', profile: admin, targetId: 'sc1', now: 10_000 });
  const s2 = antiNuke.evaluate({ guildId: 'g2', category: 'roleDelete', profile: admin, targetId: 'sr1', now: 50_000 });
  const s3 = antiNuke.evaluate({ guildId: 'g2', category: 'webhookCreate', profile: admin, targetId: 'sw1', now: 80_000 });
  assert.equal(s1.action, 'ALLOW');
  assert.equal(s2.action, 'ALLOW');
  assert.equal(s3.action, 'QUARANTINE');

  // Legit spaced-out cleanup (2 deletes spaced 2.5m apart) decays below threshold
  assert.equal(antiNuke.evaluate({ guildId: 'g3', category: 'channelDelete', profile: admin, targetId: 'lc1', now: 10_000 }).action, 'ALLOW');
  assert.equal(antiNuke.evaluate({ guildId: 'g3', category: 'channelDelete', profile: admin, targetId: 'lc2', now: 160_000 }).action, 'ALLOW');

  // Legit setup: 3 channelCreate + 2 roleCreate = 60 < 75
  for (let i = 0; i < 3; i++) {
    assert.equal(antiNuke.evaluate({ guildId: 'g4', category: 'channelCreate', profile: admin, targetId: `nc${i}`, now: 1000 + i * 500 }).action, 'ALLOW');
  }
  for (let i = 0; i < 2; i++) {
    assert.equal(antiNuke.evaluate({ guildId: 'g4', category: 'roleCreate', profile: admin, targetId: `nr${i}`, now: 3000 + i * 500 }).action, 'ALLOW');
  }
});

test('Escalation + 1 delete compounds straight to BAN via user-level heat', () => {
  const { antiNuke, antiEscalation, profiler } = makeHybridStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const mod = profiler.profileUserOrMember({ guild, userId: 'mod1' });

  const esc = antiEscalation.evaluatePermEscalation({
    guildId: 'g1',
    profile: mod,
    kind: 'ROLE_PERM_GRANT',
    critical: true,
    now: 1000,
  });
  assert.equal(esc.action, 'QUARANTINE');

  // One delete right after (+40 on top of +45 = 85; +1 more delete -> 125 BAN!)
  antiNuke.evaluate({ guildId: 'g1', category: 'webhookCreate', profile: mod, targetId: 'w1', now: 2000 });
  const ban = antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: mod, targetId: 'c1', now: 3000 });
  assert.equal(ban.action, 'BAN');
});

test('Guild-level heat catches distributed multi-admin attack and punishes contributors', () => {
  const { antiNuke, profiler, posture } = makeHybridStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const a1 = profiler.profileUserOrMember({ guild, userId: 'a1' });
  const a2 = profiler.profileUserOrMember({ guild, userId: 'a2' });
  const a3 = profiler.profileUserOrMember({ guild, userId: 'a3' });

  antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a1, targetId: 'c1', now: 1000 });
  antiNuke.evaluate({ guildId: 'g1', category: 'roleDelete', profile: a2, targetId: 'r1', now: 2000 });
  // Third actor hits guildNukeHeat >= 120 (40 + 40 + 40 = 120 -> LOCKDOWN_QUARANTINE)
  const hit = antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a3, targetId: 'c2', now: 3000 });
  assert.equal(posture.get('g1'), POSTURES.LOCKDOWN);
  assert.equal(hit.action, 'QUARANTINE');
  const ids = new Set(hit.circuitTargets.map((t) => t.actorId));
  assert.ok(ids.has('a1'));
  assert.ok(ids.has('a2'));

  // Escalate past LOCKDOWN_BAN_AT (190) -> heavy contributor gets BAN
  antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: a1, targetId: 'c3', now: 4000 });
  const severe = antiNuke.evaluate({ guildId: 'g1', category: 'roleDelete', profile: a2, targetId: 'r2', now: 5000 });
  const a1Target = severe.circuitTargets.find((t) => t.actorId === 'a1');
  assert.equal(a1Target.mode, 'BAN');
});

test('Provisional state + matching audit log credit guildNukeHeat ONCE (no double count)', () => {
  const { antiNuke, riskHeat, profiler } = makeHybridStack();
  const guild = { id: 'g1', ownerId: 'owner1' };
  const admin = profiler.profileUserOrMember({ guild, userId: 'a1' });

  const prov = antiNuke.recordProvisionalDestructive('g1', 'channelDelete', 'ch1', 1000);
  assert.equal(prov.guildHeat, 40);
  // Matching audit arrives 50ms later for the exact same ch1
  const res = antiNuke.evaluate({ guildId: 'g1', category: 'channelDelete', profile: admin, targetId: 'ch1', now: 1050 });
  assert.ok(res.guildHeat <= 40.5);
  assert.ok(riskHeat.guildNuke.peek('g1', 1050) <= 40.5);
});

test('Authorized mod bot adds ZERO nuke heat during raid sweep; normal chat adds ZERO spam/nuke heat', () => {
  const { antiNuke, antiSpam, riskHeat, profiler } = makeHybridStack({ trustedBotIds: new Set(['modbot']) });
  const guild = { id: 'g1', ownerId: 'owner1' };
  const modBot = profiler.profileUserOrMember({
    guild,
    user: { id: 'modbot', bot: true, flags: { bitfield: ENUMS.UserFlags.VerifiedBot } },
  });

  for (let i = 0; i < 10; i++) {
    assert.equal(antiNuke.evaluate({ guildId: 'g1', category: 'memberBan', profile: modBot, targetId: `r${i}`, now: 1000 + i * 300 }).action, 'ALLOW');
  }
  assert.equal(riskHeat.actorNuke.peek('g1:modbot', 4000), 0);
  assert.equal(riskHeat.guildNuke.peek('g1', 4000), 0);

  // 500 regular chat messages add 0 spam heat and 0 guild nuke heat
  const human = profiler.profileUserOrMember({ guild, userId: 'u1', member: { joinedTimestamp: 0 }, now: 1000 });
  for (let i = 0; i < 500; i++) {
    antiSpam.evaluateMessage({ guildId: 'g1', channelId: 'c1', msg: { id: `m${i}`, content: `normal chat ${i}` }, profile: human, now: 1000 + i * 1000 });
  }
  assert.equal(riskHeat.actorSpam.peek('g1:u1', 501_000), 0);
  assert.equal(riskHeat.guildNuke.peek('g1', 501_000), 0);

  // Mixed suspicious spam signals trip SPAM_COMBO_HEAT even though each single window is at 1
  const spammer = profiler.profileUserOrMember({ guild, userId: 'sp1', member: { joinedTimestamp: 0 }, now: 1000 });
  assert.equal(
    antiSpam.evaluateMessage({
      guildId: 'g2',
      channelId: 'c1',
      msg: { id: 's1', content: 'join discord.gg/promo' },
      profile: spammer,
      now: 1000,
    }).action,
    'ALLOW'
  );
  const combo = antiSpam.evaluateMessage({
    guildId: 'g2',
    channelId: 'c1',
    msg: { id: 's2', content: 'hey all', mentions: { everyone: true, users: { size: 0 }, roles: { size: 0 } } },
    profile: spammer,
    now: 2000,
  });
  assert.equal(combo.action, 'TIMEOUT_AND_DELETE');
  assert.equal(combo.code, 'SPAM_COMBO_HEAT');
});
