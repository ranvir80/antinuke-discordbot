'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { GuildPosture } = require('../src/engines/posture');
const { RiskHeatTracker } = require('../src/engines/riskHeat');
const { ActorProfiler } = require('../src/discord/profiler');
const { PendingIncidentCorrelator } = require('../src/discord/correlator');
const { WebhookResolver } = require('../src/discord/webhookResolver');
const { AntiNukeEngine } = require('../src/engines/antiNuke');
const { AntiEscalationEngine } = require('../src/engines/antiEscalation');
const { AntiRaidEngine } = require('../src/engines/antiRaid');
const { AntiSpamEngine } = require('../src/engines/antiSpam');
const { SlowmodeController } = require('../src/engines/slowmode');
const { EnforcementCoordinator } = require('../src/enforce/coordinator');
const { createLogger } = require('../src/primitives/logger');
const { POLICY } = require('../src/policy');

test('50,000-event full-stack soak test keeps all maps strictly bounded', () => {
  const logger = createLogger({ level: 'error', sink: () => {} });
  const posture = new GuildPosture();
  const riskHeat = new RiskHeatTracker();
  const profiler = new ActorProfiler();
  const correlator = new PendingIncidentCorrelator();
  const webhooks = new WebhookResolver({ logger });
  const antiNuke = new AntiNukeEngine({ posture, profiler, riskHeat });
  const antiEscalation = new AntiEscalationEngine({ posture, profiler, riskHeat });
  const antiRaid = new AntiRaidEngine({ posture });
  const antiSpam = new AntiSpamEngine({ posture, profiler, riskHeat });
  const slowmode = new SlowmodeController();
  const coordinator = new EnforcementCoordinator({
    actions: {},
    posture,
    logger,
    antiNuke,
  });

  const baseNow = 1_000_000;
  for (let i = 0; i < 50_000; i++) {
    const now = baseNow + i * 50;
    const gId = `g${i % 25}`;
    const uId = `u${i}`;
    const profile = { id: uId, actorType: 'human', isImmune: false, isBot: false, tenureMs: 0, onProbation: false };

    antiSpam.evaluateMessage({
      guildId: gId,
      channelId: `c${i % 50}`,
      msg: { id: `m${i}`, content: `msg ${i}` },
      profile,
      now,
    });
    slowmode.recordMessage(gId, `c${i % 50}`, now);

    if (i % 5 === 0) {
      antiNuke.evaluate({ guildId: gId, category: 'channelCreate', profile, now });
      correlator.attachState(gId, 'channelDelete', `ch${i}`, { snap: { id: `ch${i}` } }, now);
    }
    if (i % 10 === 0) {
      webhooks.recordFromAudit(gId, `wh${i}`, uId, 1, now);
      antiEscalation.evaluateBotAdd({ guildId: gId, botProfile: { ...profile, isBot: true }, now });
      antiRaid.recordJoin({ guildId: gId, memberCount: 500, profile, username: `u${i}`, now });
    }
    if (i % 5000 === 0) {
      correlator.sweep(now);
      webhooks.sweep(now);
      profiler.sweep(now);
      antiNuke.sweep(now);
      antiEscalation.sweep(now);
      riskHeat.sweep(now);
      antiRaid.sweep(now);
      antiSpam.sweep(now);
      slowmode.sweep(now);
      coordinator.sweep(now);
    }
  }

  assert.ok(antiSpam.windows.size <= POLICY.LIMITS.MAX_GUILDS * 1_000);
  assert.ok(antiNuke.windows.size <= POLICY.LIMITS.MAX_GUILDS * 500);
  assert.ok(antiEscalation.windows.size <= POLICY.LIMITS.MAX_GUILDS * 300);
  assert.ok(slowmode.windows.size <= POLICY.LIMITS.MAX_GUILDS * 300);
  assert.ok(correlator.size <= POLICY.LIMITS.MAX_GUILDS * POLICY.LIMITS.CORRELATOR_PER_GUILD);
  assert.ok(webhooks.size <= POLICY.LIMITS.MAX_GUILDS * POLICY.LIMITS.WEBHOOK_CACHE_PER_GUILD);
  assert.ok(profiler.probationCount <= POLICY.LIMITS.MAX_GUILDS * POLICY.LIMITS.PROBATION_PER_GUILD);
  assert.ok(riskHeat.actorNuke.size <= POLICY.LIMITS.MAX_GUILDS * POLICY.LIMITS.HEAT_ACTORS_PER_GUILD);
  assert.ok(riskHeat.guildNuke.size <= POLICY.LIMITS.HEAT_GUILDS);
  assert.ok(riskHeat.actorSpam.size <= POLICY.LIMITS.MAX_GUILDS * POLICY.LIMITS.HEAT_ACTORS_PER_GUILD);
});

test('600-guild LRU pressure keeps riskHeat and PerGuildSlidingWindow strictly capped at MAX_GUILDS', () => {
  const riskHeat = new RiskHeatTracker();
  const antiNuke = new AntiNukeEngine({ posture: new GuildPosture(), profiler: new ActorProfiler(), riskHeat });
  for (let g = 0; g < 600; g++) {
    const guildId = `guild_${g}`;
    riskHeat.recordNukeEvent({ guildId, actorId: 'a1', category: 'channelDelete', targetId: `c${g}`, now: 1000 + g });
    antiNuke.windows.record(guildId, 'k', 1000 + g, 10_000);
  }
  assert.ok(riskHeat._actorNuke.size <= POLICY.LIMITS.MAX_GUILDS);
  assert.ok(antiNuke.windows._guilds.size <= POLICY.LIMITS.MAX_GUILDS);
});
