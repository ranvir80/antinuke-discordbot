'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { Collection, GuildMemberFlags, PermissionFlagsBits, AuditLogEvent, WebhookType } = require('discord.js');
const { createGuardBot } = require('../src/bot');
const { createLogger } = require('../src/primitives/logger');
const { ENUMS, DISCORD_EPOCH_MS } = require('../src/policy');

function makeSnowflake(ms) {
  return String((BigInt(ms) - DISCORD_EPOCH_MS) << 22n);
}

class FakeClient extends EventEmitter {
  constructor() {
    super();
    this.user = { id: 'selfbot', tag: 'AntinukeBot#0001' };
    this.guilds = { cache: new Map() };
    this.rest = { patch: async () => {}, put: async () => {}, delete: async () => {} };
  }
  destroy() {}
}

function makeBot(dryRun = true) {
  const client = new FakeClient();
  const logger = createLogger({ level: 'error', dryRun, sink: () => {} });
  const bot = createGuardBot({ dryRun, trustedBotIds: new Set() }, logger, { clientOverride: client });
  return { client, bot };
}

test('Policy GuildMemberFlags match exact discord.js v14.29.0 values', () => {
  assert.equal(ENUMS.GuildMemberFlags.AutoModQuarantinedGuildTag, GuildMemberFlags.AutoModQuarantinedGuildTag);
  assert.equal(ENUMS.GuildMemberFlags.AutoModQuarantinedGuildTag, 1024);
  assert.notEqual(ENUMS.GuildMemberFlags.AutoModQuarantinedGuildTag, GuildMemberFlags.DmSettingsUpsellAcknowledged);
});

test('Integration: single non-owner BotAdd does NOT double-count as burst; owner 2-bot burst allowed', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    members: {
      cache: new Map(),
      fetch: async (id) => ({ id, user: { id, bot: id.startsWith('b') }, permissions: { bitfield: PermissionFlagsBits.Administrator }, roles: { cache: new Map() } }),
    },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('g1', guild);

  const b1 = makeSnowflake(now - 3600_000);
  client.emit('guildMemberAdd', { id: b1, guild, user: { id: b1, bot: true }, permissions: { bitfield: PermissionFlagsBits.Administrator }, roles: { cache: new Map() } });
  client.emit('guildAuditLogEntryCreate', { action: AuditLogEvent.BotAdd, targetId: b1, executorId: 'mod1', createdTimestamp: now }, guild);
  await new Promise((r) => setImmediate(r));
  // Single bot by mod1 should put bot on probation — NOT kick/ban via burst!
  assert.ok(bot.state.profiler.getProbation('g1', b1));
  assert.equal(bot.state.profiler.getProbation('g1', 'mod1'), null);

  // Owner adding 2 bots in 30s must NOT trigger burst quarantine
  const b2 = makeSnowflake(now - 1000_000);
  const b3 = makeSnowflake(now - 900_000);
  client.emit('guildMemberAdd', { id: b2, guild, user: { id: b2, bot: true }, permissions: { bitfield: PermissionFlagsBits.Administrator }, roles: { cache: new Map() } });
  client.emit('guildAuditLogEntryCreate', { action: AuditLogEvent.BotAdd, targetId: b2, executorId: 'owner1', createdTimestamp: now }, guild);
  client.emit('guildMemberAdd', { id: b3, guild, user: { id: b3, bot: true }, permissions: { bitfield: PermissionFlagsBits.Administrator }, roles: { cache: new Map() } });
  client.emit('guildAuditLogEntryCreate', { action: AuditLogEvent.BotAdd, targetId: b3, executorId: 'owner1', createdTimestamp: now }, guild);
  await new Promise((r) => setImmediate(r));
  assert.equal(bot.state.profiler.getProbation('g1', 'owner1'), null);
});

test('Integration: partial oldMember in guildMemberUpdate does NOT false-flag staff roles', async () => {
  const { client, bot } = makeBot(true);
  const adminRole = { id: 'rAdmin', name: 'Admin', permissions: { bitfield: PermissionFlagsBits.Administrator }, managed: false };
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    roles: { cache: new Map([['rAdmin', adminRole]]) },
    members: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('g1', guild);

  client.emit(
    'guildMemberUpdate',
    { id: 'staff1', guild, partial: true, roles: { cache: new Map() } },
    { id: 'staff1', guild, partial: false, roles: { cache: new Map([['rAdmin', adminRole]]) } }
  );
  await new Promise((r) => setImmediate(r));
  // Correlator must NOT have opened a false memberRoleUpdate escalation slot
  assert.equal(bot.state.correlator.size, 0);
});

test('Integration: AE.WebhookCreate preserves ChannelFollower type and audit-first channelDelete recovers snap', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async (id) => ({ id, user: { id }, roles: { cache: new Collection() } }) },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('g1', guild);

  client.emit(
    'guildAuditLogEntryCreate',
    {
      action: AuditLogEvent.WebhookCreate,
      targetId: 'whFollower1',
      executorId: 'mod1',
      changes: [{ key: 'type', new: WebhookType.ChannelFollower }],
      createdTimestamp: now,
    },
    guild
  );
  await new Promise((r) => setImmediate(r));
  assert.equal(bot.state.webhooks.getCached('whFollower1').type, WebhookType.ChannelFollower);

  // Audit-first channelDelete race: audit arrives BEFORE channelDelete event
  bot.state.snapshots.setChannel({ id: 'ch9', guildId: 'g1', name: 'general', type: 0 });
  client.emit(
    'guildAuditLogEntryCreate',
    { action: AuditLogEvent.ChannelDelete, targetId: 'ch9', executorId: 'nuker1', createdTimestamp: now },
    guild
  );
  await new Promise((r) => setImmediate(r));
  assert.equal(bot.state.coordinator.isRecoveryEmpty('g1'), true);

  client.emit('channelDelete', { id: 'ch9', guildId: 'g1', guild });
  await new Promise((r) => setImmediate(r));
  // Snapshot recovery MUST have been enqueued once channelDelete arrived!
  assert.equal(bot.state.coordinator.isRecoveryEmpty('g1'), false);
});

test('Integration: benign autoModUpdate does NOT trigger escalation', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async (id) => ({ id, user: { id }, roles: { cache: new Collection() } }) },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  bot.state.snapshots.setAutoModRule({
    id: 'am1',
    guildId: 'g1',
    name: 'Swear Filter',
    enabled: true,
    actions: [{ type: 1 }],
    triggerMetadata: { keywordFilter: ['bad1'] },
  });
  client.emit(
    'autoModerationRuleUpdate',
    {},
    {
      id: 'am1',
      guildId: 'g1',
      guild,
      name: 'Swear Filter (fixed typo)',
      enabled: true,
      actions: [{ type: 1 }],
      triggerMetadata: { keywordFilter: ['bad1', 'bad2'] },
    }
  );
  client.emit(
    'guildAuditLogEntryCreate',
    { action: AuditLogEvent.AutoModerationRuleUpdate, targetId: 'am1', executorId: 'mod1', changes: [], createdTimestamp: now },
    guild
  );
  await new Promise((r) => setImmediate(r));
  assert.equal(bot.state.profiler.getProbation('g1', 'mod1'), null);
});

test('Integration: audit-first autoModUpdate keyword-clear does NOT burn claimAudit before state arrives', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async (id) => ({ id, user: { id }, roles: { cache: new Collection() } }) },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('g1', guild);
  bot.state.snapshots.setAutoModRule({
    id: 'am2',
    guildId: 'g1',
    name: 'Scam Filter',
    enabled: true,
    actions: [{ type: 1 }],
    triggerMetadata: { keywordFilter: ['scam', 'phish'] },
  });

  // Audit arrives FIRST with no keyword field in changes
  client.emit(
    'guildAuditLogEntryCreate',
    { action: AuditLogEvent.AutoModerationRuleUpdate, targetId: 'am2', executorId: 'badmod', changes: [], createdTimestamp: now },
    guild
  );
  await new Promise((r) => setImmediate(r));
  assert.equal(bot.state.profiler.getProbation('g1', 'badmod'), null);

  // State event arrives AFTER and detects keywords_cleared -> MUST still penalize badmod!
  client.emit(
    'autoModerationRuleUpdate',
    {},
    {
      id: 'am2',
      guildId: 'g1',
      guild,
      name: 'Scam Filter',
      enabled: true,
      actions: [{ type: 1 }],
      triggerMetadata: { keywordFilter: [] },
    }
  );
  await new Promise((r) => setImmediate(r));
  assert.ok(bot.state.profiler.getProbation('g1', 'badmod'));
});

test('Integration: audit-only channelOverwrite revert preserves Member overwrite type', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async (id) => ({ id, user: { id }, roles: { cache: new Collection() } }) },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('g1', guild);

  client.emit(
    'guildAuditLogEntryCreate',
    {
      action: AuditLogEvent.ChannelOverwriteUpdate,
      targetId: 'ch1',
      executorId: 'badmod',
      extra: { id: 'targetUser', type: '1' },
      changes: [{ key: 'allow', old: '0', new: String(PermissionFlagsBits.ManageWebhooks) }],
      createdTimestamp: now,
    },
    guild
  );
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bot.state.coordinator.isRecoveryEmpty('g1'), false);
  const job = bot.state.coordinator._recoveryQueues.get('g1')[0];
  assert.equal(job.kind, 'revertOverwrite');
  assert.equal(job.targetId, 'targetUser');
  assert.equal(job.type, 1);
});

test('Integration: inferGuildId logs guild.id (not entry.id) on guildAuditLogEntryCreate error', async () => {
  const logs = [];
  const client = new FakeClient();
  const logger = createLogger({ level: 'error', dryRun: true, sink: (line) => logs.push(JSON.parse(line)) });
  createGuardBot({ dryRun: true, trustedBotIds: new Set() }, logger, { clientOverride: client });

  const guild = {
    id: 'realGuildId',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async () => { throw new Error('boom'); } },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  // Force an error inside guildAuditLogEntryCreate by passing a throwing entry getter
  const badEntry = {
    action: AuditLogEvent.ChannelDelete,
    executorId: 'u1',
    id: 'wrongEntryId',
    get createdTimestamp() { throw new Error('corrupt entry'); },
  };
  client.emit('guildAuditLogEntryCreate', badEntry, guild);
  await new Promise((r) => setImmediate(r));
  const errLog = logs.find((l) => l.code === 'EVENT_HANDLER_ERROR');
  assert.ok(errLog);
  assert.equal(errLog.guild, 'realGuildId');
});

test('Integration: owner bot-add burst before capabilities load is NOT kicked', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'gFresh',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async (id) => ({ id, user: { id, bot: id.startsWith('b') }, roles: { cache: new Collection() } }) },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('gFresh', guild);
  // Note: capabilities.get('gFresh') is intentionally null (before bootstrapGuild finishes!)
  const b1 = makeSnowflake(now - 500_000);
  const b2 = makeSnowflake(now - 400_000);
  client.emit('guildMemberAdd', { id: b1, guild, user: { id: b1, bot: true }, permissions: { bitfield: PermissionFlagsBits.Administrator }, roles: { cache: new Collection() } });
  client.emit('guildMemberAdd', { id: b2, guild, user: { id: b2, bot: true }, permissions: { bitfield: PermissionFlagsBits.Administrator }, roles: { cache: new Collection() } });
  client.emit('guildAuditLogEntryCreate', { action: AuditLogEvent.BotAdd, targetId: b1, executorId: 'owner1', createdTimestamp: now }, guild);
  client.emit('guildAuditLogEntryCreate', { action: AuditLogEvent.BotAdd, targetId: b2, executorId: 'owner1', createdTimestamp: now }, guild);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(bot.state.profiler.getProbation('gFresh', 'owner1'), null);
});

test('Integration: concurrent channelOverwrite edits on same channel do NOT collide', async () => {
  const { client, bot } = makeBot(true);
  const now = Date.now();
  const guild = {
    id: 'g1',
    ownerId: 'owner1',
    members: { cache: new Map(), fetch: async (id) => ({ id, user: { id }, roles: { cache: new Collection() } }) },
    roles: { cache: new Map() },
    channels: { cache: new Map() },
  };
  client.guilds.cache.set('g1', guild);
  bot.state.snapshots.setChannel({ id: 'ch1', guildId: 'g1', name: 'general', type: 0, permissionOverwrites: [] });

  // Concurrent benign overwrite (@roleA) + escalation overwrite (@roleB)
  client.emit('channelUpdate', {}, {
    id: 'ch1',
    guildId: 'g1',
    guild,
    name: 'general',
    type: 0,
    permissionOverwrites: {
      cache: new Map([
        ['roleA', { id: 'roleA', type: 0, allow: { bitfield: 0n }, deny: { bitfield: 0n } }],
        ['roleB', { id: 'roleB', type: 0, allow: { bitfield: PermissionFlagsBits.Administrator }, deny: { bitfield: 0n } }],
      ]),
    },
  });
  client.emit('guildAuditLogEntryCreate', {
    action: AuditLogEvent.ChannelOverwriteUpdate,
    targetId: 'ch1',
    executorId: 'badmod',
    extra: { id: 'roleB', type: 0 },
    changes: [],
    createdTimestamp: now,
  }, guild);
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(bot.state.profiler.getProbation('g1', 'badmod'));
});
