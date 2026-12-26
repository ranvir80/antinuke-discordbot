'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { ChannelType, Routes } = require('discord.js');
const { createDiscordActions } = require('../src/enforce/actions');
const { GuildCapabilities } = require('../src/discord/capabilities');
const { createLogger } = require('../src/primitives/logger');

function makeActions() {
  const logger = createLogger({ level: 'error', sink: () => {} });
  const capabilities = new GuildCapabilities();
  return { actions: createDiscordActions({ logger, capabilities, dryRun: false }), capabilities };
}

test('revertGuildSettings splits vanityURLCode to its own REST route', async () => {
  const { actions } = makeActions();
  const editCalls = [];
  const restCalls = [];
  const guild = {
    id: 'g1',
    edit: async (body) => { editCalls.push(body); },
    client: { rest: { patch: async (route, opts) => { restCalls.push([route, opts.body]); } } },
  };

  const res = await actions.revertGuildSettings(
    guild,
    { verificationLevel: 3, vanityURLCode: 'myserver' },
    'ESC_GUILD_UPDATE'
  );
  assert.equal(res.ok, true);
  assert.equal('vanityURLCode' in editCalls[0], false);
  assert.equal(editCalls[0].verificationLevel, 3);
  assert.deepEqual(restCalls, [[Routes.guildVanityUrl('g1'), { code: 'myserver' }]]);
});

test('revertChannelOverwrite edits/deletes only the single target overwrite', async () => {
  const { actions } = makeActions();
  const calls = [];
  const ch = {
    id: 'c1',
    permissionOverwrites: {
      cache: new Map([['r1', { id: 'r1', type: 0 }]]),
      delete: async (id) => { calls.push(['delete', id]); },
      set: () => { throw new Error('must never call permissionOverwrites.set()!'); },
    },
  };
  const guild = {
    id: 'g1',
    channels: { cache: new Map([['c1', ch]]) },
    client: { rest: { put: async (route, opts) => { calls.push(['put', route, opts.body]); } } },
  };

  await actions.revertChannelOverwrite(guild, 'c1', 'r1', 0n, 0n, 0, 'ESC');
  await actions.revertChannelOverwrite(guild, 'c1', 'r1', 64n, 0n, 0, 'ESC');
  assert.deepEqual(calls, [
    ['delete', 'r1'],
    ['put', Routes.channelPermission('c1', 'r1'), { allow: '64', deny: '0', type: 0 }],
  ]);
});

test('bulkDeleteMessages stops immediately on 403/429 and returns false', async () => {
  const { actions } = makeActions();
  let singleCalls = 0;
  const ch = {
    id: 'c1',
    guildId: 'g1',
    bulkDelete: async () => {
      const err = new Error('rate limited');
      err.status = 429;
      err.retryAfter = 1;
      throw err;
    },
    messages: { delete: async () => { singleCalls++; } },
  };
  const ok = await actions.bulkDeleteMessages(ch, ['m1', 'm2', 'm3'], 'SPAM');
  assert.equal(ok, false);
  assert.equal(singleCalls, 0);
});

test('setIncidentActions prefers guild.setIncidentActions to keep cache fresh', async () => {
  const { actions } = makeActions();
  let usedMethod = false;
  const guild = {
    id: 'g1',
    setIncidentActions: async (arg) => { usedMethod = Boolean(arg.invitesDisabledUntil); },
  };
  const ok = await actions.setIncidentActions(guild, { invitesDisabledUntil: '2026-12-31T00:00:00.000Z' }, 'RAID');
  assert.equal(ok, true);
  assert.equal(usedMethod, true);
});

test('recreateChannelShell preserves voice bitrate and userLimit', async () => {
  const { actions } = makeActions();
  let created = null;
  const guild = {
    id: 'g1',
    channels: {
      cache: { find: () => null, has: () => false },
      create: async (payload) => { created = payload; },
    },
    roles: { cache: new Map() },
    members: { cache: new Map() },
  };
  await actions.recreateChannelShell(
    guild,
    { id: 'v1', name: 'Lobby', type: ChannelType.GuildVoice, bitrate: 96000, userLimit: 10 },
    'REC'
  );
  assert.equal(created.bitrate, 96000);
  assert.equal(created.userLimit, 10);
});

test('recreateChannelShell retries without uncached member overwrites on 50035', async () => {
  const { actions } = makeActions();
  const attempts = [];
  const guild = {
    id: 'g1',
    channels: {
      cache: { find: () => null, has: () => false },
      create: async (payload) => {
        attempts.push(payload.permissionOverwrites);
        if (attempts.length === 1) {
          const err = new Error('Invalid Form Body');
          err.code = 50035;
          throw err;
        }
      },
    },
    roles: { cache: new Map([['r1', { id: 'r1' }]]) },
    members: { cache: new Map() },
  };
  const res = await actions.recreateChannelShell(
    guild,
    {
      id: 'c1',
      name: 'secret',
      type: ChannelType.GuildText,
      permissionOverwrites: [
        { id: 'r1', type: 0, allow: 0n, deny: 0n },
        { id: 'leftUser', type: 1, allow: 0n, deny: 0n },
      ],
    },
    'REC'
  );
  assert.equal(res.ok, true);
  assert.equal(attempts.length, 2);
  assert.equal(attempts[0].length, 2);
  assert.equal(attempts[1].length, 1);
  assert.equal(attempts[1][0].id, 'r1');
});

test('setChannelSlowmode checks manageThreads for threads and manageChannels for text', async () => {
  const { actions, capabilities } = makeActions();
  capabilities.update(
    { id: 'g1' },
    { permissions: { has: (bit) => bit === (1n << 34n) }, roles: { highest: { position: 5 } } } // ManageThreads only
  );
  const thread = { guildId: 'g1', id: 't1', type: ChannelType.PublicThread, isThread: () => true, setRateLimitPerUser: async () => true };
  const text = { guildId: 'g1', id: 'c1', type: ChannelType.GuildText, isThread: () => false, setRateLimitPerUser: async () => true };
  assert.equal(await actions.setChannelSlowmode(thread, 10, 'SM'), true);
  assert.equal(await actions.setChannelSlowmode(text, 10, 'SM'), false);
});

test('setExtAppOverwrite and revertChannelOverwrite require manageRoles', async () => {
  const { actions, capabilities } = makeActions();
  capabilities.update(
    { id: 'g1' },
    { permissions: { has: (bit) => bit === (1n << 4n) }, roles: { highest: { position: 5 } } } // ManageChannels only
  );
  const ch = {
    id: 'c1',
    guildId: 'g1',
    permissionOverwrites: { edit: async () => true },
  };
  const guild = { id: 'g1', channels: { cache: new Map([['c1', ch]]) }, client: { rest: { put: async () => true } } };
  assert.equal(await actions.setExtAppOverwrite(ch, false, 'EXT'), false);
  assert.equal((await actions.revertChannelOverwrite(guild, 'c1', 'r1', 64n, 0n, 0, 'ESC')).ok, false);
});
