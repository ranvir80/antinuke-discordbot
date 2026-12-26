'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { BoundedMap } = require('../src/primitives/boundedMap');
const { PerGuildBoundedMap } = require('../src/primitives/guildPartitionedMap');
const { SlidingWindowTracker } = require('../src/primitives/slidingWindow');
const { EmaBaseline } = require('../src/primitives/emaBaseline');
const { createLogger } = require('../src/primitives/logger');
const { snowflakeTimestamp, snowflakeAgeMs } = require('../src/primitives/snowflake');

test('BoundedMap enforces LRU order and TTL on read', () => {
  const m = new BoundedMap(2, 100);
  m.set('a', 1, 100, 1000);
  m.set('b', 2, 100, 1000);
  // Touch 'a' so 'b' becomes LRU
  assert.equal(m.get('a', 1010), 1);
  m.set('c', 3, 100, 1020);
  assert.equal(m.has('b', 1020), false);
  assert.equal(m.get('a', 1020), 1);
  // TTL expiry enforced on read
  assert.equal(m.get('a', 1200), undefined);
  assert.equal(m.size, 1);
});

test('SlidingWindowTracker counts dual horizons and detects scripted cadence', () => {
  const w = new SlidingWindowTracker(100, 50, 60_000);
  // Scripted 300ms uniform deletions
  w.record('k', 1000);
  w.record('k', 1300);
  w.record('k', 1600);
  w.record('k', 1900);

  assert.equal(w.count('k', 1000, 2000), 4);
  assert.equal(w.isScripted('k', 5000, 3, 650, 250, 2000), true);

  // Irregular human timing
  w.record('h', 1000);
  w.record('h', 2600);
  w.record('h', 3100);
  w.record('h', 7400);
  assert.equal(w.isScripted('h', 10_000, 3, 650, 250, 7500), false);
});

test('EmaBaseline caps poisoned spikes and bounds keys', () => {
  const ema = new EmaBaseline(0.5, 60, 2, 1000);
  for (let i = 0; i < 50; i++) ema.recordEvent('g1', 1000 + i * 500, 10_000);
  ema.recordEvent('g1', 11_000, 10_000);
  assert.ok(ema.getRatePerMin('g1', 11_000) <= 60);
  ema.recordEvent('g2', 11_000, 10_000);
  ema.recordEvent('g3', 11_000, 10_000);
  assert.equal(ema.size, 2);
});

test('PerGuildBoundedMap prevents Guild A floods from evicting Guild B state', () => {
  const map = new PerGuildBoundedMap({ maxGuilds: 10, maxPerGuild: 3, defaultTtlMs: 10_000 });
  map.set('gB', 'vip', 'keepme', 10_000, 1000);
  for (let i = 0; i < 100; i++) {
    map.set('gA', `flood_${i}`, i, 10_000, 1000 + i);
  }
  assert.equal(map.get('gB', 'vip', 1200), 'keepme');
  assert.equal(map.guildSize('gA'), 3);
});

test('Logger safely serializes BigInt and circular objects without crashing', () => {
  const lines = [];
  const logger = createLogger({ level: 'info', dryRun: true, sink: (l) => lines.push(l) });
  const circular = { perms: 8n };
  circular.self = circular;
  logger.info('g1', 'TEST_SAFE_JSON', 'ok', circular);
  assert.equal(lines.length, 1);
  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.meta.perms, '8');
  assert.equal(parsed.meta.self, '[Circular]');
});

test('snowflakeTimestamp decodes valid Discord snowflakes', () => {
  // Known epoch-relative snowflake: (1000n << 22n) -> DISCORD_EPOCH + 1000
  const sf = String((1000n << 22n));
  const ts = snowflakeTimestamp(sf);
  assert.equal(ts, 1420070400000 + 1000);
  assert.equal(snowflakeAgeMs(sf, 1420070400000 + 5000), 4000);
  assert.equal(snowflakeTimestamp('invalid'), null);
});
