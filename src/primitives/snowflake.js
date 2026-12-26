/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { DISCORD_EPOCH_MS } = require('../policy');

/**
 * Extracts exact creation timestamp (ms since Unix epoch) from any Discord snowflake
 * (user, bot, webhook, role, channel, message, guild). Returns null if invalid.
 */
function snowflakeTimestamp(id) {
  if (!id || (typeof id !== 'string' && typeof id !== 'bigint')) return null;
  try {
    const big = typeof id === 'bigint' ? id : BigInt(id);
    if (big <= 0n) return null;
    return Number((big >> 22n) + DISCORD_EPOCH_MS);
  } catch {
    return null;
  }
}

function snowflakeAgeMs(id, now = Date.now()) {
  const ts = snowflakeTimestamp(id);
  if (ts === null) return Infinity;
  return Math.max(0, now - ts);
}

module.exports = { snowflakeTimestamp, snowflakeAgeMs };
