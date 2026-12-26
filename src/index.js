/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

require('dotenv').config();

const { createLogger } = require('./primitives/logger');
const { createGuardBot } = require('./bot');

function parseIdSet(raw) {
  const set = new Set();
  for (const part of String(raw || '').split(',')) {
    const id = part.trim();
    if (/^\d{15,22}$/.test(id)) set.add(id);
  }
  return set;
}

function loadConfig(env = process.env) {
  const token = String(env.DISCORD_TOKEN || '').trim();
  if (!token || token.length < 20) {
    process.stderr.write('[fatal] DISCORD_TOKEN is missing or invalid.\n');
    process.exit(1);
  }
  // Safe default: stay in DRY_RUN unless explicitly opted into live enforcement.
  const rawDry = String(env.DRY_RUN ?? '').trim();
  const dryRun = rawDry === '' ? true : !/^(0|false|no)$/i.test(rawDry);

  return {
    token,
    dryRun,
    logLevel: String(env.LOG_LEVEL || 'info').trim().toLowerCase(),
    trustedBotIds: parseIdSet(env.TRUSTED_BOT_IDS),
  };
}

const config = loadConfig();
const logger = createLogger({ level: config.logLevel, dryRun: config.dryRun });
logger.info(null, 'BOOT', 'Rp Dev Studios Antinuke Bot — https://ranvirpardeshi.vercel.app', {
  dryRun: config.dryRun,
});
const bot = createGuardBot(config, logger);

let exiting = false;
async function handleExit(signal, exitCode = 0) {
  if (exiting) return;
  exiting = true;
  // Hard exit guard so a hung shutdown can never stall supervisor restarts.
  const forceExit = setTimeout(() => process.exit(exitCode), 5_000);
  forceExit.unref?.();
  try {
    await bot.shutdown(signal);
  } finally {
    clearTimeout(forceExit);
    process.exit(exitCode);
  }
}

process.on('SIGINT', () => handleExit('SIGINT', 0));
process.on('SIGTERM', () => handleExit('SIGTERM', 0));
process.on('unhandledRejection', (err) => {
  logger.error(null, 'UNHANDLED_REJECTION', err?.message || String(err));
});
process.on('uncaughtException', (err) => {
  logger.error(null, 'UNCAUGHT_EXCEPTION', err?.message || String(err));
  handleExit('uncaughtException', 1);
});

bot.client.login(config.token).catch((err) => {
  logger.error(null, 'LOGIN_FAILED', err?.message || String(err));
  process.exit(1);
});
