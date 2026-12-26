/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const LEVELS = Object.freeze({
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
});

function safeStringify(record) {
  const seen = new WeakSet();
  return JSON.stringify(record, (_key, value) => {
    if (typeof value === 'bigint') return value.toString();
    if (value && typeof value === 'object') {
      if (seen.has(value)) return '[Circular]';
      seen.add(value);
    }
    return value;
  });
}

function createLogger({ level = 'info', dryRun = false, sink = null } = {}) {
  const minLevel = LEVELS[String(level).toLowerCase()] ?? LEVELS.info;
  const write = sink || ((line, isErr) => (isErr ? process.stderr : process.stdout).write(`${line}\n`));

  function emit(lvlName, guildId, code, msg, meta = null) {
    const lvlNum = LEVELS[lvlName] ?? LEVELS.info;
    if (lvlNum < minLevel) return;

    const record = {
      ts: new Date().toISOString(),
      level: lvlName,
      dryRun: Boolean(dryRun),
      guild: guildId || 'global',
      code,
      msg,
    };
    if (meta && Object.keys(meta).length > 0) record.meta = meta;
    write(safeStringify(record), lvlNum >= LEVELS.error);
  }

  return Object.freeze({
    debug: (guildId, code, msg, meta) => emit('debug', guildId, code, msg, meta),
    info: (guildId, code, msg, meta) => emit('info', guildId, code, msg, meta),
    warn: (guildId, code, msg, meta) => emit('warn', guildId, code, msg, meta),
    error: (guildId, code, msg, meta) => emit('error', guildId, code, msg, meta),
  });
}

module.exports = { createLogger };
