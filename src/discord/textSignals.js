/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { POLICY } = require('../policy');

const ASCII_PRINTABLE_RE = /^[\x20-\x7E\r\n\t]*$/;
const ZERO_WIDTH_RE =
  /[\u00AD\u0300-\u036F\u034F\u115F\u1160\u180E\u2000-\u200F\u202A-\u202E\u2060-\u2069\u3164\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const URL_RE = /https?:\/\/[^\s<>)]+/gi;
const MASKED_LINK_RE = /\[[^\]]{1,2000}\]\((https?:\/\/[^)\s]+)\)/gi;
const INVITE_RE =
  /(?:(?:ptb\.|canary\.)?discord(?:app)?\.com\/invite|discord(?:app)?\.gg|dsc\.gg|discord\.(?:io|me|li)|invite\.gg)\/[a-z0-9-]+/i;
const EVERYONE_TEXT_RE = /@(?:everyone|here)\b/i;

// Common Cyrillic, Greek, Turkish, Latin-script & Armenian confusables mapped to ASCII Latin.
const HOMOGLYPH_MAP = Object.freeze({
  '\u0430': 'a', '\u0410': 'A', // Cyrillic а А
  '\u0435': 'e', '\u0415': 'E', // Cyrillic е Е
  '\u043E': 'o', '\u041E': 'O', // Cyrillic о О
  '\u0440': 'p', '\u0420': 'P', // Cyrillic р Р
  '\u0441': 'c', '\u0421': 'C', // Cyrillic с С
  '\u0443': 'y', '\u0423': 'Y', // Cyrillic у У
  '\u0445': 'x', '\u0425': 'X', // Cyrillic х Х
  '\u0456': 'i', '\u0406': 'I', // Cyrillic і І
  '\u0455': 's', '\u0405': 'S', // Cyrillic ѕ Ѕ
  '\u0501': 'd', '\u0500': 'D', // Cyrillic ԁ Ԁ
  '\u043D': 'h', '\u041D': 'H', // Cyrillic н Н
  '\u043A': 'k', '\u041A': 'K', // Cyrillic к К
  '\u043C': 'm', '\u041C': 'M', // Cyrillic м М
  '\u0442': 't', '\u0422': 'T', // Cyrillic т Т
  '\u0131': 'i', // Turkish dotless ı
  '\u0261': 'g', // Latin script ɡ
  '\u03B1': 'a', '\u0391': 'A', // Greek α Α
  '\u03B5': 'e', '\u0395': 'E', // Greek ε Ε
  '\u03BF': 'o', '\u039F': 'O', // Greek ο Ο
  '\u03C1': 'p', '\u03A1': 'P', // Greek ρ Ρ
  '\u03B9': 'i', '\u0399': 'I', // Greek ι Ι
  '\u03BA': 'k', '\u039A': 'K', // Greek κ Κ
  '\u03BD': 'v', '\u039D': 'N', // Greek ν Ν
  '\u0578': 'n', // Armenian ո
  '\u0570': 'h', // Armenian հ
  '\u0585': 'o', // Armenian օ
  '\u0581': 'g', // Armenian ց
});

const HOMOGLYPH_RE = new RegExp(`[${Object.keys(HOMOGLYPH_MAP).join('')}]`, 'g');

const MSG_FLAG = Object.freeze({
  LINK: 1 << 0,
  MASKED_LINK: 1 << 1,
  INVITE: 1 << 2,
  EVERYONE: 1 << 3,
  MASS_MENTION: 1 << 4,
});

function fnv1a(input) {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(36);
}

function normalizeText(raw) {
  const s = String(raw || '');
  if (!s) return '';
  if (ASCII_PRINTABLE_RE.test(s)) return s;
  return s
    .replace(ZERO_WIDTH_RE, '')
    .normalize('NFKC')
    .replace(HOMOGLYPH_RE, (ch) => HOMOGLYPH_MAP[ch] || ch);
}

function extractUrls(normalized) {
  if (!normalized.includes('://')) return [];
  const urls = new Set();
  for (const m of normalized.matchAll(URL_RE)) urls.add(m[0]);
  if (normalized.includes('[')) {
    for (const m of normalized.matchAll(MASKED_LINK_RE)) urls.add(m[1]);
  }
  return [...urls];
}

function compactHash(normalized) {
  const len = normalized.length;
  if (len === 0) return '0';
  let h = 0x811c9dc5;
  let prevSpace = true;
  for (let i = 0; i < len; i++) {
    let code = normalized.charCodeAt(i);
    if (code >= 65 && code <= 90) code += 32;
    const isSpace = code === 32 || code === 9 || code === 10 || code === 13;
    if (isSpace) {
      if (prevSpace) continue;
      code = 32;
      prevSpace = true;
    } else {
      prevSpace = false;
    }
    h ^= code;
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(36);
}

/**
 * Strips leading & trailing mixed-alphanumeric spam nonces (e.g. "a1b", "z9x")
 * and repeated punctuation noise in a loop on longer messages (>=16 chars),
 * without collapsing normal numbered chat messages like "normal chat 1" / "normal chat 2".
 */
function fuzzyTextHash(normalized) {
  let cleaned = normalized.toLowerCase().replace(/\s+/g, ' ').trim();
  if (cleaned.length < 16) return null;

  const trailRe = /(?:\s+(?=[a-z]*\d)(?=\d*[a-z])[a-z0-9]{2,6}|[!?.#*~_-]{1,8})$/i;
  const leadRe = /^(?:(?=[a-z]*\d)(?=\d*[a-z])[a-z0-9]{2,6}\s+|[!?.#*~_-]{1,8})/i;
  for (let i = 0; i < 4; i++) {
    const next = cleaned.replace(trailRe, '').replace(leadRe, '').trim();
    if (next === cleaned) break;
    cleaned = next;
  }
  if (cleaned.length < 12) return null;
  return fnv1a(cleaned);
}

function packSignalMeta(signals) {
  let flags = 0;
  if (signals.hasLink) flags |= MSG_FLAG.LINK;
  if (signals.hasMaskedLink) flags |= MSG_FLAG.MASKED_LINK;
  if (signals.hasInvite) flags |= MSG_FLAG.INVITE;
  if (signals.mentionEveryone) flags |= MSG_FLAG.EVERYONE;
  if (signals.hasMassMention) flags |= MSG_FLAG.MASS_MENTION;
  return { h: signals.contentHash, f: flags };
}

function computeMessageSignals(msg, { isWebhook = false } = {}) {
  const normalized = normalizeText(msg?.content);
  const mayHaveUrl = normalized.includes('://');
  const mayHaveMasked = mayHaveUrl && normalized.includes('[');

  const hasMaskedLink = mayHaveMasked && MASKED_LINK_RE.test(normalized);
  MASKED_LINK_RE.lastIndex = 0;

  let hasLink = false;
  let hasInvite = false;
  if (mayHaveUrl || normalized.includes('.')) {
    const urls = mayHaveUrl ? extractUrls(normalized) : [];
    hasLink = urls.length > 0;
    hasInvite = INVITE_RE.test(normalized) || urls.some((u) => INVITE_RE.test(u));
  }

  const mentionEveryone =
    Boolean(msg?.mentions?.everyone) ||
    (isWebhook && normalized.includes('@') && EVERYONE_TEXT_RE.test(normalized));
  const mentionCount = (msg?.mentions?.users?.size ?? 0) + (msg?.mentions?.roles?.size ?? 0);
  const hasMassMention = mentionCount >= POLICY.SPAM.MASS_MENTION_PER_MSG;
  const hasAttachment = (msg?.attachments?.size ?? 0) > 0;

  const contentHash = compactHash(normalized);
  let dedupeSig = null;
  if (normalized.trim().length >= 3) {
    const fuzzy = fuzzyTextHash(normalized);
    dedupeSig = fuzzy ? `f:${fuzzy}` : `t:${contentHash}`;
  }

  // Track attachment signature independently so text >= 3 chars cannot mask image spam.
  let attachmentSig = null;
  if (hasAttachment && msg?.attachments?.values) {
    const parts = [...msg.attachments.values()].map((a) => `${a.contentType || ''}:${a.size || 0}:${a.width || 0}x${a.height || 0}`).sort().join('|');
    attachmentSig = `a:${fnv1a(parts)}`;
  }

  return {
    contentHash,
    dedupeSig,
    attachmentSig,
    hasLink,
    hasMaskedLink,
    hasInvite,
    mentionEveryone,
    mentionCount,
    hasMassMention,
    hasAttachment,
  };
}

function diffMessageSignals(prev, next) {
  if (!prev) {
    return {
      contentChanged: true,
      addedInvite: next.hasInvite,
      addedEveryone: next.mentionEveryone,
      addedMassMention: next.hasMassMention,
      addedLink: next.hasLink,
      addedMaskedLink: next.hasMaskedLink,
      hasNewThreat:
        next.hasInvite || next.mentionEveryone || next.hasMassMention || next.hasMaskedLink,
    };
  }

  const prevHash = prev.h !== undefined ? prev.h : prev.contentHash;
  const contentChanged = prevHash !== next.contentHash;
  if (!contentChanged) {
    return {
      contentChanged: false,
      addedInvite: false,
      addedEveryone: false,
      addedMassMention: false,
      addedLink: false,
      addedMaskedLink: false,
      hasNewThreat: false,
    };
  }

  const pf = prev.f;
  const prevInvite = pf !== undefined ? (pf & MSG_FLAG.INVITE) !== 0 : Boolean(prev.hasInvite);
  const prevEveryone = pf !== undefined ? (pf & MSG_FLAG.EVERYONE) !== 0 : Boolean(prev.mentionEveryone);
  const prevMass = pf !== undefined ? (pf & MSG_FLAG.MASS_MENTION) !== 0 : Boolean(prev.hasMassMention);
  const prevLink = pf !== undefined ? (pf & MSG_FLAG.LINK) !== 0 : Boolean(prev.hasLink);
  const prevMasked = pf !== undefined ? (pf & MSG_FLAG.MASKED_LINK) !== 0 : Boolean(prev.hasMaskedLink);

  const addedInvite = next.hasInvite && !prevInvite;
  const addedEveryone = next.mentionEveryone && !prevEveryone;
  const addedMassMention = next.hasMassMention && !prevMass;
  const addedLink = next.hasLink && !prevLink;
  const addedMaskedLink = next.hasMaskedLink && !prevMasked;

  return {
    contentChanged: true,
    addedInvite,
    addedEveryone,
    addedMassMention,
    addedLink,
    addedMaskedLink,
    hasNewThreat: addedInvite || addedEveryone || addedMassMention || addedMaskedLink,
  };
}

module.exports = {
  MSG_FLAG,
  fnv1a,
  normalizeText,
  extractUrls,
  packSignalMeta,
  computeMessageSignals,
  diffMessageSignals,
};
