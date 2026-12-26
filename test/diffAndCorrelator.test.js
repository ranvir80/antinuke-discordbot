'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  parseBitfield,
  diffRolePermissions,
  diffChannelOverwrites,
  diffGuildSettings,
  diffMemberRoles,
  diffAutoModRule,
  isEveryoneLockdownDeny,
} = require('../src/discord/diffInspector');
const { PendingIncidentCorrelator } = require('../src/discord/correlator');
const { computeMessageSignals, diffMessageSignals } = require('../src/discord/textSignals');
const { ENUMS } = require('../src/policy');

const P = ENUMS.PermissionFlagsBits;

test('parseBitfield handles BigInt, string, number, and PermissionsBitField shapes', () => {
  assert.equal(parseBitfield(P.Administrator), P.Administrator);
  assert.equal(parseBitfield(String(P.ManageRoles)), P.ManageRoles);
  assert.equal(parseBitfield({ bitfield: String(P.BanMembers) }), P.BanMembers);
  assert.equal(parseBitfield(0), 0n);
  assert.equal(parseBitfield(null), 0n);
});

test('diffRolePermissions ignores cosmetic edits and hardening, catches grants', () => {
  // Color/name edit only
  const cosmetic = diffRolePermissions({ permissions: P.SendMessages }, { permissions: P.SendMessages });
  assert.equal(cosmetic.classification, 'cosmetic');

  // Staff removing Administrator = hardening (0 penalty!)
  const hardening = diffRolePermissions(
    { permissions: P.Administrator | P.SendMessages },
    { permissions: P.SendMessages }
  );
  assert.equal(hardening.classification, 'hardening');

  // Silent grant via snapshot
  const esc = diffRolePermissions({ permissions: P.SendMessages }, { permissions: P.SendMessages | P.Administrator });
  assert.equal(esc.classification, 'escalation');
  assert.equal(esc.critical, true);
  assert.deepEqual(esc.addedNames, ['Administrator']);

  // Fallback with stringified audit changes when snapshot is missing
  const auditEsc = diffRolePermissions(null, null, [
    { key: 'permissions', old: String(P.SendMessages), new: String(P.SendMessages | P.ManageChannels) },
  ]);
  assert.equal(auditEsc.classification, 'escalation');
  assert.equal(auditEsc.source, 'audit');
  assert.deepEqual(auditEsc.addedNames, ['ManageChannels']);
});

test('diffChannelOverwrites distinguishes lockdown denies from dangerous allows', () => {
  const lock = diffChannelOverwrites(
    { permissionOverwrites: [{ id: 'g1', type: 0, allow: P.SendMessages, deny: 0n }] },
    { permissionOverwrites: [{ id: 'g1', type: 0, allow: 0n, deny: P.SendMessages | P.MentionEveryone }] }
  );
  assert.equal(lock.classification, 'hardening');

  const grant = diffChannelOverwrites(
    { permissionOverwrites: [{ id: 'r1', type: 0, allow: 0n, deny: 0n }] },
    { permissionOverwrites: [{ id: 'r1', type: 0, allow: P.ManageWebhooks, deny: 0n }] }
  );
  assert.equal(grant.classification, 'escalation');
  assert.equal(grant.escalations[0].critical, true);
});

test('diffGuildSettings ignores icon/name edits, flags vanity hijack and security drops', () => {
  assert.equal(
    diffGuildSettings({ vanityURLCode: 'abc', verificationLevel: 2 }, { vanityURLCode: 'abc', verificationLevel: 2 }).classification,
    'cosmetic'
  );
  const hijack = diffGuildSettings(
    { vanityURLCode: 'myserver', verificationLevel: 3, explicitContentFilter: 2 },
    { vanityURLCode: 'raided', verificationLevel: 0, explicitContentFilter: 0 }
  );
  assert.equal(hijack.classification, 'escalation');
  assert.equal(hijack.revert.vanityURLCode, 'myserver');
  assert.equal(hijack.revert.verificationLevel, 3);
});

test('diffMemberRoles flags newly added dangerous roles', () => {
  const roles = {
    r1: { id: 'r1', name: 'Member', permissions: P.SendMessages, managed: false },
    r2: { id: 'r2', name: 'Admin', permissions: P.Administrator, managed: false },
  };
  assert.equal(diffMemberRoles(['r1'], ['r1'], (id) => roles[id]).classification, 'cosmetic');
  const esc = diffMemberRoles(['r1'], ['r1', 'r2'], (id) => roles[id]);
  assert.equal(esc.classification, 'escalation');
  assert.equal(esc.critical, true);
});

test('PendingIncidentCorrelator handles both state-first and audit-first races', () => {
  const corr = new PendingIncidentCorrelator({ windowMs: 3000, fallbackMs: 1500 });

  // State arrives first
  const r1 = corr.attachState('g1', 'channelDelete', 'c1', { snap: { name: 'general' } }, 1000);
  assert.equal(r1.isComplete, false);
  assert.equal(corr.listNeedingFallback(2000).length, 0);
  const due = corr.listNeedingFallback(2600);
  assert.equal(due.length, 1);
  // Still listed until caller confirms REST fetch via markFallbackRequested (no cooldown starvation!)
  assert.equal(corr.listNeedingFallback(2650).length, 1);
  corr.markFallbackRequested(due[0]);
  assert.equal(corr.listNeedingFallback(2700).length, 0);
  const r2 = corr.attachAudit('g1', 'channelDelete', 'c1', { executorId: 'u1' }, 2800);
  assert.equal(r2.isComplete, true);
  assert.equal(r2.slot.state.snap.name, 'general');

  // Audit arrives first: claimAudit runs immediately, claimRecovery waits for state!
  const a1 = corr.attachAudit('g1', 'roleUpdate', 'role1', { executorId: 'u2' }, 3000);
  assert.equal(a1.isComplete, false);
  assert.equal(corr.claimAudit('g1', 'roleUpdate', 'role1', 3010), true);
  assert.equal(corr.claimAudit('g1', 'roleUpdate', 'role1', 3020), false);
  assert.equal(corr.claimRecovery('g1', 'roleUpdate', 'role1', 3020), false);

  const a2 = corr.attachState('g1', 'roleUpdate', 'role1', { oldSnap: { id: 'role1' } }, 3200);
  assert.equal(a2.isComplete, true);
  assert.equal(corr.claimRecovery('g1', 'roleUpdate', 'role1', 3250), true);
  assert.equal(corr.claimRecovery('g1', 'roleUpdate', 'role1', 3300), false);
});

test('computeMessageSignals catches uppercase URLs, bare discord.com/invite, and obfuscated zero-width chars', () => {
  const upper = computeMessageSignals({ content: 'JOIN HTTPS://DISCORD.GG/SCAMNOW' });
  assert.equal(upper.hasLink, true);
  assert.equal(upper.hasInvite, true);

  const bare = computeMessageSignals({ content: 'visit discord.com/invite/abc123' });
  assert.equal(bare.hasInvite, true);

  const softHyphen = computeMessageSignals({ content: 'dis\u00ADcord.gg/\u200Bscam' });
  assert.equal(softHyphen.hasInvite, true);
});

test('diffAutoModRule allows typo/hardening edits and flags disabling/clearing/exemptions', () => {
  const oldSnap = {
    enabled: true,
    actions: [{ type: 1 }],
    triggerMetadata: { keywordFilter: ['bad1'], regexPatterns: [], presets: [1] },
    exemptRoles: [],
    exemptChannels: [],
  };
  const addedWord = {
    ...oldSnap,
    triggerMetadata: { keywordFilter: ['bad1', 'bad2'], regexPatterns: [], presets: [1] },
  };
  assert.equal(diffAutoModRule(oldSnap, addedWord).classification, 'cosmetic');

  const clearedKw = { ...oldSnap, triggerMetadata: { keywordFilter: [], regexPatterns: [], presets: [1] } };
  assert.equal(diffAutoModRule(oldSnap, clearedKw).classification, 'escalation');

  const expandedExempt = { ...oldSnap, exemptRoles: ['raidRole'] };
  assert.equal(diffAutoModRule(oldSnap, expandedExempt).classification, 'escalation');

  const disabled = { ...oldSnap, enabled: false };
  assert.equal(diffAutoModRule(oldSnap, disabled).classification, 'escalation');

  // Equal-length dummy-string swap, BlockMessage->Alert swap, allowList '*', and equal-length exempt swap
  const dummySwap = { ...oldSnap, triggerMetadata: { keywordFilter: ['zzz_dummy'], regexPatterns: [], presets: [1] } };
  assert.equal(diffAutoModRule(oldSnap, dummySwap).classification, 'escalation');

  const actionSwap = { ...oldSnap, actions: [{ type: 2 }] };
  assert.equal(diffAutoModRule(oldSnap, actionSwap).classification, 'escalation');

  const allowStar = { ...oldSnap, triggerMetadata: { keywordFilter: ['bad1'], regexPatterns: [], presets: [1], allowList: ['*'] } };
  assert.equal(diffAutoModRule(oldSnap, allowStar).classification, 'escalation');

  const withExempt = { ...oldSnap, exemptRoles: ['rSafe'] };
  const swappedExempt = { ...oldSnap, exemptRoles: ['rRaid'] };
  assert.equal(diffAutoModRule(withExempt, swappedExempt).classification, 'escalation');

  // Audit-only trigger_metadata change
  assert.equal(
    diffAutoModRule(null, null, [
      { key: 'trigger_metadata', old: { keyword_filter: ['scam'] }, new: { keyword_filter: ['dummy'] } },
    ]).classification,
    'escalation'
  );
});

test('textSignals catches long masked labels, ptb/canary invites, homoglyphs, fuzzy dupes, and attachments', () => {
  const longLabel = 'a'.repeat(150);
  const masked = computeMessageSignals({ content: `[${longLabel}](https://phish.example)` });
  assert.equal(masked.hasMaskedLink, true);

  assert.equal(computeMessageSignals({ content: 'join ptb.discord.com/invite/xyz' }).hasInvite, true);
  assert.equal(computeMessageSignals({ content: 'join canary.discord.com/invite/xyz' }).hasInvite, true);
  // Cyrillic і and о in discord.gg
  assert.equal(computeMessageSignals({ content: 'd\u0456sc\u043Erd.gg/scam' }).hasInvite, true);

  const f1 = computeMessageSignals({ content: 'free crypto giveaway now a1b' });
  const f2 = computeMessageSignals({ content: 'free crypto giveaway now z9x' });
  assert.equal(f1.dedupeSig, f2.dedupeSig);

  const att = computeMessageSignals({
    content: 'check this out',
    attachments: { size: 1, values: () => [{ contentType: 'image/png', size: 12345, width: 800, height: 600 }] },
  });
  assert.ok(att.dedupeSig && att.attachmentSig);
});

test('PendingIncidentCorrelator completeIfDone releases mutable slots for repeat escalations', () => {
  const corr = new PendingIncidentCorrelator({ windowMs: 3000, fallbackMs: 1500 });
  corr.attachState('g1', 'roleUpdate', 'r1', { oldSnap: { id: 'r1' } }, 1000);
  corr.attachAudit('g1', 'roleUpdate', 'r1', { executorId: 'u1' }, 1050);
  assert.equal(corr.claimAudit('g1', 'roleUpdate', 'r1', 1060), true);
  assert.equal(corr.claimRecovery('g1', 'roleUpdate', 'r1', 1060), true);
  assert.equal(corr.completeIfDone('g1', 'roleUpdate', 'r1', 1060), true);

  // Second escalation 100ms later on the same role gets a FRESH slot!
  corr.attachState('g1', 'roleUpdate', 'r1', { oldSnap: { id: 'r1' } }, 1150);
  corr.attachAudit('g1', 'roleUpdate', 'r1', { executorId: 'u2' }, 1160);
  assert.equal(corr.claimAudit('g1', 'roleUpdate', 'r1', 1170), true);
  assert.equal(corr.claimRecovery('g1', 'roleUpdate', 'r1', 1170), true);
});

test('textSignals homoglyphs and looped leading/trailing fuzzy nonce stripping', () => {
  assert.equal(computeMessageSignals({ content: '\u0501iscord.gg/scam' }).hasInvite, true);
  assert.equal(computeMessageSignals({ content: 'd\u0131scord.gg/scam' }).hasInvite, true);
  assert.equal(computeMessageSignals({ content: 'discord.\u0261g/scam' }).hasInvite, true);

  const a = computeMessageSignals({ content: 'a1b free crypto giveaway now z9x!!' });
  const b = computeMessageSignals({ content: '9k2 free crypto giveaway now m3p...' });
  assert.equal(a.dedupeSig, b.dedupeSig);

  // Normal numbered chat must NOT collapse to same hash
  const c1 = computeMessageSignals({ content: 'normal chat message 1' });
  const c2 = computeMessageSignals({ content: 'normal chat message 2' });
  assert.notEqual(c1.dedupeSig, c2.dedupeSig);
});

test('isEveryoneLockdownDeny detects role-level ViewChannel/SendMessages/Connect denies', () => {
  const oldSnap = { permissionOverwrites: [{ id: 'memberRole', type: 0, allow: 0n, deny: 0n }] };
  const newSnap = { permissionOverwrites: [{ id: 'memberRole', type: 0, allow: 0n, deny: 1n << 11n }] }; // SendMessages
  assert.equal(isEveryoneLockdownDeny(oldSnap, newSnap, 'g1', (1n << 10n) | (1n << 11n) | (1n << 20n)), true);
});

test('diffMessageSignals ignores embed unfurls and catches edit-injected invites', () => {
  const create = computeMessageSignals({ content: 'check https://discord.gg/abc123', embeds: [] });
  const unfurl = computeMessageSignals({ content: 'check https://discord.gg/abc123', embeds: [{ title: 'Server' }] });
  const unfurlDelta = diffMessageSignals(create, unfurl);
  assert.equal(unfurlDelta.contentChanged, false);
  assert.equal(unfurlDelta.hasNewThreat, false);

  const benign = computeMessageSignals({ content: 'hello everyone!' });
  const edited = computeMessageSignals({ content: 'free nitro https://discord.gg/scam' });
  const editDelta = diffMessageSignals(benign, edited);
  assert.equal(editDelta.contentChanged, true);
  assert.equal(editDelta.addedInvite, true);
  assert.equal(editDelta.hasNewThreat, true);
});
