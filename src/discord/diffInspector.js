/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { DANGEROUS_PERMS, CRITICAL_ESCALATION_PERMS, DANGEROUS_PERM_NAMES } = require('../policy');

/**
 * Safely normalizes discord.js v14 permission bitfields across BigInt, string,
 * number, PermissionsBitField object, or array shapes.
 */
function parseBitfield(value) {
  if (value === null || value === undefined) return 0n;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') return BigInt(Math.trunc(value));
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return 0n;
    if (/^\d+$/.test(trimmed)) return BigInt(trimmed);
    return 0n;
  }
  if (typeof value === 'object') {
    if (value.bitfield !== undefined) return parseBitfield(value.bitfield);
    if (Array.isArray(value)) {
      let acc = 0n;
      for (const item of value) acc |= parseBitfield(item);
      return acc;
    }
  }
  return 0n;
}

function listPermNames(mask) {
  const names = [];
  for (const [name, bit] of DANGEROUS_PERM_NAMES) {
    if ((mask & bit) !== 0n) names.push(name);
  }
  return names;
}

/**
 * Compares role permissions snapshot-first. Falls back to audit entry.changes only
 * if no snapshot exists.
 *
 * Returns classification:
 *   'cosmetic' | 'hardening' | 'escalation'
 */
function diffRolePermissions(oldSnap, newSnap, auditChanges = null) {
  let oldPerms;
  let newPerms;
  let source = 'snapshot';

  if (oldSnap && newSnap) {
    oldPerms = parseBitfield(oldSnap.permissions);
    newPerms = parseBitfield(newSnap.permissions);
  } else if (Array.isArray(auditChanges)) {
    const change = auditChanges.find((c) => c.key === 'permissions');
    if (!change) {
      return { classification: 'cosmetic', added: 0n, removed: 0n, addedNames: [], source: 'audit' };
    }
    oldPerms = parseBitfield(change.old);
    newPerms = parseBitfield(change.new);
    source = 'audit';
  } else {
    return { classification: 'cosmetic', added: 0n, removed: 0n, addedNames: [], source: 'none' };
  }

  const added = newPerms & ~oldPerms;
  const removed = oldPerms & ~newPerms;
  const dangerousAdded = added & DANGEROUS_PERMS;
  const dangerousRemoved = removed & DANGEROUS_PERMS;

  if (dangerousAdded !== 0n) {
    return {
      classification: 'escalation',
      critical: (dangerousAdded & CRITICAL_ESCALATION_PERMS) !== 0n,
      added: dangerousAdded,
      removed: dangerousRemoved,
      addedNames: listPermNames(dangerousAdded),
      oldPerms,
      newPerms,
      source,
    };
  }
  if (dangerousRemoved !== 0n) {
    return {
      classification: 'hardening',
      critical: false,
      added: 0n,
      removed: dangerousRemoved,
      addedNames: [],
      oldPerms,
      newPerms,
      source,
    };
  }
  return {
    classification: 'cosmetic',
    critical: false,
    added: 0n,
    removed: 0n,
    addedNames: [],
    oldPerms,
    newPerms,
    source,
  };
}

/**
 * Compares channel permissionOverwrites snapshot-first (by target id) and flags
 * only newly granted dangerous allow bits. Denies/lockdowns are 'hardening'.
 */
function diffChannelOverwrites(oldSnap, newSnap, auditChanges = null, auditTargetId = null) {
  const escalations = [];
  let hadHardening = false;

  if (oldSnap && newSnap) {
    const oldMap = new Map((oldSnap.permissionOverwrites || []).map((o) => [o.id, o]));
    const newMap = new Map((newSnap.permissionOverwrites || []).map((o) => [o.id, o]));

    for (const [targetId, nextOw] of newMap.entries()) {
      const prevOw = oldMap.get(targetId);
      const oldAllow = parseBitfield(prevOw?.allow);
      const newAllow = parseBitfield(nextOw?.allow);
      const oldDeny = parseBitfield(prevOw?.deny);
      const newDeny = parseBitfield(nextOw?.deny);

      const dangerousAdded = newAllow & ~oldAllow & DANGEROUS_PERMS;
      if (dangerousAdded !== 0n) {
        escalations.push({
          targetId,
          type: nextOw.type,
          oldAllow,
          oldDeny,
          added: dangerousAdded,
          addedNames: listPermNames(dangerousAdded),
          critical: (dangerousAdded & CRITICAL_ESCALATION_PERMS) !== 0n,
        });
      } else if ((newDeny & ~oldDeny & DANGEROUS_PERMS) !== 0n || (oldAllow & ~newAllow & DANGEROUS_PERMS) !== 0n) {
        hadHardening = true;
      }
    }

    if (escalations.length > 0) {
      return { classification: 'escalation', escalations, source: 'snapshot' };
    }
    return { classification: hadHardening ? 'hardening' : 'cosmetic', escalations: [], source: 'snapshot' };
  }

  if (Array.isArray(auditChanges)) {
    const allowChange = auditChanges.find((c) => c.key === 'allow');
    if (allowChange) {
      const dangerousAdded = parseBitfield(allowChange.new) & ~parseBitfield(allowChange.old) & DANGEROUS_PERMS;
      if (dangerousAdded !== 0n) {
        return {
          classification: 'escalation',
          escalations: [
            {
              targetId: auditTargetId || null,
              oldAllow: parseBitfield(allowChange.old),
              oldDeny: 0n,
              added: dangerousAdded,
              addedNames: listPermNames(dangerousAdded),
              critical: (dangerousAdded & CRITICAL_ESCALATION_PERMS) !== 0n,
            },
          ],
          source: 'audit',
        };
      }
    }
  }

  return { classification: 'cosmetic', escalations: [], source: 'none' };
}

/**
 * Classifies guild settings diffs. Only security-weakening or hijack changes escalate.
 */
function diffGuildSettings(oldSnap, newSnap, auditChanges = null) {
  const changes = [];
  const revert = {};

  if (oldSnap && newSnap) {
    if (oldSnap.vanityURLCode !== newSnap.vanityURLCode) {
      changes.push('vanity_url_code');
      revert.vanityURLCode = oldSnap.vanityURLCode;
    }
    if ((newSnap.verificationLevel ?? 0) < (oldSnap.verificationLevel ?? 0)) {
      changes.push('verification_level_drop');
      revert.verificationLevel = oldSnap.verificationLevel;
    }
    if ((newSnap.explicitContentFilter ?? 0) < (oldSnap.explicitContentFilter ?? 0)) {
      changes.push('explicit_content_filter_drop');
      revert.explicitContentFilter = oldSnap.explicitContentFilter;
    }
    if (
      (oldSnap.defaultMessageNotifications ?? 0) === 1 &&
      (newSnap.defaultMessageNotifications ?? 0) === 0
    ) {
      changes.push('default_notifications_all_messages');
      revert.defaultMessageNotifications = oldSnap.defaultMessageNotifications;
    }
    if ((newSnap.mfaLevel ?? 0) < (oldSnap.mfaLevel ?? 0)) {
      changes.push('mfa_level_drop');
    }
    return {
      classification: changes.length > 0 ? 'escalation' : 'cosmetic',
      changes,
      revert,
      source: 'snapshot',
    };
  }

  if (Array.isArray(auditChanges)) {
    for (const c of auditChanges) {
      if (c.key === 'vanity_url_code') {
        changes.push('vanity_url_code');
        revert.vanityURLCode = c.old;
      } else if (c.key === 'verification_level' && Number(c.new) < Number(c.old)) {
        changes.push('verification_level_drop');
        revert.verificationLevel = Number(c.old);
      } else if (c.key === 'explicit_content_filter' && Number(c.new) < Number(c.old)) {
        changes.push('explicit_content_filter_drop');
        revert.explicitContentFilter = Number(c.old);
      } else if (c.key === 'default_message_notifications' && Number(c.old) === 1 && Number(c.new) === 0) {
        changes.push('default_notifications_all_messages');
        revert.defaultMessageNotifications = Number(c.old);
      }
    }
    return {
      classification: changes.length > 0 ? 'escalation' : 'cosmetic',
      changes,
      revert,
      source: 'audit',
    };
  }

  return { classification: 'cosmetic', changes: [], revert: {}, source: 'none' };
}

/**
 * Checks whether a guildMemberUpdate added any dangerous role or permission.
 */
function diffMemberRoles(oldRoleIds, newRoleIds, roleLookup) {
  const oldSet = new Set(oldRoleIds || []);
  const addedDangerousRoles = [];
  let addedMask = 0n;

  for (const rId of newRoleIds || []) {
    if (oldSet.has(rId)) continue;
    const role = roleLookup(rId);
    if (!role) continue;
    const bits = parseBitfield(role.permissions);
    const dangerous = bits & DANGEROUS_PERMS;
    if (dangerous !== 0n) {
      addedDangerousRoles.push({ id: rId, name: role.name, dangerous, managed: Boolean(role.managed) });
      addedMask |= dangerous;
    }
  }

  if (addedDangerousRoles.length === 0) {
    return { classification: 'cosmetic', addedDangerousRoles: [], addedMask: 0n, critical: false };
  }
  return {
    classification: 'escalation',
    addedDangerousRoles,
    addedMask,
    addedNames: listPermNames(addedMask),
    critical: (addedMask & CRITICAL_ESCALATION_PERMS) !== 0n,
  };
}

function toNormalizedSet(arr) {
  const s = new Set();
  if (!Array.isArray(arr)) return s;
  for (const item of arr) {
    if (item === null || item === undefined) continue;
    s.add(String(item).trim().toLowerCase());
  }
  return s;
}

function hasRemovedItem(oldArr, newArr) {
  const next = toNormalizedSet(newArr);
  for (const item of toNormalizedSet(oldArr)) {
    if (!next.has(item)) return true;
  }
  return false;
}

function hasAddedItem(oldArr, newArr) {
  const prev = toNormalizedSet(oldArr);
  for (const item of toNormalizedSet(newArr)) {
    if (!prev.has(item)) return true;
  }
  return false;
}

function actionSeverityLost(oldActions, newActions) {
  if (!Array.isArray(oldActions) || oldActions.length === 0) return false;
  if (!Array.isArray(newActions)) return true;
  if (newActions.length < oldActions.length) return true;
  const oldTypes = new Map();
  for (const a of oldActions) {
    const t = a?.type;
    oldTypes.set(t, (oldTypes.get(t) || 0) + 1);
  }
  const newTypes = new Map();
  for (const a of newActions) {
    const t = a?.type;
    newTypes.set(t, (newTypes.get(t) || 0) + 1);
  }
  // If any blocking/timeout action count decreased (e.g. BlockMessage swapped to SendAlertMessage)
  for (const [t, cnt] of oldTypes.entries()) {
    if ((t === 1 || t === 3) && (newTypes.get(t) || 0) < cnt) return true;
  }
  return false;
}

/**
 * Classifies AutoMod rule updates using set membership (never length-only checks),
 * catching dummy-string keyword swaps, BlockMessage->Alert swaps, allowList expansion,
 * and equal-length exempt role/channel replacements.
 */
function diffAutoModRule(oldSnap, newSnap, auditChanges = null) {
  if (oldSnap && newSnap) {
    if (oldSnap.enabled && !newSnap.enabled) {
      return { classification: 'escalation', reasons: ['rule_disabled'] };
    }
    const reasons = [];
    if (actionSeverityLost(oldSnap.actions, newSnap.actions)) reasons.push('actions_weakened');

    const oldMeta = oldSnap.triggerMetadata || {};
    const newMeta = newSnap.triggerMetadata || {};
    if (hasRemovedItem(oldMeta.keywordFilter ?? oldMeta.keyword_filter, newMeta.keywordFilter ?? newMeta.keyword_filter)) {
      reasons.push('keywords_removed');
    }
    if (hasRemovedItem(oldMeta.regexPatterns ?? oldMeta.regex_patterns, newMeta.regexPatterns ?? newMeta.regex_patterns)) {
      reasons.push('regex_removed');
    }
    if (hasRemovedItem(oldMeta.presets, newMeta.presets)) {
      reasons.push('presets_removed');
    }
    if (hasAddedItem(oldMeta.allowList ?? oldMeta.allow_list, newMeta.allowList ?? newMeta.allow_list)) {
      reasons.push('allow_list_expanded');
    }
    if (hasAddedItem(oldSnap.exemptRoles, newSnap.exemptRoles)) {
      reasons.push('exempt_roles_expanded');
    }
    if (hasAddedItem(oldSnap.exemptChannels, newSnap.exemptChannels)) {
      reasons.push('exempt_channels_expanded');
    }

    return {
      classification: reasons.length > 0 ? 'escalation' : 'cosmetic',
      reasons,
    };
  }

  if (Array.isArray(auditChanges)) {
    const reasons = [];
    for (const c of auditChanges) {
      if (c.key === 'enabled' && c.old === true && c.new === false) {
        reasons.push('rule_disabled');
      } else if (c.key === 'actions' && actionSeverityLost(c.old, c.new)) {
        reasons.push('actions_weakened');
      } else if (c.key === 'trigger_metadata' && (c.old || c.new)) {
        const om = c.old || {};
        const nm = c.new || {};
        if (hasRemovedItem(om.keyword_filter ?? om.keywordFilter, nm.keyword_filter ?? nm.keywordFilter)) {
          reasons.push('keywords_removed');
        }
        if (hasRemovedItem(om.regex_patterns ?? om.regexPatterns, nm.regex_patterns ?? nm.regexPatterns)) {
          reasons.push('regex_removed');
        }
        if (hasRemovedItem(om.presets, nm.presets)) reasons.push('presets_removed');
        if (hasAddedItem(om.allow_list ?? om.allowList, nm.allow_list ?? nm.allowList)) {
          reasons.push('allow_list_expanded');
        }
      } else if (c.key === 'exempt_roles' && hasAddedItem(c.old, c.new)) {
        reasons.push('exempt_roles_expanded');
      } else if (c.key === 'exempt_channels' && hasAddedItem(c.old, c.new)) {
        reasons.push('exempt_channels_expanded');
      }
    }
    return {
      classification: reasons.length > 0 ? 'escalation' : 'cosmetic',
      reasons,
    };
  }

  return { classification: 'cosmetic', reasons: [] };
}

/**
 * Detects "reverse nuke" read-only lockdown sabotage (denying ViewChannel,
 * SendMessages, SendMessagesInThreads, or Connect to @everyone OR any role overwrite).
 */
function isEveryoneLockdownDeny(oldSnap, newSnap, _guildId, denyMask) {
  if (!oldSnap || !newSnap || !denyMask) return false;
  const mask = BigInt(denyMask);
  const oldMap = new Map((oldSnap.permissionOverwrites || []).map((o) => [o.id, o]));
  for (const newOw of newSnap.permissionOverwrites || []) {
    // Only flag @everyone or role overwrites (type === 0), not individual member mutes.
    if (newOw.type !== 0 && newOw.id !== _guildId) continue;
    const oldOw = oldMap.get(newOw.id);
    const oldDeny = parseBitfield(oldOw?.deny);
    const newDeny = parseBitfield(newOw?.deny);
    if (((newDeny & ~oldDeny) & mask) !== 0n) return true;
  }
  return false;
}

module.exports = {
  parseBitfield,
  listPermNames,
  diffRolePermissions,
  diffChannelOverwrites,
  diffGuildSettings,
  diffMemberRoles,
  diffAutoModRule,
  isEveryoneLockdownDeny,
};
