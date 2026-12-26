/*
 * Rp Dev Studios Antinuke Bot
 * Copyright (c) 2026 Rp Dev Studios — https://ranvirpardeshi.vercel.app
 * Licensed under the MIT License (see LICENSE)
 */
'use strict';

const { PerGuildBoundedMap } = require('../primitives/guildPartitionedMap');
const { PerGuildSlidingWindow, pruneTimestampMap } = require('../primitives/slidingWindow');
const { computeMessageSignals, diffMessageSignals, packSignalMeta } = require('../discord/textSignals');
const { snowflakeAgeMs } = require('../primitives/snowflake');
const { POLICY } = require('../policy');
const { POSTURES } = require('./posture');

/**
 * Engine 4: Guild-partitioned, content-diffed Anti-Spam, Webhook Shield &
 * Surgical External-App Guard.
 */
class AntiSpamEngine {
  constructor({ posture, profiler, riskHeat = null }) {
    this.posture = posture;
    this.profiler = profiler;
    this.riskHeat = riskHeat;
    this._recentMsgs = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: POLICY.LIMITS.RECENT_MSG_PER_GUILD,
      defaultTtlMs: POLICY.TTLS.RECENT_MSG_MS,
    });
    this._actors = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: 1_000,
      defaultTtlMs: POLICY.TTLS.ACTOR_SPAM_MS,
    });
    this._strikes = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: POLICY.LIMITS.STRIKES_PER_GUILD,
      defaultTtlMs: POLICY.TTLS.STRIKE_MS,
    });
    this._extAppAbuse = new PerGuildBoundedMap({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxPerGuild: 200,
      defaultTtlMs: POLICY.SPAM.EXT_APP_LOCK_WINDOW_MS * 4,
    });
    this._extAppLocks = new Map();
    this.windows = new PerGuildSlidingWindow({
      maxGuilds: POLICY.LIMITS.MAX_GUILDS,
      maxKeysPerGuild: 1_000,
      maxEventsPerKey: 64,
      idleTtlMs: POLICY.TTLS.WINDOW_IDLE_MS,
    });
  }

  _getActorState(guildId, key, now) {
    let st = this._actors.get(guildId, key, now);
    if (!st) {
      st = { dedupeRing: [], msgIdsByChan: new Map() };
    }
    this._actors.set(guildId, key, st, POLICY.TTLS.ACTOR_SPAM_MS, now);
    return st;
  }

  _pushMsgId(actorState, channelId, msgId, now) {
    if (!channelId || !msgId) return [];
    let list = actorState.msgIdsByChan.get(channelId);
    if (!list) {
      list = [];
      actorState.msgIdsByChan.set(channelId, list);
    }
    list.push({ id: msgId, at: now });
    const cutoff = now - POLICY.SPAM.MSG_ID_RING_TTL_MS;
    while (list.length > 0 && list[0].at < cutoff) list.shift();
    if (list.length > POLICY.LIMITS.DELETE_ID_RING_SIZE) {
      list.splice(0, list.length - POLICY.LIMITS.DELETE_ID_RING_SIZE);
    }
    if (actorState.msgIdsByChan.size > POLICY.SPAM.MAX_TRACKED_CHANNELS_PER_ACTOR) {
      for (const [cid, arr] of actorState.msgIdsByChan.entries()) {
        if (cid === channelId) continue;
        if (arr.length === 0 || arr[arr.length - 1].at < cutoff) {
          actorState.msgIdsByChan.delete(cid);
        }
      }
    }
    return list.map((x) => x.id);
  }

  _recordDedupe(actorState, sig, attachmentSig, channelId, windowMs, now) {
    const cutoff = now - Math.max(windowMs, POLICY.SPAM.CROSS_CHANNEL_WINDOW_MS);
    actorState.dedupeRing = actorState.dedupeRing.filter((e) => e.at >= cutoff);
    if (sig || attachmentSig) {
      actorState.dedupeRing.push({ sig, att: attachmentSig, at: now, channelId });
    }
    if (actorState.dedupeRing.length > POLICY.LIMITS.DEDUP_RING_SIZE * 2) {
      actorState.dedupeRing.splice(0, actorState.dedupeRing.length - POLICY.LIMITS.DEDUP_RING_SIZE * 2);
    }

    let sameCount = 0;
    const channels = new Set();
    for (const e of actorState.dedupeRing) {
      const matchText = Boolean(sig && e.sig === sig);
      const matchAtt = Boolean(attachmentSig && e.att === attachmentSig);
      if (!matchText && !matchAtt) continue;
      if (now - e.at <= windowMs) sameCount++;
      if (now - e.at <= POLICY.SPAM.CROSS_CHANNEL_WINDOW_MS) channels.add(e.channelId);
    }
    return { sameCount, crossChannelCount: channels.size };
  }

  /**
   * Shared edit-diff inspection across humans, bots, webhooks, and external apps.
   * Always enforces invites, @everyone, masked links, and mass mentions even on
   * old/uncached edits. Also passes addedLink through for bots and webhooks.
   */
  _inspectEdit(guildId, msg, signals, isEdit, now, { isBot = false, isWebhook = false } = {}) {
    const prev = msg?.id ? this._recentMsgs.get(guildId, msg.id, now) : null;
    if (msg?.id) this._recentMsgs.set(guildId, msg.id, packSignalMeta(signals), POLICY.TTLS.RECENT_MSG_MS, now);
    if (!isEdit) return { skip: false, delta: null };

    const delta = diffMessageSignals(prev, signals);
    if (!delta.contentChanged) {
      return { skip: true, code: 'EDIT_NO_CONTENT_CHANGE', delta };
    }

    const relevantThreat = delta.hasNewThreat || ((isBot || isWebhook) && delta.addedLink);
    if (!relevantThreat) {
      return { skip: true, code: 'EDIT_BENIGN', delta };
    }

    // Only pure uncached link edits (no invite/@everyone/masked/mass-mention) may skip when very old.
    if (
      !prev &&
      !isBot &&
      !isWebhook &&
      !signals.hasInvite &&
      !signals.mentionEveryone &&
      !signals.hasMaskedLink &&
      !signals.hasMassMention &&
      msg?.id &&
      snowflakeAgeMs(msg.id, now) > POLICY.SPAM.OLD_UNCACHED_EDIT_MS
    ) {
      return { skip: true, code: 'EDIT_OLD_UNCACHED', delta };
    }

    return { skip: false, delta };
  }

  nextTimeoutDuration(guildId, userId, now = Date.now()) {
    const prev = this._strikes.peek(guildId, userId, now);
    const strike = prev ? prev.strike + 1 : 1;
    this._strikes.set(guildId, userId, { strike, at: now }, POLICY.TTLS.STRIKE_MS, now);
    const ladder = POLICY.SPAM.TIMEOUT_LADDER_MS;
    return {
      strike,
      durationMs: ladder[Math.min(strike - 1, ladder.length - 1)],
    };
  }

  evaluateMessage({ guildId, channelId, msg, profile, isEdit = false, now = Date.now() }) {
    if (!profile || profile.isImmune) {
      return { action: 'ALLOW', code: 'IMMUNE' };
    }

    const isFreshJoiner =
      profile.tenureMs !== null && profile.tenureMs < POLICY.SPAM.NEW_JOINER_TENURE_MS;
    const isHeightened = this.posture.get(guildId, now) !== POSTURES.NORMAL;
    const strict = isHeightened || profile.onProbation || profile.automodQuarantined || isFreshJoiner;

    const signals = computeMessageSignals(msg, { isWebhook: false });
    const editCheck = this._inspectEdit(guildId, msg, signals, isEdit, now, {
      isBot: profile.isBot,
      strict,
    });
    if (editCheck.skip) {
      return { action: 'ALLOW', code: editCheck.code };
    }
    const delta = editCheck.delta;

    const state = this._getActorState(guildId, `spam:${profile.id}`, now);
    const recentIds = this._pushMsgId(state, channelId, msg?.id, now);

    const effectiveInvite = isEdit ? delta.addedInvite : signals.hasInvite;
    const effectiveEveryone = isEdit ? delta.addedEveryone : signals.mentionEveryone;
    const effectiveMassMention = isEdit ? delta.addedMassMention : signals.hasMassMention;
    const effectiveMasked = isEdit ? delta.addedMaskedLink : signals.hasMaskedLink;
    const effectiveLink = isEdit ? delta.addedLink : signals.hasLink;

    if (profile.isBot) {
      const risky = effectiveInvite || effectiveEveryone || effectiveMassMention || effectiveLink || effectiveMasked;
      const floodCount = !isEdit
        ? this.windows.record(guildId, `botflood:${profile.id}`, now, POLICY.SPAM.BOT_FLOOD_WINDOW_MS).length
        : this.windows.count(guildId, `botflood:${profile.id}`, POLICY.SPAM.BOT_FLOOD_WINDOW_MS, now);
      if (risky) {
        this.windows.record(guildId, `botspam:${profile.id}`, now, POLICY.SPAM.BOT_SPAM_WINDOW_MS);
      }
      const spamLimit = this.posture.effectiveLimit(guildId, POLICY.SPAM.BOT_SPAM_COUNT, {
        onProbation: profile.onProbation,
        floor: 2,
        now,
      });
      const baseBotFlood = profile.isTrustedBot ? POLICY.SPAM.BOT_FLOOD_COUNT * 2 : POLICY.SPAM.BOT_FLOOD_COUNT;
      const floodLimit = this.posture.effectiveLimit(guildId, baseBotFlood, {
        onProbation: profile.onProbation,
        floor: 6,
        now,
      });
      const spamCount = this.windows.count(guildId, `botspam:${profile.id}`, POLICY.SPAM.BOT_SPAM_WINDOW_MS, now);
      if (spamCount >= spamLimit || floodCount >= floodLimit) {
        this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'SPAM_BOT_FLOOD', { now });
        return {
          action: 'BAN_BOT',
          priority: 'P0',
          code: spamCount >= spamLimit ? 'SPAM_BOT_ABUSE' : 'SPAM_BOT_FLOOD',
          actorId: profile.id,
          deleteMessageIds: recentIds,
          channelId,
        };
      }
      return { action: 'ALLOW', code: 'BOT_WITHIN_LIMIT' };
    }

    let dupe = { sameCount: 0, crossChannelCount: 0 };
    if (!isEdit) {
      this.windows.record(guildId, `msg:${profile.id}`, now, POLICY.SPAM.USER_FLOOD_WINDOW_MS);
      dupe = this._recordDedupe(
        state,
        signals.dedupeSig,
        signals.attachmentSig,
        channelId,
        POLICY.SPAM.USER_DUPE_WINDOW_MS,
        now
      );
    }

    if (effectiveInvite) this.windows.record(guildId, `inv:${profile.id}`, now, POLICY.SPAM.USER_INVITE_WINDOW_MS);
    if (effectiveMassMention || effectiveEveryone) {
      this.windows.record(guildId, `ment:${profile.id}`, now, POLICY.SPAM.MASS_MENTION_WINDOW_MS);
    }

    const floodCount = this.windows.count(guildId, `msg:${profile.id}`, POLICY.SPAM.USER_FLOOD_WINDOW_MS, now);
    const invCount = this.windows.count(guildId, `inv:${profile.id}`, POLICY.SPAM.USER_INVITE_WINDOW_MS, now);
    const mentCount = this.windows.count(guildId, `ment:${profile.id}`, POLICY.SPAM.MASS_MENTION_WINDOW_MS, now);

    const floodLimit = this.posture.effectiveLimit(guildId, POLICY.SPAM.USER_FLOOD_COUNT, {
      onProbation: strict,
      floor: 4,
      now,
    });
    const invLimit = strict ? POLICY.SPAM.NEW_JOINER_INVITE_COUNT : POLICY.SPAM.USER_INVITE_COUNT;

    // Suspicious-only user spam heat (never counts normal plain-text chat!).
    let spamHeat = 0;
    let heatTriggered = false;
    if (this.riskHeat) {
      const fireSignal = (signal) => {
        const res = this.riskHeat.recordSpamSignal({ guildId, actorId: profile.id, signal, now });
        spamHeat = res.spamHeat;
        if (res.triggered) heatTriggered = true;
      };
      if (effectiveInvite) fireSignal('invite');
      if (effectiveEveryone) fireSignal('everyone');
      if (effectiveMasked) fireSignal('maskedLink');
      if (effectiveMassMention) fireSignal('massMention');
      if (dupe.crossChannelCount >= 2) fireSignal('crossChannelDupe');
      else if (dupe.sameCount >= 2) fireSignal('duplicate');
    }

    let code = null;
    if (isEdit && (effectiveInvite || effectiveEveryone || effectiveMasked || effectiveMassMention)) {
      code = 'SPAM_EDIT_INJECTED_THREAT';
    } else if (dupe.crossChannelCount >= POLICY.SPAM.CROSS_CHANNEL_DUPE_COUNT) {
      code = 'SPAM_CROSS_CHANNEL_DUPE';
    } else if (dupe.sameCount >= (strict ? 2 : POLICY.SPAM.USER_DUPE_COUNT)) {
      code = 'SPAM_DUPLICATE_BURST';
    } else if (invCount >= invLimit && effectiveInvite) {
      code = isFreshJoiner ? 'SPAM_NEW_JOINER_INVITE' : 'SPAM_INVITE_BURST';
    } else if (mentCount >= POLICY.SPAM.MASS_MENTION_WINDOW_COUNT && (effectiveMassMention || effectiveEveryone)) {
      code = 'SPAM_MENTION_FLOOD';
    } else if (floodCount >= floodLimit) {
      code = 'SPAM_MESSAGE_FLOOD';
    } else if (heatTriggered) {
      code = 'SPAM_COMBO_HEAT';
    }

    if (!code) {
      return { action: 'ALLOW', code: 'WITHIN_LIMIT', spamHeat };
    }

    this.profiler.setProbation(guildId, profile.id, code, POLICY.TTLS.PROBATION_SHORT_MS, now);
    const { strike, durationMs } = this.nextTimeoutDuration(guildId, profile.id, now);
    return {
      action: 'TIMEOUT_AND_DELETE',
      priority: 'P1',
      code,
      actorId: profile.id,
      channelId,
      deleteMessageIds: recentIds,
      durationMs,
      strike,
      spamHeat,
    };
  }

  evaluateWebhookMessage({ guildId, channelId, msg, whProfile, isEdit = false, now = Date.now() }) {
    if (!whProfile) return { action: 'ALLOW', code: 'NO_WEBHOOK' };

    const signals = computeMessageSignals(msg, { isWebhook: true });
    const editCheck = this._inspectEdit(guildId, msg, signals, isEdit, now, { isWebhook: true });
    if (editCheck.skip) {
      return { action: 'ALLOW', code: `WH_${editCheck.code}` };
    }

    const whKey = `wh:${whProfile.id}`;
    const state = this._getActorState(guildId, whKey, now);
    const recentIds = this._pushMsgId(state, channelId, msg?.id, now);

    const abusive = signals.mentionEveryone || signals.hasInvite || signals.hasMassMention || signals.hasMaskedLink;
    const floodCount = this.windows.record(guildId, `whflood:${whKey}`, now, POLICY.SPAM.WEBHOOK_FLOOD_WINDOW_MS).length;
    const abuseCount = abusive
      ? this.windows.record(guildId, `whabuse:${whKey}`, now, POLICY.SPAM.WEBHOOK_ABUSE_WINDOW_MS).length
      : this.windows.count(guildId, `whabuse:${whKey}`, POLICY.SPAM.WEBHOOK_ABUSE_WINDOW_MS, now);

    if (whProfile.actorType === 'webhook_follower') {
      if (floodCount >= POLICY.SPAM.FOLLOWER_FLOOD_COUNT) {
        return {
          action: 'DELETE_WH_BURST',
          priority: 'P1',
          code: 'WH_FOLLOWER_FLOOD',
          webhookId: whProfile.id,
          channelId,
          deleteMessageIds: recentIds,
          deleteWebhook: false,
          alertOwner: true,
        };
      }
      return { action: 'ALLOW', code: 'WH_FOLLOWER_OK' };
    }

    // Application webhooks are guarded against @everyone, invites, masked links, mass mentions & floods.
    if (whProfile.actorType === 'webhook_app') {
      const appAbuse = abusive
        ? this.windows.record(guildId, `whapp_ab:${whKey}`, now, POLICY.SPAM.WEBHOOK_ABUSE_WINDOW_MS).length
        : this.windows.count(guildId, `whapp_ab:${whKey}`, POLICY.SPAM.WEBHOOK_ABUSE_WINDOW_MS, now);
      if (
        floodCount >= POLICY.SPAM.WEBHOOK_APP_FLOOD_COUNT ||
        appAbuse >= POLICY.SPAM.WEBHOOK_ABUSE_COUNT
      ) {
        return {
          action: 'DELETE_WH_BURST',
          priority: 'P1',
          code: 'WH_APP_ABUSE_FLOOD',
          webhookId: whProfile.id,
          channelId,
          deleteMessageIds: recentIds,
          deleteWebhook: false,
          alertOwner: true,
        };
      }
      return { action: 'ALLOW', code: 'WH_APP_OK' };
    }

    if (whProfile.ownerIsGuildOwner) {
      if (abuseCount >= POLICY.SPAM.OWNER_WEBHOOK_HIJACK_COUNT || floodCount >= POLICY.SPAM.WEBHOOK_FLOOD_COUNT) {
        this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'WH_OWNER_TOKEN_HIJACK', { now });
        return {
          action: 'DELETE_WH_BURST',
          priority: 'P1',
          code: 'WH_OWNER_SUSPECTED_HIJACK',
          webhookId: whProfile.id,
          channelId,
          deleteMessageIds: recentIds,
          deleteWebhook: false,
          alertOwner: true,
        };
      }
      return { action: 'ALLOW', code: 'WH_OWNER_OK' };
    }

    const freshAbuse = whProfile.isFresh && (signals.mentionEveryone || signals.hasInvite);
    if (!freshAbuse && abuseCount < POLICY.SPAM.WEBHOOK_ABUSE_COUNT && floodCount < POLICY.SPAM.WEBHOOK_FLOOD_COUNT) {
      return { action: 'ALLOW', code: 'WH_WITHIN_LIMIT' };
    }

    this.posture.markHostile(guildId, POSTURES.HEIGHTENED, 'WH_ROGUE_SPAM', { now });
    return {
      action: 'KILL_WEBHOOK',
      priority: 'P1',
      code: freshAbuse ? 'WH_FRESH_ABUSE' : 'WH_SPAM_FLOOD',
      webhookId: whProfile.id,
      ownerId: whProfile.ownerId,
      channelId,
      deleteMessageIds: recentIds,
      deleteWebhook: whProfile.type !== null,
    };
  }

  evaluateExternalAppMessage({
    guildId,
    channelId,
    parentChannelId = null,
    isThread = false,
    msg,
    invokerProfile,
    isEdit = false,
    now = Date.now(),
  }) {
    if (!invokerProfile || invokerProfile.isImmune) {
      return { action: 'ALLOW', code: 'IMMUNE' };
    }

    const signals = computeMessageSignals(msg, { isWebhook: false });
    const editCheck = this._inspectEdit(guildId, msg, signals, isEdit, now, {
      strict: invokerProfile.onProbation,
    });
    if (editCheck.skip) {
      return { action: 'ALLOW', code: `EXT_APP_${editCheck.code}` };
    }

    const actorKey = `ext:${invokerProfile.id}`;
    const state = this._getActorState(guildId, actorKey, now);
    const recentIds = this._pushMsgId(state, channelId, msg?.id, now);
    const count = this.windows.record(guildId, actorKey, now, POLICY.SPAM.USER_FLOOD_WINDOW_MS).length;
    const isThreat = signals.hasInvite || signals.mentionEveryone || signals.hasMassMention || signals.hasMaskedLink;

    const extLimit = invokerProfile.onProbation
      ? POLICY.SPAM.EXT_APP_PROBATION_FLOOD_COUNT
      : POLICY.SPAM.EXT_APP_USER_FLOOD_COUNT;
    if (!isThreat && count < extLimit) {
      return { action: 'ALLOW', code: 'EXT_APP_WITHIN_LIMIT' };
    }

    this.profiler.setProbation(guildId, invokerProfile.id, 'ext_app_spam', POLICY.TTLS.PROBATION_SHORT_MS, now);
    const { strike, durationMs } = this.nextTimeoutDuration(guildId, invokerProfile.id, now);

    const scopeKey = isThread && parentChannelId ? `parent:${parentChannelId}` : `chan:${channelId}`;
    let abuseMap = this._extAppAbuse.get(guildId, scopeKey, now);
    if (!abuseMap) abuseMap = new Map();
    const cutoff = now - POLICY.SPAM.EXT_APP_LOCK_WINDOW_MS;
    pruneTimestampMap(abuseMap, cutoff);
    abuseMap.set(invokerProfile.id, now);
    this._extAppAbuse.set(guildId, scopeKey, abuseMap, POLICY.SPAM.EXT_APP_LOCK_WINDOW_MS * 4, now);

    let lockThread = false;
    let lockParent = false;
    if (isThread) {
      const tKey = `thread:${channelId}`;
      let tMap = this._extAppAbuse.get(guildId, tKey, now);
      if (!tMap) tMap = new Map();
      pruneTimestampMap(tMap, cutoff);
      tMap.set(invokerProfile.id, now);
      this._extAppAbuse.set(guildId, tKey, tMap, POLICY.SPAM.EXT_APP_LOCK_WINDOW_MS * 4, now);
      if (tMap.size >= POLICY.SPAM.EXT_APP_THREAD_LOCK_USERS) lockThread = true;
    }

    if (abuseMap.size >= POLICY.SPAM.EXT_APP_PARENT_LOCK_USERS) {
      lockParent = true;
    }

    return {
      action: 'EXT_APP_CONTAIN',
      priority: 'P1',
      code: isThreat ? 'EXT_APP_THREAT' : 'EXT_APP_SPAM',
      actorId: invokerProfile.id,
      channelId,
      parentChannelId: parentChannelId || channelId,
      deleteMessageIds: recentIds,
      durationMs,
      strike,
      lockThread,
      lockParent,
    };
  }

  isExtAppLocked(targetChannelId) {
    return this._extAppLocks.has(targetChannelId);
  }

  recordExtAppLock(guildId, targetChannelId, kind, priorAllowState, now = Date.now()) {
    const existing = this._extAppLocks.get(targetChannelId);
    const savedPrior = existing ? existing.priorState : priorAllowState;
    this._extAppLocks.set(targetChannelId, {
      guildId,
      channelId: targetChannelId,
      kind,
      priorState: savedPrior,
      unlockAt: now + POLICY.SPAM.EXT_APP_UNLOCK_MS,
    });
  }

  listExpiredExtAppLocks(now = Date.now()) {
    const expired = [];
    for (const lock of this._extAppLocks.values()) {
      if (lock.unlockAt <= now) expired.push(lock);
    }
    return expired;
  }

  clearExtAppLock(channelId) {
    this._extAppLocks.delete(channelId);
  }

  deleteByChannel(guildId, channelId) {
    this._extAppAbuse.delete(guildId, `chan:${channelId}`);
    this._extAppAbuse.delete(guildId, `thread:${channelId}`);
    this._extAppAbuse.delete(guildId, `parent:${channelId}`);
    const lock = this._extAppLocks.get(channelId);
    if (lock?.kind === 'thread') this._extAppLocks.delete(channelId);
  }

  deleteByGuild(guildId) {
    this.windows.deleteGuild(guildId);
    this._actors.deleteGuild(guildId);
    this._recentMsgs.deleteGuild(guildId);
    this._strikes.deleteGuild(guildId);
    this._extAppAbuse.deleteGuild(guildId);
    for (const [chId, lock] of this._extAppLocks.entries()) {
      if (lock.guildId === guildId) this._extAppLocks.delete(chId);
    }
  }

  sweep(now = Date.now()) {
    this._recentMsgs.sweep(now);
    this._actors.sweep(now);
    this._strikes.sweep(now);
    this._extAppAbuse.sweep(now);
    this.windows.sweep(now);
  }
}

module.exports = { AntiSpamEngine };
