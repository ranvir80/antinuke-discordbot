# Rp Dev Studios Antinuke Bot — Complete Architecture & Reference

> Back to the quick setup guide: **[README.md](README.md)**

This document covers the internal architecture, decision model, all 5 security engines, exponential-decay heat lanes, exact thresholds from [`src/policy.js`](src/policy.js), enforcement ordering, project layout, and zero-DB trade-offs.

---

## 1. The 3-Axis Decision Model

Instead of a single blended heat number where normal chat triggers fake raids and admin multipliers weaken security, every decision is separated across **3 independent axes**:

1. **Action (Intent via Diff):** Inspects actual permission bitfields and setting diffs (`old` vs `new` snapshots first, Audit Log fallback). Cosmetic edits (role colors, names, icon changes, Discord embed unfurls) and defensive actions (removing `Administrator`, denying channel perms) are **never** penalized.
2. **Timing (Cadence & Dual Horizons):** Tracks both **fast bursts** (10–15s) and **slow-drip attacks** (2–5m), plus inter-arrival cadence jitter (`SCRIPTED_CADENCE_MIN_COUNT: 3`, avg `< 650ms`, stddev `< 250ms`) to catch scripted wipes.
3. **Context (Live Guild Posture & Probation):** Each server moves automatically between 4 postures based solely on verified hostile signals (never normal chat).

### Guild Posture State Machine

```text
NORMAL ──(confirmed escalation / anomaly)──► HEIGHTENED ──(multi-actor wave / raid)──► LOCKDOWN
  ▲                                                                                        │
  └───────────────(queue drained + calm)─── RECOVERY ◄────────(5 min calm)────────────────┘
```

| Constant (`POLICY.POSTURE`) | Value | Behavior |
| :--- | :--- | :--- |
| `HEIGHTENED_CALM_EXIT_MS` | `3 min` | Calm duration before leaving `HEIGHTENED`. |
| `LOCKDOWN_CALM_EXIT_MS` | `5 min` | Calm duration before entering `RECOVERY`. |
| `RECOVERY_DURATION_MS` | `2 min` | Post-lockdown stabilization period. |
| `HEIGHTENED_LIMIT_SCALE` | `0.65` | Tightens action thresholds to 65% in `HEIGHTENED`. |
| `PROBATION_LIMIT_SCALE` | `0.5` | Tightens limits to 50% for actors on probation. |
| `LOCKDOWN_DESTRUCTIVE_LIMIT` | `1` | Single destructive action threshold during `LOCKDOWN`. |

---

## 2. The 5 Independent Engines

| Engine | Module | What It Protects Against | Key Safeguards |
| :--- | :--- | :--- | :--- |
| **Anti-Nuke** | [`src/engines/antiNuke.js`](src/engines/antiNuke.js) | Mass channel/role deletes, bans, kicks, prunes, webhook/channel/role creation bursts, slow-drip & distributed combo attacks | Hybrid exact dual windows + isolated **User-Level (`ACTOR_NUKE`, 120s half-life)** & **Guild-Level (`GUILD_NUKE`, 45s half-life)** exponential-decay heat; zero admin/mod discounts on destructive actions; 1-strike `MemberPrune` stop; distributed lockdown quarantines all contributors and bans heavy ones; deduped provisional state + audit crediting; wider ban/kick budget for `VerifiedBot` / `TRUSTED_BOT_IDS` (still capped on deletes). |
| **Anti-Escalation** | [`src/engines/antiEscalation.js`](src/engines/antiEscalation.js) | Silent `Administrator`/dangerous perm grants, channel overwrites, member role escalations, AutoMod rule deletion, vanity/security hijacks, fresh `Admin` bot adds | Snapshot-first BigInt bitfield diffing; Audit Log `$add` fallback for uncached members; auto-reverts unauthorized role/overwrite/member-role/guild/AutoMod changes; inspects bots immediately on join. |
| **Anti-Raid** | [`src/engines/antiRaid.js`](src/engines/antiRaid.js) | Coordinated join raids (new **and** aged accounts) | **Join-only** (decoupled from chat); EMA rolling baseline + memberCount scaling; shared avatar hash, username prefix, and account-age cluster forensics; retroactive burst action; native `PUT /guilds/:id/incident-actions` with ownership tracking so it never overwrites a manual admin lock. |
| **Anti-Spam / Webhook / Ext-App** | [`src/engines/antiSpam.js`](src/engines/antiSpam.js) | Message floods, alternating A/B/A/B dupes, cross-channel copy-paste raids, edit-injected invites, rogue webhooks, User-Install external apps | Fast ASCII text scanner; compact bitflag edit cache (`{ h, f }`, ~64 bytes/msg); ignores pure Discord embed unfurls & pagination edits; catches plain-text bot floods; coalesced `guild.fetchWebhooks()` resolver; never deletes `ChannelFollower` or owner webhooks blindly (burst-deletes + alerts if owner token looks hijacked); surgical ext-app ladder (msg → user timeout → thread lock → parent last resort). |
| **Slowmode & Recovery** | [`src/engines/slowmode.js`](src/engines/slowmode.js) | Channel floods, mid-nuke rate-limit waste, stuck slowmodes | Per-channel rate limiter + raid floor; **5-second tick** steps down and restores slowmode even in completely quiet channels; drops tracking immediately if staff manually changes slowmode; P2 channel shell recreation gated behind calm grace (`4s`) and capped (`2/tick`, `10/min`, `429` backoff). |

---

## 3. Enforcement Priority Pipeline (P0 → P3)

Handled by [`src/enforce/coordinator.js`](src/enforce/coordinator.js) and [`src/enforce/actions.js`](src/enforce/actions.js):

```text
P0 Stop the bleeding   → strip manageable dangerous roles → verify remaining perms → ban/kick if still dangerous
P1 Contain             → incident-actions raid lock, bulkDelete spam burst, timeout, kill rogue webhook
P2 Recover (gated)     → revert role/overwrite/member-role/guild/AutoMod diffs, recreate deleted channel shells
P3 Cleanup             → slowmode step-down/restore, unlock expired thread/ext-app locks, LRU/TTL cache sweep
```

### Permission Bitmasks

Defined in [`src/policy.js`](src/policy.js):

- **`DANGEROUS_PERMS`:** `Administrator`, `ManageGuild`, `ManageChannels`, `ManageRoles`, `ManageWebhooks`, `BanMembers`, `KickMembers`, `MentionEveryone`
- **`CRITICAL_ESCALATION_PERMS`:** `Administrator`, `ManageGuild`, `ManageRoles`, `ManageChannels`, `ManageWebhooks`

---

## 4. Isolated Exponential-Decay Heat Lanes

Defined in `POLICY.HEAT` ([`src/policy.js`](src/policy.js)). Normal chat never mixes into nuke/raid math.

| Lane | Half-Life | Max | Thresholds |
| :--- | :--- | :--- | :--- |
| **`ACTOR_NUKE`** | `120s` | `220` | Quarantine at `72`, Ban at `100` |
| **`GUILD_NUKE`** | `45s` | `320` | `HEIGHTENED` at `65`, Lockdown Quarantine at `110`, Lockdown Ban at `175` (heavy contributor ≥ `40` heat, count ≥ `2` in `60s`) |
| **`ACTOR_SPAM`** | `30s` | `160` | Timeout at `65` |

- `CREDITED_TARGET_TTL_MS`: `15s`
- `VERIFIED_BOT_MOD_SCALE`: `0.5`

### Heat Weights

**Nuke Weights (`POLICY.HEAT.NUKE_WEIGHTS`):**

| Action | Weight | Action | Weight |
| :--- | :---: | :--- | :---: |
| `rolePermGrant` / `overwriteGrant` / `memberRoleEscalation` | `45` | `channelDelete` / `roleDelete` / `guildDowngrade` | `40` |
| `autoModTamper` | `35` | `botAddBurst` | `30` |
| `webhookCreate` | `25` | `massLockdownDeny` | `22` |
| `webhookDelete` / `channelOverwriteDelete` / `memberBan` | `20` | `scheduledEventDelete` | `18` |
| `massRename` | `16` | `threadDelete` / `memberKick` | `15` |
| `memberDisconnect` / `channelCreate` / `roleCreate` | `12` | `memberMove` / `inviteCreate` / `inviteDelete` / `emojiDelete` / `stickerDelete` | `10` |

**Spam Weights (`POLICY.HEAT.SPAM_WEIGHTS`):**

| Signal | Weight |
| :--- | :---: |
| `everyone` | `40` |
| `invite` / `maskedLink` / `duplicate` / `crossChannelDupe` | `35` |
| `massMention` | `30` |

---

## 5. Exact Anti-Nuke Dual-Window Limits

All values from `POLICY.NUKE.LIMITS` ([`src/policy.js`](src/policy.js)):

| Action | Fast Window (`warn/quarantine` / `banAt`) | Slow Window (`warn/quarantine` / `banAt`) |
| :--- | :--- | :--- |
| `channelDelete` | `3` / `4` in `10s` | `5` / `7` in `5m` |
| `roleDelete` | `3` / `4` in `10s` | `5` / `7` in `5m` |
| `memberBan` (normal) | `4` / `6` in `10s` | `8` / `12` in `5m` |
| `memberBan` (VerifiedBot) | `6` / `10` in `10s` | `14` / `22` in `5m` |
| `memberBan` (`TRUSTED_BOT_IDS`) | `18` / `28` in `10s` | `45` / `65` in `5m` |
| `memberKick` (normal) | `4` / `6` in `10s` | `8` / `12` in `5m` |
| `memberKick` (VerifiedBot) | `6` / `10` in `10s` | `14` / `22` in `5m` |
| `memberKick` (`TRUSTED_BOT_IDS`) | `18` / `28` in `10s` | `45` / `65` in `5m` |
| `channelCreate` | `5` / `8` in `10s` | `12` / `18` in `2m` |
| `roleCreate` | `5` / `8` in `10s` | `12` / `18` in `2m` |
| `webhookCreate` / `webhookDelete` | `4` / `6` in `15s` | `8` / `12` in `5m` |
| `threadDelete` | `5` / `8` in `15s` | `10` / `16` in `5m` |
| `channelOverwriteDelete` | `4` / `6` in `15s` | `8` / `12` in `5m` |
| `inviteCreate` / `inviteDelete` | `6` / `10` in `15s` | `14` / `22` in `5m` |
| `scheduledEventDelete` | `4` / `6` in `15s` | `8` / `12` in `5m` |
| `memberDisconnect` | `6` / `10` in `10s` | `14` / `22` in `2m` |
| `memberMove` | `8` / `14` in `10s` | `18` / `28` in `2m` |
| `emojiDelete` / `stickerDelete` | `6` / `10` in `15s` | `12` / `20` in `5m` |
| `massLockdownDeny` | `4` / `6` in `15s` | `8` / `12` in `2m` |
| `massRename` | `5` / `8` in `15s` | `10` / `16` in `2m` |

### Guild Circuit Breaker (`POLICY.NUKE.GUILD_CIRCUIT`)

- `DESTRUCTIVE_WINDOW_MS`: `10s`
- `PROVISIONAL_DESTRUCTIVE_LIMIT`: `3`
- `SINGLE_ACTOR_DESTRUCTIVE_LIMIT`: `8`
- `MULTI_ACTOR_WINDOW_MS`: `12s` · `MIN_ACTORS`: `2` · `COMBINED_LIMIT`: `4`
- `PRUNE_ONE_SHOT_IMMEDIATE`: `true` · `SILENT_PRUNE_REMOVE_COUNT`: `10` in `10s`

---

## 6. Tuning Other Policy Sections

All policy constants live in [`src/policy.js`](src/policy.js):

- **Escalation (`POLICY.ESCALATION`):** `FRESH_BOT_AGE_MS` (`7d`), `BOT_ADD_BURST_COUNT` (`2` in `30s`), `AUTOMOD_DELETE_QUARANTINE_COUNT` (`2` in `5m`), `PERM_ESCALATION_BAN_COUNT` (`2` in `30s`), `GUILD_HIJACK_BAN_COUNT` (`2` in `60s`).
- **Raid (`POLICY.RAID`):** `JOIN_WINDOW_MS` (`15s`), `SLOW_JOIN_WINDOW_MS` (`60s`), `JOIN_MIN_THRESHOLD` (`6`), `JOIN_MAX_THRESHOLD` (`40`), `EMA_MULTIPLIER` (`3.5`), `EMA_ALPHA` (`0.12`), `NEW_ACC_BAN_MS` (`6h`), `NEW_ACC_KICK_MS` (`48h`), `YOUNG_ACC_MS` (`7d`), `INCIDENT_LOCK_DURATION_MS` (`30m`), `ACTION_CONCURRENCY` (`4`).
- **Spam (`POLICY.SPAM`):** `USER_FLOOD_COUNT` (`7` in `4s`), `USER_DUPE_COUNT` (`4` in `12s`), `USER_INVITE_COUNT` (`2` in `20s`), `CROSS_CHANNEL_DUPE_COUNT` (`3` in `15s`), `BOT_FLOOD_COUNT` (`12` in `5s`), `WEBHOOK_FLOOD_COUNT` (`8` in `4s`), `TIMEOUT_LADDER_MS` (`1m → 10m → 1h`), `EXT_APP_UNLOCK_MS` (`10m`).
- **Slowmode (`POLICY.SLOWMODE.TIERS`):**
  - Tier `0`: `0` msgs/5s → `0s`
  - Tier `1`: `8` msgs/5s → `5s`
  - Tier `2`: `15` msgs/5s → `15s` *(also `RAID_FLOOR_TIER`)*
  - Tier `3`: `25` msgs/5s → `60s`
- **Recovery (`POLICY.RECOVERY`):** `CALM_GRACE_MS` (`4s`), `MAX_CHANNELS_PER_TICK` (`2`), `MAX_CHANNELS_PER_MIN` (`10`), `MAX_OTHER_PER_TICK` (`4`), `MAX_RETRIES` (`3`), `SHUTDOWN_RESTORE_TIMEOUT_MS` (`4s`).

---

## 7. Project Layout

```text
smallnuke/
├── index.js                         # Convenience launcher (node index.js)
├── .env.example                     # Environment template
├── package.json                     # Scripts, Node >=20 engine, discord.js & dotenv
├── README.md                        # Quick start guide for server owners
├── ARCHITECTURE.md                  # This complete technical reference
├── src/
│   ├── index.js                     # Env loading, safe DRY_RUN default, logger, signal handlers
│   ├── policy.js                    # Single source of truth for all limits, bitmasks & TTLs
│   ├── bot.js                       # Discord client, cache limits, event wiring, shutdown
│   ├── handlers/
│   │   ├── correlatedEvents.js      # Two-phase event handling + audit correlation
│   │   ├── messagePipeline.js       # Message/edit ingestion & spam/webhook/ext-app dispatch
│   │   └── tickLoop.js              # 5s periodic loop (recovery, slowmode step-down, cache sweep)
│   ├── primitives/
│   │   ├── boundedMap.js            # Hard-bounded LRU + TTL map
│   │   ├── decayCounter.js          # Exponential-decay counter
│   │   ├── emaBaseline.js           # Rolling EMA baseline tracker
│   │   ├── guildPartitionedMap.js   # Per-guild partitioned bounded storage
│   │   ├── logger.js                # Structured JSON logger
│   │   ├── slidingWindow.js         # Exact sliding-window event tracker
│   │   └── snowflake.js             # Discord snowflake timestamp/age helpers
│   ├── discord/
│   │   ├── capabilities.js          # Permission audits & role hierarchy checks
│   │   ├── correlator.js            # Provisional event ↔ Audit Log correlator
│   │   ├── diffInspector.js         # Snapshot-first BigInt permission & setting diffing
│   │   ├── profiler.js              # Actor/member risk profiling & tenure helpers
│   │   ├── snapshots.js             # In-memory channel, role & AutoMod snapshots
│   │   ├── textSignals.js           # Fast ASCII scanner, invite/masked-link/hash detection
│   │   └── webhookResolver.js       # Coalesced guild.fetchWebhooks() resolver
│   ├── engines/
│   │   ├── posture.js               # Guild posture state machine
│   │   ├── riskHeat.js              # Isolated exponential-decay heat lanes
│   │   ├── antiNuke.js              # Anti-nuke engine
│   │   ├── antiEscalation.js        # Anti-escalation engine
│   │   ├── antiRaid.js              # Join-only anti-raid engine
│   │   ├── antiSpam.js              # Anti-spam, webhook & external-app engine
│   │   └── slowmode.js              # Adaptive slowmode controller
│   └── enforce/
│       ├── actions.js               # Raw Discord REST enforcement wrappers
│       └── coordinator.js           # P0–P3 priority enforcement coordinator
└── test/
    ├── actions.test.js              # Enforcement action tests
    ├── diffAndCorrelator.test.js    # Snapshot diff & audit correlator tests
    ├── engines.test.js              # All engine behavior tests
    ├── integration.test.js          # End-to-end event pipeline tests
    ├── memory.test.js               # 50,000-event memory soak test
    ├── primitives.test.js           # BoundedMap, SlidingWindow, EMA, etc.
    └── riskHeat.test.js             # Exponential-decay heat lane tests
```

---

## 8. Resource Profile & Verification

- **Low RAM:** `MessageManager: 0`, tight member/user caches (`300`), compact bitflag message edit cache (`{ h, f }`), and hard-bounded LRU/TTL maps (`POLICY.LIMITS`) swept every `5s`.
- **Low CPU:** ASCII fast path skips Unicode `NFKC` and URL/invite regexes on ordinary chat; inline hash normalization avoids extra string allocations; coalesced audit & webhook REST calls prevent request storms.
- **Safe Process Lifecycle (`src/index.js`):**
  - `DRY_RUN` defaults to `true` when unset or invalid — live enforcement requires explicit `DRY_RUN=false` (or `0` / `no`).
  - `SIGINT`, `SIGTERM`, and `uncaughtException` trigger graceful shutdown (`bot.shutdown`) with a `5s` hard exit guard (`4s` slowmode restore timeout).

Run verification anytime:

```bash
npm run check   # node --check on all JS files
npm test        # node:test suite including 50k-event memory soak
```

---

## 9. Honest Zero-DB Limits

- **In-memory state resets on restart:** Snapshots, EMA baselines, probation timers, and slowmode tracking are rebuilt live on startup (`SIGINT`/`SIGTERM` restores bot-managed slowmodes in parallel with a `4s` deadline).
- **Deleted channel message history:** Discord permanently deletes messages when a channel is deleted; shell recreation restores structure, topic, position, slowmode, and overwrites — not old messages.
- **No persistent whitelist UI:** Use `TRUSTED_BOT_IDS` in `.env` if you run very busy mod/ticket bots.

---

## License

MIT © [Rp Dev Studios](https://ranvirpardeshi.vercel.app) — see [LICENSE](LICENSE).
