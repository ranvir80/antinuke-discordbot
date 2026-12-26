# Rp Dev Studios Antinuke Bot

Built by **Rp Dev Studios** — [ranvirpardeshi.vercel.app](https://ranvirpardeshi.vercel.app)

A solid single-process, zero-DB Discord antinuke bot built for drop-in anti-nuke, anti-escalation, anti-raid, anti-spam, webhook, external-app, and adaptive slowmode protection.

No database. No dashboard. No slash-command setup. Configure your token, place the bot role properly, run it in `DRY_RUN=true` to verify logs, then switch to live mode.

---

## How It Works

Instead of a single blended heat number where normal chat triggers fake raids and admin multipliers weaken security, Rp Dev Studios Antinuke Bot separates every decision across **3 axes**:

1. **Action (Intent via Diff):** Inspects actual permission bitfields and setting diffs (`old` vs `new` snapshots first, Audit Log fallback). Cosmetic edits (role colors, names, icon changes, Discord embed unfurls) and defensive actions (removing `Administrator`, denying channel perms) are **never** penalized.
2. **Timing (Cadence & Dual Horizons):** Tracks both **fast bursts** (5–15s) and **slow-drip attacks** (2–5m), plus inter-arrival cadence jitter to catch scripted wipes.
3. **Context (Live Guild Posture & Probation):** Each server moves automatically between 4 postures based solely on verified hostile signals (never normal chat):

```text
NORMAL ──(confirmed escalation / anomaly)──► HEIGHTENED ──(multi-actor wave / raid)──► LOCKDOWN
  ▲                                                                                        │
  └───────────────(queue drained + calm)─── RECOVERY ◄────────(5 min calm)────────────────┘
```

### The 5 Independent Engines

| Engine | What It Protects Against | Key Safeguards |
| :--- | :--- | :--- |
| **Anti-Nuke** | Mass channel/role deletes, bans, kicks, prunes, webhook/channel/role creation bursts, slow-drip & distributed combo attacks | Hybrid exact dual windows + isolated **User-Level (`actorNuke`, 90s half-life)** & **Guild-Level (`guildNuke`, 45s half-life)** exponential-decay heat; zero admin/mod discounts on destructive actions; 1-strike `MemberPrune` stop; distributed lockdown quarantines all contributors and bans heavy ones; deduped provisional state + audit crediting; wider ban/kick budget for `VerifiedBot` / `TRUSTED_BOT_IDS` (still capped on deletes). |
| **Anti-Escalation** | Silent `Administrator`/dangerous perm grants, channel overwrites, member role escalations, AutoMod rule deletion, vanity/security hijacks, fresh `Admin` bot adds | Snapshot-first BigInt bitfield diffing; Audit Log `$add` fallback for uncached members; auto-reverts unauthorized role/overwrite/member-role/guild/AutoMod changes; inspects bots immediately on join. |
| **Anti-Raid** | Coordinated join raids (new **and** aged accounts) | **Join-only** (decoupled from chat!); EMA rolling baseline + memberCount scaling; shared avatar hash, username prefix, and account-age cluster forensics; retroactive burst action; native `PUT /guilds/:id/incident-actions` with ownership tracking so it never overwrites a manual admin lock. |
| **Anti-Spam / Webhook / Ext-App** | Message floods, alternating A/B/A/B dupes, cross-channel copy-paste raids, edit-injected invites, rogue webhooks, User-Install external apps | Fast ASCII text scanner; compact bitflag edit cache (~64 bytes/msg); ignores pure Discord embed unfurls & pagination edits; catches plain-text bot floods; coalesced `guild.fetchWebhooks()` resolver; never deletes `ChannelFollower` or owner webhooks blindly (burst-deletes + alerts if owner token looks hijacked); surgical ext-app ladder (msg → user timeout → thread lock → parent last resort). |
| **Slowmode & Recovery** | Channel floods, mid-nuke rate-limit waste, stuck slowmodes | Per-channel rate limiter + raid floor; **5-second tick** steps down and restores slowmode even in completely quiet channels; drops tracking immediately if staff manually changes slowmode; P2 channel shell recreation gated behind calm grace (`4s`) and capped (`2/tick`, `10/min`, `429` backoff). |

### Enforcement Priority Order

```text
P0 Stop the bleeding   → strip manageable dangerous roles → verify remaining perms → ban/kick if still dangerous
P1 Contain             → incident-actions raid lock, bulkDelete spam burst, timeout, kill rogue webhook
P2 Recover (gated)     → revert role/overwrite/member-role/guild/AutoMod diffs, recreate deleted channel shells
P3 Cleanup             → slowmode step-down/restore, unlock expired thread/ext-app locks, LRU/TTL cache sweep
```

---

## Requirements

- **Node.js** `>= 20.0.0`
- A Discord bot application from the [Discord Developer Portal](https://discord.com/developers/applications)

---

## Step-by-Step Setup

### 1. Discord Developer Portal Setup
1. Create an Application → **Bot** tab → copy your **Bot Token**.
2. Under **Privileged Gateway Intents**, enable **both**:
   - **Server Members Intent** (`GuildMembers`) — required for join raids, bot-add permission checks, tenure, and quarantine.
   - **Message Content Intent** (`MessageContent`) — required for spam, invite, masked-link, dedupe, and edit-diff inspection.
3. Under **OAuth2 → URL Generator**:
   - Scopes: `bot`
   - Bot Permissions (recommended minimum for full protection):
     - `Administrator` *(simplest for full anti-nuke & overwrite recovery)*, **OR** grant all of:
     - `View Audit Log`, `Manage Server`, `Manage Roles`, `Manage Channels`, `Manage Webhooks`, `Kick Members`, `Ban Members`, `Moderate Members`, `Manage Messages`, `Manage Threads`, `Read Message History`, `View Channels`.

### 2. Discord Role Hierarchy Setup (Critical!)

Discord **strictly enforces** role position from top to bottom. No bot can ban, kick, timeout, or strip roles from anyone whose highest role sits **at or above** the bot's role.

```text
[ 1 ]  Server Owner                    ← Always immune (cannot be touched by any bot)
[ 2 ]  Antinuke Bot (bot role)         ← PUT ANTINUKE BOT RIGHT HERE (as high as possible!)
[ 3 ]  Co-Owner / Head Admin           ← Can be stopped if compromised
[ 4 ]  Admin / Mod / Staff Roles       ← Can be quarantined / banned / reverted
[ 5 ]  Other Bots (Ticket / Music etc.)← Can be contained if compromised
[ 6 ]  Member / Booster / Default      ← Managed normally
[ 7 ]  @everyone
```

**Common mistakes to avoid:**
- **Putting Antinuke Bot below Admin/Mod roles:** A compromised admin or mod bot **cannot** be stripped, kicked, or banned by Antinuke Bot.
- **Putting Antinuke Bot below another bot's managed role:** Antinuke Bot cannot edit that bot's integration permissions or remove it if hijacked.
- **Leaving missing permissions:** On startup (`clientReady`) and `guildCreate`, Antinuke Bot logs a `PERM_AUDIT` warning listing every missing recommended permission.
- **Server-level 2FA tip:** Enable **Require 2FA for moderator actions** in Discord *Server Settings → Safety Setup* alongside Antinuke Bot so stolen mod passwords cannot trigger destructive actions in the first place.

### 3. Install & Configure

```bash
npm install
cp .env.example .env
```

Edit `.env`:

```env
DISCORD_TOKEN=your-bot-token-here
DRY_RUN=true
LOG_LEVEL=info
TRUSTED_BOT_IDS=
```

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DISCORD_TOKEN` | *(required)* | Bot token from the Discord Developer Portal. |
| `DRY_RUN` | `true` (safe default if unset) | When `true`, logs every enforcement verdict without kicking, banning, deleting, or editing anything. Set `DRY_RUN=false` explicitly to enforce live. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` (structured JSON lines). |
| `TRUSTED_BOT_IDS` | *(empty)* | Optional comma-separated bot IDs (e.g. known mod bots). Grants wider ban/kick and plain-text flood budgets, while **still capping** channel/role deletes and `MemberPrune`. |

### 4. Verify & Run

```bash
# Run the full test & 50,000-event memory soak suite
npm test

# Start in safe dry-run mode first to inspect logs on your server
npm run dry-run

# Once satisfied, set DRY_RUN=false in .env and start live protection
npm start
```

---

## Tuning Policy Constants

All thresholds, sliding windows, cache caps, TTLs, and recovery limits live in one place: [src/policy.js](src/policy.js).

Highlights you may want to adjust for unusually large/small servers:
- `POLICY.NUKE.LIMITS` — fast (`10–15s`) and slow (`2–5m`) action limits per category.
- `POLICY.RAID` — `NEW_ACC_BAN_MS` (`6h`), `NEW_ACC_KICK_MS` (`48h`), `INCIDENT_LOCK_DURATION_MS` (`30m`).
- `POLICY.SPAM` — flood/dupe/invite thresholds, `BOT_FLOOD_COUNT`, `EXT_APP_*` lock steps.
- `POLICY.SLOWMODE.TIERS` — per-channel rate tiers (`0s / 5s / 15s / 60s`).

---

## Honest Zero-DB Limits

- **In-memory state resets on restart:** Snapshots, EMA baselines, probation timers, and slowmode tracking are rebuilt live on startup (`SIGINT`/`SIGTERM` restores bot-managed slowmodes in parallel with a 4s deadline).
- **Deleted channel message history:** Discord permanently deletes messages when a channel is deleted; shell recreation restores structure, topic, position, slowmode, and overwrites — not old messages.
- **No persistent whitelist UI:** Use `TRUSTED_BOT_IDS` in `.env` if you run very busy mod/ticket bots.

---

## Project Layout

```text
rpdev-antinuke-bot/
├── index.js                         # Convenience launcher (node index.js)
├── src/
│   ├── index.js                     # Env loading, logger, process signals
│   ├── policy.js                    # Single source of truth for all limits, masks & TTLs
│   ├── bot.js                       # Discord client, cache limits, event wiring, 5s tick
│   ├── handlers/                    # Two-phase correlatedEvents + messagePipeline
│   ├── primitives/                  # BoundedMap (LRU+TTL), SlidingWindow, EmaBaseline, Logger, Snowflake
│   ├── discord/                     # Capabilities, Correlator, WebhookResolver, Snapshots, Profiler, DiffInspector, TextSignals
│   ├── engines/                     # Posture, AntiNuke, AntiEscalation, AntiRaid, AntiSpam, Slowmode
│   └── enforce/                     # Discord REST actions + P0-P3 EnforcementCoordinator
└── test/                            # node:test suite (primitives, diffs, engines, 50k memory soak)
```

---

## Resource Profile

- **Low RAM:** `MessageManager: 0`, tight member/user caches (`300`), compact bitflag message edit cache (`{ h, f }`), and hard-bounded LRU/TTL maps swept every 5 seconds.
- **Low CPU:** ASCII fast path skips Unicode `NFKC` and URL/invite regexes on ordinary chat; inline hash normalization avoids extra string allocations; coalesced audit & webhook REST calls prevent request storms.

## License

MIT © [Rp Dev Studios](https://ranvirpardeshi.vercel.app) — see [LICENSE](LICENSE)
