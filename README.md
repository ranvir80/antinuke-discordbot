<div align="center">

# 🛡️ Rp Dev Studios Antinuke Bot

**Drop-in, zero-database Discord server security — simple to set up, built to stop nukes, raids & spam.**

[![Node.js](https://img.shields.io/badge/Node.js-%E2%89%A5%2020.0.0-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![discord.js](https://img.shields.io/badge/discord.js-v14-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.js.org/)
[![Database](https://img.shields.io/badge/Database-None%20(Zero--DB)-0EA5E9?style=for-the-badge)](#)
[![Dry--Run Safe](https://img.shields.io/badge/Default-DRY__RUN%20Safe-F59E0B?style=for-the-badge)](#-configuration-env)
[![License](https://img.shields.io/badge/License-MIT-10B981?style=for-the-badge)](LICENSE)

Built by **Rp Dev Studios** · [ranvirpardeshi.vercel.app](https://ranvirpardeshi.vercel.app)

**[⚡ Quick Start](#-quick-start)** · **[▶️ Start & Stop](#-start-stop--check)** · **[⚙️ Config](#-configuration-env)** · **[📘 Full Architecture Docs](ARCHITECTURE.md)**

</div>

---

## ✨ What It Does

No database. No web dashboard. No slash-command setup. Just drop it in and protect your server automatically:

- 💥 **Stops Nukes** — Catches mass channel/role deletes, bans, kicks, prunes, and slow-drip attacks.
- 🔐 **Blocks Escalations** — Auto-reverts unauthorized `Administrator`, dangerous permission, overwrite, and AutoMod changes.
- 🚪 **Stops Join Raids** — Detects coordinated new **and** aged account join waves and enables Discord's native raid lock.
- 🧹 **Cleans Spam & Rogue Webhooks** — Handles message floods, copy-paste raids, invites, edit-injected links, hijacked webhooks, and external app abuse.
- 🐢 **Adaptive Slowmode & Recovery** — Raises slowmode during floods, safely steps it back down when calm, and recreates deleted channel shells.

---

## 🚀 Quick Start

### 1️⃣ Create Your Bot in Discord

1. Go to the [Discord Developer Portal](https://discord.com/developers/applications) and create an application.
2. Open the **Bot** tab and copy your **Bot Token**.
3. Under **Privileged Gateway Intents**, turn **ON** both:
   - ✅ **Server Members Intent**
   - ✅ **Message Content Intent**
4. Open **OAuth2 → URL Generator**:
   - Check scope: `bot`
   - Permissions: **`Administrator`** *(easiest)* — **OR** all of:
     `View Audit Log`, `Manage Server`, `Manage Roles`, `Manage Channels`, `Manage Webhooks`, `Kick Members`, `Ban Members`, `Moderate Members`, `Manage Messages`, `Manage Threads`, `Read Message History`, `View Channels`.
5. Invite the bot to your server using the generated URL.

---

### 2️⃣ Place the Bot Role at the Top (Very Important!)

Discord only lets a bot stop users and bots whose highest role is **below** it. Drag the Antinuke Bot role right under the Server Owner:

```text
👑 [ 1 ]  Server Owner                     (always immune)
🛡️ [ 2 ]  Antinuke Bot                     ◄── PUT IT RIGHT HERE!
⭐ [ 3 ]  Co-Owner / Head Admin            (can be stopped if hacked)
🔨 [ 4 ]  Admin / Mod / Staff Roles        (can be reverted / quarantined)
🤖 [ 5 ]  Other Bots (Ticket / Music etc.) (can be contained if hijacked)
👥 [ 6 ]  Members / Boosters
🌐 [ 7 ]  @everyone
```

> [!TIP]
> Also enable **Require 2FA for moderator actions** in Discord *Server Settings → Safety Setup* for an extra layer of protection against stolen staff passwords.

---

### 3️⃣ Install & Configure

Make sure you have **Node.js 20+** installed, then run:

```bash
npm install
cp .env.example .env
```

Open `.env` and paste your bot token:

```env
DISCORD_TOKEN=your-bot-token-here
DRY_RUN=true
LOG_LEVEL=info
TRUSTED_BOT_IDS=
```

---

## ▶️ Start, Stop & Check

| Action | Command | What It Does |
| :--- | :--- | :--- |
| 🧪 **Run Tests** | `npm test` | Verifies logic & runs the 50,000-event memory soak test. |
| 🔍 **Syntax Check** | `npm run check` | Checks all JS files for syntax errors. |
| 🟡 **Start Safe (Dry-Run)** | `npm run dry-run` | Logs what the bot *would* do without kicking, banning, or editing anything. |
| 🟢 **Start Live Protection** | `npm start` | Runs live protection (make sure `DRY_RUN=false` in `.env` first). |
| 🛑 **Stop the Bot** | `Ctrl + C` | Cleanly shuts down and restores bot-managed slowmodes (4s deadline). |

### Recommended First-Time Flow

```bash
# 1. Make sure everything passes
npm test

# 2. Test safely on your server and watch the logs
npm run dry-run

# 3. Edit .env → set DRY_RUN=false, then go live!
npm start
```

> [!NOTE]
> **Running 24/7 with PM2 (optional):**
> ```bash
> npm install -g pm2
> pm2 start src/index.js --name antinuke   # Start in background
> pm2 logs antinuke                        # Watch logs
> pm2 restart antinuke                     # Restart after editing .env
> pm2 stop antinuke                        # Stop cleanly
> ```

---

## ⚙️ Configuration (`.env`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DISCORD_TOKEN` | *(required)* | Your bot token from the Discord Developer Portal. |
| `DRY_RUN` | `true` | Keeps the bot in safe observe-only mode until you explicitly set `DRY_RUN=false`. |
| `LOG_LEVEL` | `info` | Output detail: `debug`, `info`, `warn`, or `error` (JSON log lines). |
| `TRUSTED_BOT_IDS` | *(empty)* | Optional comma-separated bot IDs for busy mod/ticket bots (wider ban/kick budget, still capped on deletes & prunes). |

---

## 🛟 Common Gotchas

- **Bot isn't enforcing anything?** Check that `DRY_RUN=false` is set in `.env`. By default it stays in safe dry-run mode.
- **Can't stop a compromised admin or bot?** Move the Antinuke Bot role **above** that role in *Server Settings → Roles*.
- **Seeing `PERM_AUDIT` warnings on startup?** The bot logs any missing recommended permissions automatically when it starts or joins a server.
- **Want to tweak thresholds or timers?** All limits live in one file: [`src/policy.js`](src/policy.js).

---

## 📘 Complete Technical Reference

Looking for the full architecture, all 5 engines, posture state machine, exponential-decay heat math, exact dual-window limits, P0–P3 enforcement pipeline, project layout, and zero-DB trade-offs?

👉 **Read [`ARCHITECTURE.md`](ARCHITECTURE.md)**

---

## 📄 License

MIT © [Rp Dev Studios](https://ranvirpardeshi.vercel.app) — see [LICENSE](LICENSE).
