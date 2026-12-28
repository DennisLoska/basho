# Basho

Local-first server dashboard for real-time system telemetry, runtime-agnostic service management, and continuous host security monitoring.

![Resources Dashboard](docs/screenshots/dashboard-desktop.png)

![Services](docs/screenshots/services-desktop.png)

![Security](docs/screenshots/security-desktop.png)

## Quick Start

Requires [Bun](https://bun.sh) >= 1.2.

```bash
git clone https://github.com/DennisLoska/basho.git
cd basho
bun install
bun run build
bun run start
```

Open **http://localhost:6969** (override with `BASHO_HOST` and `BASHO_PORT`).

Want to preview with synthetic `lab-node-01` demo data?

```bash
BASHO_DEMO_SECURITY=1 BASHO_HOST=127.0.0.1 BASHO_PORT=16969 bun run start
```

## Configure Services

Edit `config/services.json` to monitor and control any local service. Basho supports **direct commands** (Bun, Node, Python, Rust, Go, or any binary) as well as optional **`systemdUnit`** user services:

```json
[
  {
    "id": "my-api",
    "name": "My API",
    "description": "Local HTTP server",
    "icon": "🚀",
    "port": 3000,
    "command": ["bun", "run", "dev"],
    "cwd": "~/work/my-api"
  },
  {
    "id": "my-service",
    "name": "My Systemd Service",
    "description": "Managed via systemd --user",
    "icon": "⚡",
    "port": 8080,
    "systemdUnit": "my-service.service"
  }
]
```

- **Live probes:** Online/Offline status is driven directly by HTTP probes (never coupled to systemd).
- **Start / Stop / Restart:** Works for both `command` services (spawned in detached process groups, optional `stopCommand`) and loaded `systemdUnit` services (excluding `basho.service` itself).
- **Agnostic endpoints:** Supports local URLs, explicit `publicUrl`, and automatic Tailscale MagicDNS / Serve HTTPS resolution when Tailscale is present. Legacy `src/services/scanner.ts` excludes port 22 so probes never trigger SSH log noise.

## Highlights

- **System Telemetry:** Live CPU (per-core matrix), RAM/swap, GPU (`systeminformation` + `nvidia-smi`), and physical disk I/O with LVM awareness streamed over SSE (`/api/system/stream`).
- **Services:** Desktop single-row table and mobile card layout with live probing, search/status filters, collapsible optional dev services, and Start / Stop / Restart controls.
- **Host Security:** 8-criterion posture checks, socket-to-firewall exposure matrix, journald/socket event triage, bounded read-only AI investigation via [`kerf`](https://github.com/DennisLoska/kerf), multi-channel alerts (`in-app`, `desktop`, `ntfy`, `discord`, `telegram`), and guardrailed containment (`monitor`, `approve`, `auto-lockdown`).
- **Basho Assistant (Chat):** Full-stack host operations & security assistant (`/chat` and floating `ChatSidebar` drawer) powered by `@pelen/kit` with session persistence and voice input, supporting OS/system performance telemetry, service inspection & allowlisted lifecycle control, Tailscale & network status, security scans/findings/alerts, `DeadMansSwitch`-enforced firewall/containment actions, and security/AI/audit prompt settings adjustments.
- **UI:** SolidJS + [`@pelen/kit`](https://github.com/DennisLoska/pelen) + Tailwind CSS v4 with 20 built-in themes.

<details>
<summary><strong>Mobile Screenshots</strong></summary>

#### Resources (Mobile)

<img src="docs/screenshots/dashboard-mobile.png" alt="Resources Dashboard (Mobile)" width="360" />

#### Services (Mobile)

<img src="docs/screenshots/services-mobile.png" alt="Services (Mobile)" width="360" />

#### Security (Mobile)

<img src="docs/screenshots/security-mobile.png" alt="Security Dashboard (Mobile)" width="360" />

</details>

<details>
<summary><strong>Available Scripts</strong></summary>

| Script | Command | Description |
|--------|---------|-------------|
| `dev` | `bun run dev` | Hot-reload Hono backend development server |
| `dev:web` | `bun run dev:web` | Vite dev server for the SolidJS SPA |
| `build` | `bun run build` | Build `web/` into `dist/client/` via Vite |
| `typecheck` | `bun run typecheck` | Type-check backend and frontend |
| `start` | `bun run start` | Production server serving API, SSE, and `dist/client/` |
| `test` | `bun test` | Run unit, monitor, frontend, security, route, and docs tests |

</details>

<details>
<summary><strong>Security, AI Investigation & Environment Variables</strong></summary>

### Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `BASHO_HOST` | `0.0.0.0` | HTTP bind address |
| `BASHO_PORT` | `6969` | HTTP listen port |
| `BASHO_AUTH_TOKEN` | *(unset)* | Operator bearer/login token protecting `/security` reads and mutations |
| `BASHO_SECURITY_DB` | `data/basho-security.db` | SQLite database path (`0700` dir / `0600` file) |
| `BASHO_DEMO_SECURITY` | `0` | Set `BASHO_DEMO_SECURITY=1` for isolated `lab-node-01` demo fixtures |
| `BASHO_AI_PROVIDER` | `kerf` | `kerf` multi-provider fallback routing or `openai-compatible` custom endpoint |
| `BASHO_AI_MODEL` | *(unset)* | Preferred allowlisted model (`kerf`) or direct model (`openai-compatible`) |
| `OPENCODE_API_KEY` | *(unset)* | OpenCode Go credential (falls back to `~/.local/share/opencode/auth.json` in `kerf` mode) |
| `OPENAI_API_KEY` | *(unset)* | Enables OpenAI fallback (`gpt-6-luna`, allowlisting `gpt-6.2-sol`) |
| `ANTHROPIC_API_KEY` | *(unset)* | Enables Anthropic fallback (`claude-haiku-5-5`, allowlisting `claude-sonnet-5-5`, `claude-opus-5-5`) |
| `GEMINI_API_KEY` | *(unset)* | Enables Google Gemini fallback (`gemini-3.8-flash` default; falls back to `GOOGLE_API_KEY` when unset) |
| `OPENCODE_BASE_URL` | *(unset)* | Explicit custom URL for `openai-compatible` mode (Zen URLs unsupported) |
| `BASHO_NTFY_TOKEN` | *(unset)* | Bearer token for private `ntfy` topics |
| `BASHO_DISCORD_WEBHOOK` | *(unset)* | Discord webhook URL for `discord` alerts |
| `BASHO_TELEGRAM_BOT_TOKEN` | *(unset)* | Telegram Bot API token for `telegram` alerts |
| `BASHO_TELEGRAM_CHAT_ID` | *(unset)* | Target Telegram chat ID for `telegram` alerts |

### Auth & Remote Access

- When `BASHO_AUTH_TOKEN` is set, `/security` reads and mutations require a bearer token or session login (`POST /security/login`, `HttpOnly; SameSite=Lax` cookie) plus CSRF and same-origin checks.
- When `BASHO_AUTH_TOKEN` is unset, `/security` reads are open to any peer reaching `BASHO_HOST` (default `0.0.0.0`), while mutations are restricted to direct loopback (`127.0.0.1` / `::1`) or Tailscale (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) peers without proxy headers. Set `BASHO_AUTH_TOKEN` or bind `BASHO_HOST` to `127.0.0.1` before exposing Basho on a network.

### AI Investigation (`kerf`)

By default (`BASHO_AI_PROVIDER=kerf`), Basho uses the `kerf` LLM router with OpenCode Go subscription inference at `https://opencode.ai/inference/go/{openai,anthropic}/v1` (default model `deepseek-v4.1-flash`), optional OpenAI (`gpt-6-luna`, `gpt-6.2-sol`), Anthropic (`claude-haiku-5-5`, `claude-sonnet-5-5`, `claude-opus-5-5`), and Google Gemini (`gemini-3.8-flash` default) fallback, and `fileCooldownStore()` cross-process cooldowns. Disable **Extra Usage** in the OpenCode Console if you want quota exhaustion to trigger fallback rather than prepaid charges. Investigation tools remain strictly read-only and evidence-bound; posture monitoring continues when AI is unconfigured.

**Migration:** The former `opencode-harness` backend and legacy `/zen/go/v1` endpoint are no longer supported. Operators who previously set `BASHO_AI_PROVIDER=openai-compatible` with `OPENCODE_API_KEY` relying on `/zen/go/v1` without `OPENCODE_BASE_URL` must either unset `BASHO_AI_PROVIDER` (or set it to `kerf`) or configure an explicit non-Zen `OPENCODE_BASE_URL`.

### Lockdown Modes & Optional Privileged Helper

Modes (`config/security.json` or UI): `monitor` (observe only), `approve` (default, operator-approved time-bounded leases), and `auto-lockdown` (requires high-confidence AI breach verdict, deterministic corroboration, `DeadMansSwitch` checks, and verified rollback readiness).

Firewall containment (`deny_peer_ip`, `isolate_lan_ingress`) is disabled by default (`lockdown.helperEnabled: false`). To enable it, install `scripts/basho-lockdown-helper.sh`:

```bash
sudo install -o root -g root -m 0755 scripts/basho-lockdown-helper.sh /usr/local/libexec/basho-lockdown-helper
```

Add a narrow `/etc/sudoers.d/basho-lockdown` rule for its 5 subcommands (`status`, `deny-ip`, `isolate-lan`, `inspect`, `rollback`):

```sudoers
basho ALL=(root) NOPASSWD: /usr/local/libexec/basho-lockdown-helper status, \
  /usr/local/libexec/basho-lockdown-helper deny-ip *, \
  /usr/local/libexec/basho-lockdown-helper isolate-lan *, \
  /usr/local/libexec/basho-lockdown-helper inspect *, \
  /usr/local/libexec/basho-lockdown-helper rollback *
```

- Requires active UFW with an existing inbound allow rule (`ufw allow in on tailscale0` or `ufw allow 41641/udp`); otherwise `status` reports `lan_policy=missing`.
- Both `DeadMansSwitch` and the helper refuse to modify protected paths (`lo`, `127.0.0.0/8`, `::1`, `tailscale0`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `UDP/41641`), and the helper verifies those inbound Tailscale allow rules already exist rather than adding them itself.

</details>

<details>
<summary><strong>Architecture</strong></summary>

## Architecture

- **Backend (`src/`):** `src/main.ts`, `src/monitors/system.ts`, `src/routes/pages.ts`, `src/routes/security.ts`, `src/routes/system.ts`, `src/routes/sse.ts`, `src/routes/pelen.ts`, `src/services/` (`registry.ts`, `process-manager.ts`, `resolver.ts`, `systemd.ts`, `tailscale.ts`, `scanner.ts`), and `src/security/` (`ai-provider.ts`, `auditor-chat.ts`, `collector.ts`, `lockdown.ts`, `runtime.ts`, `store.ts`).
- **Frontend (`web/`):** SolidJS + `@pelen/kit` SPA with `web/src/views/ResourcesView.tsx`, `web/src/views/ServicesView.tsx`, `web/src/views/ChatView.tsx`, `web/src/views/SecurityView.tsx`, `web/src/views/SettingsView.tsx`, and `web/src/views/SecurityLoginView.tsx`.
- **Config & Scripts:** `config/services.json`, `config/security.json`, `scripts/basho-lockdown-helper.sh`.

</details>
