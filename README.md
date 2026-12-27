# Basho

Local-first server dashboard for monitoring system resources, discovering local web services, and running continuous host security monitoring with AI investigation and guardrailed containment.

## Screenshots

### Resources Dashboard

![Resources Dashboard (Desktop)](docs/screenshots/dashboard-desktop.png)

### Service Discovery

![Service Discovery (Desktop)](docs/screenshots/services-desktop.png)

### Security

![Security Dashboard (Desktop)](docs/screenshots/security-desktop.png)

### Mobile Views

| Resources (Mobile) | Services (Mobile) | Security (Mobile) |
| :---: | :---: | :---: |
| <img src="docs/screenshots/dashboard-mobile.png" alt="Resources Dashboard (Mobile)" width="360" /> | <img src="docs/screenshots/services-mobile.png" alt="Service Discovery (Mobile)" width="360" /> | <img src="docs/screenshots/security-mobile.png" alt="Security Dashboard (Mobile)" width="360" /> |

## Features

- **Resource Telemetry** - Real-time CPU (average + per-core load matrix), RAM (usage + cache + swap), GPU (utilization, VRAM allocation, temperature, power, fan speed), and Storage / Block I/O (per-physical-disk LVM-aware usage, read/write byte throughput, and live IOPS) powered by `/api/system` and `/api/system/stream`
- **@pelen/kit v0.10.0 SolidJS UI** - Built with `AppShell`, `AppHeader`, `TopNav`, `MobileBottomNav`, `ChatLauncher`, `ChatSidebar`, `ChatPanel`, `ChatSessionList`, `SystemStatusStrip`, `CpuCard`, `RamCard`, `GpuCard`, `DiskCard`, `DataTable`, `BarChart`, `SequenceCard`, `MetricCard`, `AiSettingsPanel`, `VoiceSettingsCard`, `ThemeSwitcher`, and `Toaster`
- **Curated Services & Systemd Controls** - Typed `config/services.json` registry with Tailscale MagicDNS and Tailscale Serve HTTPS link resolution, server-side local HTTP probing and `systemctl --user show` state checks, grouped optional dev/preview services, and CSRF/allowlist-protected `POST /api/services/:id/restart` controls
- **Security Posture & Network Exposure** - Continuous host hardening checks across 8 criteria, socket-to-firewall reachability matrix, journald/socket event triage with 24h `BarChart` activity feed, and SQLite audit history
- **AI Investigation & Triage** - Bounded, read-only evidence investigation using `kerf`, with OpenCode Go subscription inference by default and credential-gated OpenAI and Anthropic fallback, rendered as a `SequenceCard` audit trail. Posture monitoring continues when AI is unconfigured or unavailable.
- **Tailscale-First Alerts & Guardrailed Containment** - Multi-channel alerting (`in-app`, `desktop`, `ntfy`, `discord`, `telegram`) and time-bounded containment (`monitor`, `approve`, `auto-lockdown`) protected by a `DeadMansSwitch` and independent rollback timers
- **Live SSE Streaming** - Server-Sent Events push unified system telemetry every 2 seconds via `/api/system/stream` (60-point rolling sparkline history) plus live security status updates via `/sse/security`
- **20 Built-in Pelen Themes** - Powered by `ThemeSwitcher` with 20 curated themes (`matte-black` default plus `"system"` OS preference) and `localStorage` persistence
- **Responsive Navigation** - Full-width desktop top header (`AppHeader` + inline `TopNav` + compact `SystemStatusStrip` + `ThemeSwitcher`) and sticky mobile bottom bar (`MobileBottomNav`) via `@pelen/kit` `AppShell` (`layout="header"`, `mobileNav="bottom-bar"`)

## Stack

| Layer | Technology |
|-------|------------|
| Runtime | [Bun](https://bun.sh) |
| Backend Framework | [Hono](https://hono.dev) |
| Frontend | [SolidJS](https://www.solidjs.com) + [`@pelen/kit`](https://github.com/DennisLoska/pelen) v0.10.0 |
| Build & Styling | [Vite](https://vite.dev) + [Tailwind CSS v4](https://tailwindcss.com) |
| Real-Time Transport | Server-Sent Events (`/api/system/stream`, `/sse/security`) |
| Monitoring | [systeminformation](https://systeminformation.io) + `nvidia-smi` fallback |
| Persistence | SQLite via `bun:sqlite` |
| AI Investigation | [`kerf`](https://github.com/DennisLoska/kerf) LLM router (OpenCode Go default, credential-gated OpenAI & Anthropic fallback, optional `openai-compatible`) with native tool calling & structured output |
| Alerting | In-app, `notify-send`, Tailscale-first `ntfy`, Discord, Telegram |
| Containment | User-space systemd workloads + optional root-owned `ufw`/`systemd-run` helper |

## Setup

### Prerequisites

- [Bun](https://bun.sh) >= 1.2

### Installation

```bash
git clone https://github.com/DennisLoska/basho.git basho
cd basho
bun install
```

### Configuration

Edit `config/services.json` to define curated hosted and optional dev service entries:

```json
[
  {
    "id": "my-app",
    "name": "My App",
    "description": "Description of my app",
    "icon": "🚀",
    "category": "service",
    "port": 3000,
    "probeUrl": "http://127.0.0.1:3000",
    "systemdUnit": "my-app.service"
  }
]
```

Basho resolves each service's clickable URL in priority order: explicit `publicUrl`, active Tailscale Serve HTTPS proxy (`tailscale serve status --json`), Tailscale MagicDNS hostname (`tailscale status --json`), and local fallback. Each service is probed locally on the server alongside `systemctl --user show` state checks, and allowlisted `systemdUnit` services (excluding `basho.service` itself) can be restarted from the Services UI via `POST /api/services/:id/restart` under Basho's `SecurityAuth` CSRF and origin guards. Legacy `src/services/scanner.ts` retains port 22 exclusion when invoked directly.

### Security

The Security tab collects host posture and network exposure and shows recent events
and investigation findings. Run it with `bun run start`, or preview fictional data with:

```bash
BASHO_DEMO_SECURITY=1 BASHO_HOST=127.0.0.1 BASHO_PORT=16969 bun run start
```

By default (`BASHO_AI_PROVIDER=kerf`), Basho uses the `kerf` LLM router
with OpenCode Go subscription inference at
`https://opencode.ai/inference/go/{openai,anthropic}/v1`.
The default model is `deepseek-v4.1-flash`.

Set `OPENCODE_API_KEY`, or let Basho read `["opencode-go"].key` from
`~/.local/share/opencode/auth.json`.

Optional `OPENAI_API_KEY` (`gpt-6-luna`, allowlisting `gpt-6.2-sol`) and
`ANTHROPIC_API_KEY` (`claude-haiku-5-5`, allowlisting `claude-sonnet-5-5`
and `claude-opus-5-5`) enable automatic fallback when an earlier provider
encounters rate limits, timeouts, or transient unavailability. Fallback
providers may incur their normal API charges.

Set `BASHO_AI_MODEL` to prefer an allowlisted model, such as `gpt-6.2-sol`,
`openai/gpt-6.2-sol`, `claude-sonnet-5-5`, `claude-opus-5-5`, or
`anthropic/claude-opus-5-5`. The preferred provider must have credentials;
automatic fallback remains enabled.

Kerf uses `fileCooldownStore()` to share provider cooldowns across Basho
processes without a daemon. Cooldowns are stored at
`$XDG_CACHE_HOME/kerf/cooldowns.json` (defaulting to
`~/.cache/kerf/cooldowns.json` when `XDG_CACHE_HOME` is unset).

Disable **Extra Usage** in the OpenCode Console if you want subscription
quota exhaustion to return HTTP 429 and trigger provider fallback rather
than prepaid charges.

To use a custom OpenAI-compatible endpoint, set
`BASHO_AI_PROVIDER=openai-compatible`, `OPENCODE_BASE_URL`, and
`OPENCODE_API_KEY`. This mode routes directly to the configured custom
endpoint and model (`BASHO_AI_MODEL` or `ai.model`) without `kerf` model
allowlists or automatic multi-provider fallback. Custom endpoints must use
HTTPS, except for explicitly configured local, private, or Tailscale HTTP
endpoints; OpenCode Zen endpoints are unsupported, and `openai-compatible`
mode never reads `~/.local/share/opencode/auth.json`.

**Migration:** The former `opencode-harness` backend and legacy `/zen/go/v1`
endpoint are no longer supported. Basho automatically migrates the former
bundled harness configuration, but operators who previously set
`BASHO_AI_PROVIDER` to the removed harness value must unset it or change it
to `kerf` (otherwise startup fails). Operators who previously set
`BASHO_AI_PROVIDER=openai-compatible` (or `ai.provider: "openai-compatible"`
in `config/security.json`) with `OPENCODE_API_KEY` and relied on the old
shipped `/zen/go/v1` endpoint without `OPENCODE_BASE_URL` (or `ai.baseURL`)
will also hit a startup error because `config/security.json` no longer ships
a default Zen `baseURL`: either unset `BASHO_AI_PROVIDER` (or set it to
`kerf`) and set `ai.provider` to `"kerf"` (or remove it) to use `kerf` with
OpenCode Go, or configure an explicit non-Zen `OPENCODE_BASE_URL` /
`ai.baseURL` if targeting a custom endpoint. Legacy `OPENCODE_SERVER_URL` and
`OPENCODE_SERVER_PASSWORD` environment variables are ignored; remove any custom
legacy harness server configuration (`ai.serverUrl`).

Investigation tools remain strictly read-only and evidence-bound.
Credential changes require restarting Basho. Posture and event monitoring
continue when AI is unconfigured or unavailable.

Configure `notifications.ntfyUrl` with the topic URL reachable from Basho over
Tailscale, and `notifications.publicOrigin` with the dashboard origin reachable
from your phone. Add `ntfy` to `notifications.channels` and use `BASHO_NTFY_TOKEN`
for a private topic. Use Test Alert to verify delivery.

#### Environment Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `BASHO_AI_PROVIDER` | `kerf` | Kerf multi-provider fallback routing (`kerf`) or direct custom endpoint (`openai-compatible`, no multi-provider fallback) |
| `BASHO_AI_MODEL` | *(unset)* | In `kerf` mode, preferred allowlisted model with automatic multi-provider fallback; in `openai-compatible` mode, model sent directly to the custom endpoint (no allowlist or multi-provider fallback) |
| `OPENCODE_API_KEY` | *(unset)* | OpenCode Go or compatible endpoint credential; falls back to the OpenCode Go auth-file key (in `kerf` mode only) |
| `OPENAI_API_KEY` | *(unset)* | Enables OpenAI fallback models (`gpt-6-luna`, `gpt-6.2-sol`) in `kerf` mode |
| `ANTHROPIC_API_KEY` | *(unset)* | Enables Anthropic fallback models (`claude-haiku-5-5`, `claude-sonnet-5-5`, `claude-opus-5-5`) in `kerf` mode |
| `OPENCODE_BASE_URL` | *(unset)* | Explicit custom URL for `openai-compatible` mode; Zen URLs are unsupported |
| `BASHO_HOST` | `0.0.0.0` | Bind address for the HTTP server |
| `BASHO_PORT` | `6969` | Listen port for the HTTP server |
| `BASHO_AUTH_TOKEN` | *(unset)* | Operator bearer/login token protecting `/security` reads and mutations; when unset, `/security` reads are open to any peer that can reach `BASHO_HOST` (default `0.0.0.0`) while mutations fall back to direct loopback (`127.0.0.1` / `::1`) or Tailscale (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) peers without proxy headers |
| `BASHO_SECURITY_DB` | `data/basho-security.db` | SQLite database path for scans, events, alerts, proposals, and containment audit logs |
| `BASHO_DEMO_SECURITY` | `0` | Set `BASHO_DEMO_SECURITY=1` to run in isolated demo mode using fictional `lab-node-01` fixtures |
| `BASHO_NTFY_TOKEN` | *(unset)* | Bearer token sent in the `Authorization` header for private `ntfy` topics |
| `BASHO_DISCORD_WEBHOOK` | *(unset)* | Discord webhook URL (`discord.com` / `discordapp.com`) for `discord` alerts |
| `BASHO_TELEGRAM_BOT_TOKEN` | *(unset)* | Telegram Bot API token for `telegram` alerts |
| `BASHO_TELEGRAM_CHAT_ID` | *(unset)* | Target Telegram chat ID for `telegram` alerts |

#### Session Login & Remote Mutations

- **Same-origin session login:** When `BASHO_AUTH_TOKEN` is set, `/security` reads and mutations require a valid bearer token or an authenticated session via `POST /security/login`, which issues a signed `HttpOnly; SameSite=Lax` cookie (`Secure` over HTTPS). All state-changing forms require a matching CSRF token and same-origin `Origin`/`Referer` check.
- **Unset `BASHO_AUTH_TOKEN` behavior:** When `BASHO_AUTH_TOKEN` is unset, `/security` reads are open to any peer that can reach `BASHO_HOST` (default `0.0.0.0`), while mutations fall back to direct loopback (`127.0.0.1` / `::1`) or Tailscale (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`) peers without proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto`). Set `BASHO_AUTH_TOKEN` (or bind `BASHO_HOST` to `127.0.0.1` or a Tailscale IP) before exposing Basho on a network.

#### AI Provider & Notification Channels

- **AI provider:** Defaults to `kerf` with automatic multi-provider fallback across the credential-gated ladder OpenCode Go (`deepseek-v4.1-flash`, extensible via `ai.opencodeGoAllow` in `config/security.json`) → OpenAI (`gpt-6-luna`, allowlisting `gpt-6.2-sol`) → Anthropic (`claude-haiku-5-5`, allowlisting `claude-sonnet-5-5`, `claude-opus-5-5`), optional preferred allowlisted model override via `BASHO_AI_MODEL` (or `ai.model`), and cross-process cooldown persistence via `fileCooldownStore()`. Model allowlists (`ai.opencodeGoAllow` and the OpenAI/Anthropic allowlists) and automatic multi-provider fallback apply to `kerf` mode only; setting `BASHO_AI_PROVIDER=openai-compatible` with `OPENCODE_BASE_URL` and `OPENCODE_API_KEY` routes directly to the configured custom endpoint and model without multi-provider fallback (Zen URLs unsupported). Investigation tools are strictly read-only and evidence-bound.
- **Alert channels (`notifications.channels`):**
  - `in-app` (default): Live dashboard alert banner, dismiss controls, and navigation indicator dot.
  - `desktop`: Local desktop notifications via `notify-send` using a fixed argument runner.
  - `ntfy`: Tailscale-first push alerts to `notifications.ntfyUrl`, sending `BASHO_NTFY_TOKEN` via the `Authorization` header and attaching a token-free `Click` deep link built from `notifications.publicOrigin`.
  - `discord`: Severity-colored embeds posted to `BASHO_DISCORD_WEBHOOK`.
  - `telegram`: Formatted alert messages sent via `BASHO_TELEGRAM_BOT_TOKEN` and `BASHO_TELEGRAM_CHAT_ID`.
- Use **Test Alert** in the Security control bar to verify end-to-end delivery for any channel.

#### Monitored Posture, Cadence & Persistence

- **Posture criteria (8 checks, configurable in `config/security.json` or the UI):** `firewall_ufw` (UFW Firewall Policy), `network_exposure` (Network Exposure), `ssh_hardening` (SSH Hardening), `package_updates` (Package Updates), `disk_and_boot` (Disk & Boot Integrity), `kernel_sysctl` (Kernel Hardening), `systemd_health` (Systemd & Snapshot Health), and `process_and_timers` (Processes & User Timers).
- **Cadence & cooldowns:** Scheduled `SecurityScan` runs every **60 minutes** by default (`scanIntervalMinutes: 60`), event-triggered AI triage uses a **10-minute** cooldown (`ai.triageCooldownMinutes: 10`), and alert deduplication uses a **15-minute** notification cooldown (`notifications.cooldownMinutes: 15`).
- **SQLite retention & permissions:** `SecurityStore` creates the database parent directory with mode `0700` and the SQLite file with mode `0600`. Retention is bounded to **50 scans**, **14 days** of security events, and **90 days** of containment actions and audit history.
- **Service discovery exclusion:** Local service discovery (`src/services/scanner.ts`) explicitly excludes port 22 so periodic port probes never generate SSH auth log noise or false security events.

#### Lockdown Modes & Recovery

Configure `mode` in `config/security.json` (or switch live in the UI):

- **`monitor`:** Collects posture, exposure, findings, and alerts only. Never queues or applies containment.
- **`approve` (default):** Queues time-bounded containment proposals (`lockdown.proposalMinutes: 30`) with revision checks. An operator must explicitly click **Approve Containment** before a temporary lease (`lockdown.leaseSeconds: 600`, valid range 30–1800s) is applied.
- **`auto-lockdown`:** Applies temporary containment automatically only when all guardrails are satisfied:
  1. AI `breach` verdict with confidence `>= 0.85` (`ai.confidenceThreshold: 0.85`),
  2. Fresh independent deterministic corroboration (`ssh_burst`, `unexpected_listener`, `system_anomaly`, or `unexpected_workload`),
  3. `DeadMansSwitch` safety checks pass (protecting loopback, Tailscale, critical system units/processes, and Basho itself), and
  4. Verified rollback readiness (`status` preflight succeeds and the rollback timer can be armed before any firewall change).
- **Recovery:** Every lease automatically reverts when its independent rollback timer expires, or immediately via the **Unlock / Rollback** button in the Security tab.

#### Optional Privileged Lockdown Helper

Firewall containment (`deny_peer_ip` and `isolate_lan_ingress`) is disabled by default (`lockdown.helperEnabled: false`). To enable it, install `scripts/basho-lockdown-helper.sh` as a root-owned executable that Basho cannot modify:

```bash
sudo install -o root -g root -m 0755 scripts/basho-lockdown-helper.sh /usr/local/libexec/basho-lockdown-helper
```

Create a narrow `/etc/sudoers.d/basho-lockdown` entry (validated with `visudo -cf`) restricted to that exact binary and its 5 supported subcommands (`status`, `deny-ip`, `isolate-lan`, `inspect`, `rollback`; omitting a trailing wildcard restricts `status` to that exact single argument):

```sudoers
basho ALL=(root) NOPASSWD: /usr/local/libexec/basho-lockdown-helper status, \
  /usr/local/libexec/basho-lockdown-helper deny-ip *, \
  /usr/local/libexec/basho-lockdown-helper isolate-lan *, \
  /usr/local/libexec/basho-lockdown-helper inspect *, \
  /usr/local/libexec/basho-lockdown-helper rollback *
```

- **UFW prerequisite:** UFW must be active with an existing inbound allow rule such as `ufw allow in on tailscale0` or `ufw allow 41641/udp`; otherwise `status` fails (when UFW is inactive) or reports `lan_policy=missing` (when the Tailscale allow rule is absent).
- **LAN isolation enrollment:** Create root-owned `/etc/basho-lockdown/lan-policy.conf` (mode `0644` or `0600`, owned by `root:root`) defining `LAN_INTERFACE=<iface>` (never `lo` or `tailscale*`) and `LAN_PORTS=<comma-separated-ports>` (port `41641` is rejected). Runtime lease metadata is stored in root-owned `/var/lib/basho-lockdown` (mode `0700`).
- **Readiness check & independent rollback:** Verify installation with `sudo -n /usr/local/libexec/basho-lockdown-helper status` (expects `status=ready` and `lan_policy=ready` when UFW is active, an inbound Tailscale allow rule exists, and LAN isolation is enrolled). Before prepending any `ufw` rule, the helper arms an independent `systemd-run` rollback timer (`basho-rollback-<id>`) so leases revert automatically even if Basho crashes.
- **Preserved management paths:** Both `DeadMansSwitch` and the helper refuse to modify protected paths (`lo`, `127.0.0.0/8`, `::1`, `tailscale0`, `100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `UDP/41641`), and the helper verifies those inbound Tailscale allow rules already exist rather than adding them itself.
- **Disabling helper access:** Set `"helperEnabled": false` under `lockdown` in `config/security.json` and remove `/etc/sudoers.d/basho-lockdown` and `/usr/local/libexec/basho-lockdown-helper`.

### Building the UI

The frontend is a SolidJS + `@pelen/kit` v0.10.0 + Tailwind CSS v4 SPA bundled with Vite. Build the client bundle before running in production:

```bash
bun run build
```

This compiles `web/` into `dist/client/` so `bun run start` serves the compiled SPA and static assets.

### Running

```bash
# Backend development (hot reload)
bun run dev

# Frontend Vite dev server (proxies API/SSE to backend)
bun run dev:web

# Production (build UI first, then start server)
bun run build
bun run start
```

The server starts at **http://0.0.0.0:6969** by default (override with `BASHO_HOST` and `BASHO_PORT`).

### Available Scripts

| Script | Command | Description |
|--------|---------|-------------|
| `dev` | `bun run dev` | Hot-reload Hono backend development server |
| `dev:web` | `bun run dev:web` | Vite development server for the SolidJS SPA |
| `build` | `bun run build` | Compile `web/` into `dist/client/` via Vite |
| `typecheck` | `bun run typecheck` | Type-check backend (`tsconfig.json`) and frontend (`tsconfig.web.json`) |
| `start` | `bun run start` | Production server serving API, SSE, and `dist/client/` |
| `test` | `bun test` | Run unit, monitor, frontend, security, route, and documentation tests |

## Environment

- **Port:** `6969` default (`BASHO_PORT`)
- **Host:** `0.0.0.0` default (`BASHO_HOST`)
- **Telemetry interval:** `2s` unified SSE push via `/api/system/stream` (`15s` keep-alive heartbeat)
- **GPU monitoring:** `systeminformation` with `nvidia-smi` CLI fallback
- **Disk monitoring:** Per-physical-disk aggregation with LVM (`/dev/mapper`, `/dev/dm-*`) awareness, read/write byte throughput, and real-time read/write IOPS
- **Service scan:** Concurrent TCP probes (`200` concurrency, `150ms` timeout) across ports `1-9999` on `localhost` with port 22 excluded
- **Security store:** SQLite database at `BASHO_SECURITY_DB` (`data/basho-security.db`, `0700` dir / `0600` file)

## Architecture

The security runtime lives in `src/security/`, wired through `src/routes/security.ts` and rendered by the SolidJS + `@pelen/kit` v0.10.0 frontend in `web/src/views/SecurityView.tsx` (with defaults in `config/security.json`, optional helper `scripts/basho-lockdown-helper.sh`, and suites under `tests/security/`).

```
src/
  main.ts                 - Entry point, Hono app bootstrap, security runtime & dist/client static server
  monitors/
    system.ts             - CPU, RAM, GPU, physical disk byte throughput, and block I/O stats collection
  routes/
    pages.ts              - SPA shell helpers, /, /services, and /api/services
    security.ts           - /security, /security/login, security JSON/API routes, session login, CSRF-protected controls & proposals
    system.ts             - /api/system JSON snapshot and /api/system/stream SSE telemetry endpoint
    sse.ts                - /sse/security SSE endpoint for live security status updates
  security/
    ai-analyst.ts         - Bounded read-only AI investigation and verdict validation
    ai-provider.ts        - Kerf routing, model policy, guarded transport, and cooldowns
    auth.ts               - Signed HttpOnly session cookies, CSRF tokens & loopback/remote auth guards
    collector.ts          - 8-criterion posture checks and socket/UFW/Tailscale exposure collector
    config.ts             - Validated config/security.json + environment loader
    demo.ts               - Isolated lab-node-01 fixture runtime for BASHO_DEMO_SECURITY=1
    events.ts             - Bounded journald & socket burst triage and corroboration rules
    lockdown.ts           - DeadMansSwitch, mode policy, workload & privileged helper adapters
    notifications.ts      - Queued multi-channel alert dispatcher (in-app, desktop, ntfy, Discord, Telegram)
    runner.ts             - Fixed-argument subprocess runner with output and timeout bounds
    runtime.ts            - Scheduled scan loop, event triage cooldown, state orchestration & SSE bridge
    store.ts              - bun:sqlite persistence, private file permissions & bounded retention
    types.ts              - Domain types (SecurityScan, LockdownMode, SecurityAlert, AlertChannel)
  services/
    registry.ts           - Curated service schema, validation, and config/services.json loader
    resolver.ts           - Server-side local probing, Tailscale URL resolution & systemd state aggregation
    systemd.ts            - Batch systemctl --user show status reader & allowlisted restart runner
    tailscale.ts          - Cached tailscale status / serve JSON parser & MagicDNS URL resolver
    scanner.ts            - Legacy local TCP port scanner utility (port 22 excluded)
web/
  index.html              - SPA entry HTML with pre-paint Pelen theme boot script
  public/
    favicon.svg           - Bar-chart monitoring SVG app icon and favicon
  src/
    App.tsx               - PelenApiProvider, AppShell, navigation, ThemeSwitcher & Toaster
    index.tsx             - SolidJS mount entry point
    styles.css            - Tailwind CSS v4 + @pelen/kit theme and UI stylesheet imports
    views/
      ResourcesView.tsx   - SystemStatusStrip, CpuCard, RamCard, GpuCard & DiskCard telemetry view
      ServicesView.tsx    - Curated service card grid, Tailscale HTTPS links, live status badges & Restart controls
      SecurityView.tsx    - Security posture KPIs, alert banner, live status bar & 4-tab layout
      SettingsView.tsx    - Tabbed AI Model & Providers, Security & Schedule, and Audit System Prompt settings
      SecurityLoginView.tsx - Same-origin operator token login view
    components/security/
      SecurityActivityTab.tsx          - 24h signal/noise BarChart & filterable event DataTable
      SecurityAlertsBanner.tsx         - Active breach/warning alert banners with jump & dismiss actions
      SecurityAuditTab.tsx             - 8-criterion posture checks & AI investigation SequenceCard trail
      SecurityContainmentTab.tsx       - Pending proposals, approve confirmation Dialog, active leases & audit log
      SecurityControlsBar.tsx          - Live host/mode/intensity/schedule status badges & Scan Now trigger
      SecurityExposureTab.tsx          - Listening sockets & UFW/Tailscale reachability DataTable
      SecurityScheduleSettingsTab.tsx  - Scan pause/resume, cadence, intensity, criteria, lockdown mode & alert channel test controls
    lib/
      format.ts           - Duration, UTC, severity, URL safety & LAN hostname rewrite helpers
      router.ts           - History API client router & AppLink component
      security-api.ts     - Typed fetch wrappers for /api/services and /security/* endpoints
      telemetry.ts        - Reconnecting SSE client adapter for createSystemTelemetry
      types.ts            - Shared frontend DTO types
    stores/
      security.ts         - Security reactive store, SSE subscription, clock-skew timers & mutations
config/
  security.json           - Default security posture, AI, notification, and lockdown settings
  services.json           - Static service definitions
scripts/
  basho-lockdown-helper.sh - Optional root-owned UFW + systemd-run rollback containment helper
tests/
  monitors/               - System telemetry & physical disk aggregation tests
  security/               - Unit, integration, helper, route/UI, and docs verification suites
  web/                    - Frontend formatting, telemetry, and security store tests
docs/
  screenshots/            - Desktop and mobile UI screenshots
```
