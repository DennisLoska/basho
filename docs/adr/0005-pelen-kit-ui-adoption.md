# `@pelen/kit` v0.4.0 UI and System Telemetry Adoption

Basho previously rendered its UI through server-side Hono JSX templates (`src/templates/*`), HTMX partial swaps, DaisyUI 5, `@tailwindcss/cli`, and a 1,071-line imperative `static/handlers.js` script managing SVG sparklines, DOM focus/details restoration, countdowns, and theme persistence. Extending the UI required maintaining hand-rolled markup, custom CSS classes, and brittle DOM synchronization across swaps.

**Considered Options:**
- Keep Hono JSX + HTMX and adopt only `@pelen/kit/themes` CSS tokens: rejected because it leaves all hand-rolled templates, SVG charts, and `handlers.js` intact and cannot use `@pelen/kit/ui` SolidJS components or hardware telemetry cards.
- Run a separate frontend server process proxying to Basho: rejected because it complicates single-process `bun run start` deployment and same-origin cookie/CSRF/Tailscale boundaries.
- Build a Vite-bundled SolidJS SPA (`web/` -> `dist/client/`) using `@pelen/kit@0.4.0` (`@pelen/kit/ui`, `@pelen/kit/themes`, `@pelen/kit/system`) served by the existing single-process Hono/Bun server: chosen to replace every UI widget with Pelen abstractions (`AppShell`, `SystemStatusStrip`, `CpuCard`, `RamCard`, `GpuCard`, `DiskCard`, `DataTable`, `BarChart`, `SequenceCard`, `MetricCard`, `ThemeSwitcher`, `Toaster`, Kobalte primitives) while preserving all backend security invariants and single-process deployment.

**Consequences:**
- Basho wraps its LVM/device-mapper-aware physical disk monitor (`src/monitors/system.ts`) behind a `@pelen/kit/system/server` `SystemProbe` wired into `createSystemSampler`, `createSystemHandler` (`/api/system`), and `createSystemSSEHandler` (`/api/system/stream`), retaining physical-disk aggregation and adding per-disk byte throughput alongside IOPS.
- Legacy Hono JSX templates, HTMX, DaisyUI, `@tailwindcss/cli`, `build-css.sh`, and `static/handlers.js` are removed; custom CSS shrinks to the four-line Tailwind v4 + `@pelen/kit` import entry in `web/src/styles.css`.
- Security routes (`src/routes/security.ts`) preserve every `src/security/auth.ts` cookie, CSRF, same-origin, rate-limit, and `application/x-www-form-urlencoded` mutation guardrail while adding `/api/security/session`, `/api/security/login`, and JSON response negotiation (`Accept: application/json`) for the SPA.
- Production deployments run `bun run build` (Vite build to `dist/client/`) before `bun run start`.
