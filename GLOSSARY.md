# Basho Security Domain

Domain language for Basho's host security monitoring, AI-assisted investigation, breach alerting, and guardrailed containment subsystem.

## Language

**PostureSnapshot**:
A timestamped evaluation of enabled host security checklist criteria together with typed evidence references and per-source collection coverage.
_Avoid_: System health dump, audit blob

**PostureCollector**:
The deterministic read-only component that gathers host facts through allowlisted commands and config files to produce a `PostureSnapshot`, `ExposureEntry` inventory, and deterministic `SecurityFinding` records.
_Avoid_: Host scanner, audit runner, collector daemon

**EventMonitor**:
The continuous polling component that ingests bounded journald streams and listening socket diffs into `SecurityEvent` batches, emitting `SecurityAlert` notices and expiring `Corroboration` signals.
_Avoid_: Log tailer, socket watcher, daemon loop

**SecurityEvent**:
A normalized host observation bound to a source, category, severity, and timestamp, optionally aggregating repeated equivalent occurrences into a count.
_Avoid_: Raw log line, breach

**EventBatch**:
An ordered batch of `SecurityEvent` observations paired with an optional compare-and-set source cursor transition and a burst aggregation gap threshold, committed atomically.
_Avoid_: Raw log chunk, unvalidated event list, cursor update

**SecurityFinding**:
An evidence-backed security assessment produced either by a deterministic rule or by the AI analyst referencing verified snapshot or event evidence IDs.
_Avoid_: Event, alert, log entry

**ExposureEntry**:
A local listening socket correlated with its bind scope, ordered firewall rules, and Tailscale publication state to classify inferred network reachability.
_Avoid_: Open port, service card

**SecurityScan**:
A single scheduled, manual, or event-triggered run that captures a `PostureSnapshot`, computes `ExposureEntry` records, and optionally executes an AI investigation.
_Avoid_: Audit, cron tick

**ScanIntensity**:
The operator-selected AI investigation depth (`quick`, `standard`, or `deep`) for a `SecurityScan`, controlling the bounded tool-round cap, tool-call cap, initial evidence payload budget, and input token budget without disabling explicit posture criteria.
_Avoid_: Scan aggressiveness, audit level

**InvestigationTrail**:
The bounded, sanitized record of read-only evidence views requested by the AI analyst during a `SecurityScan`, their outcomes, and the evidence IDs cited in findings.
_Avoid_: Prompt transcript, raw chat log

**LockdownMode**:
The operator-selected containment policy (`monitor`, `approve`, or `auto-lockdown`) that determines whether eligible proposals are only reported, queued for approval, or automatically executed.
_Avoid_: AI autonomy level, defense level

**LockdownProposal**:
An expiring, typed containment draft referencing a closed allowlisted action, target, corroborating evidence, preconditions, and rollback description.
_Avoid_: Command, shell script, remediation string

**LockdownAction**:
A recorded execution attempt of an approved or auto-authorized `LockdownProposal`, tracking its idempotency key, outcome, lease expiry, and rollback handle.
_Avoid_: Proposal, mitigation

**DeadMansSwitch**:
The non-bypassable invariant set and recovery checks—enforced in Basho and independently in the privileged helper—that preserve loopback and Tailscale management access and require verified rollback before mutation.
_Avoid_: Safety warning, manual override

**SecurityAlert**:
A deduplicated operator-facing notice of a security condition or containment event persisted alongside its channel delivery outbox.
_Avoid_: Finding, webhook payload

**AlertChannel**:
A server-configured notification destination and delivery adapter (`in-app`, `desktop`, `ntfy`, `discord`, or `telegram`) with independent retry and delivery status tracking.
_Avoid_: Alert, generic webhook

**AlertDelivery**:
A per-`AlertChannel` outbox record for a `SecurityAlert` tracking its delivery status, attempt count, claim lease token, and retry schedule.
_Avoid_: SecurityAlert, AlertChannel, raw notification

**Corroboration**:
An expiring deterministic signal—linking a rule, supporting `SecurityEvent` IDs, and an optional containment target—that confirms an active threat condition before autonomous containment is eligible.
_Avoid_: AI hunch, raw alert

**EnrolledWorkload**:
An operator-registered host service identified by a unique ID and systemd unit name (with optional display name and expected ports) that Basho monitors and may target for guardrailed containment.
_Avoid_: Arbitrary PID, unmanaged process

**Evidence**:
A typed, immutable host observation identified by a stable ID and structured scalar facts (for a criterion, listener, event, process, or unit) that rules, `SecurityFinding` records, and `LockdownProposal` drafts cite.
_Avoid_: Raw command output, unparsed log blob

**PostureCheck**:
The evaluated result of a single host security checklist criterion inside a `PostureSnapshot`, pairing a status (`pass`, `warn`, `fail`, `unknown`, or `disabled`) with summary, optional remediation, cited `Evidence` IDs, and per-source collection coverage.
_Avoid_: Snapshot, raw scan finding

**Listener**:
A raw local TCP or UDP listening socket observed on the host (address, port, IP family, and optional interface, PID, and process name). Unlike `ExposureEntry`, a `Listener` records only the local bind before firewall or Tailscale reachability correlation.
_Avoid_: ExposureEntry, open port, exposed service

**AiVerdict**:
The single scan-level disposition (`healthy`, `warn`, or `breach`) with confidence score and summary produced by the AI analyst at the end of an investigation. Unlike `SecurityFinding`, which captures an individual evidence-backed issue, `AiVerdict` summarizes the overall host assessment for a `SecurityScan`.
_Avoid_: SecurityFinding, alert, containment decision

**ContainmentTarget**:
A closed, typed union identifying the exact allowlisted subject of a containment operation (`pause_workload`, `deny_peer_ip`, or `isolate_lan_ingress`) referenced by `Corroboration`, `LockdownProposal`, and `LockdownAction`.
_Avoid_: Target string, shell argument, arbitrary host resource

**EvidenceTool**:
An allowlisted read-only investigation operation (`read_posture_detail`, `read_listener_detail`, `read_recent_events`, `read_process_summary`, or `read_unit_status`) invoked by the AI analyst and recorded in the `InvestigationTrail`.
_Avoid_: Arbitrary tool call, shell command, raw query

**AiAnalyst**:
The bounded AI investigation orchestrator that runs read-only evidence-tool turns under strict time, call, token, and backoff limits, validates final JSON verdicts, findings, and `ProposalDraft` records against issued scan evidence, and degrades cleanly when unconfigured or offline.
_Avoid_: Autonomous agent, AI engine, chatbot

**AiProviderClient**:
The non-streaming inference seam used by `AiAnalyst`. Its `@pelen/kit/ai`-backed adapter (`src/security/ai-provider.ts`) translates bounded investigation turns into provider requests, enforces per-origin SSRF and redirect policy, delegates OpenCode Go (`opencode-go`) -> OpenAI -> Anthropic -> Google Gemini routing, dynamic AI settings overrides, and cross-process cooldowns (`fileCooldownStore()`) to the shared `@pelen/kit/ai` router, and maps provider failures without leaking secrets or raw upstream bodies.
_Avoid_: Raw HTTP client, OpenAI SDK wrapper, LLM fetcher, OpenCode harness

**EvidenceBroker**:
The per-scan trust-boundary adapter that exposes closed-schema read-only `EvidenceTool` definitions, validates arguments locally, strips sensitive host fields, caps tool payloads, and tracks issued `Evidence` IDs eligible for citation.
_Avoid_: Tool runner, log proxy, evidence dump

**ProposalDraft**:
An unpersisted, locally validated containment candidate produced by `AiAnalyst` pairing a strict `ContainmentTarget` with issued `Evidence` IDs, before policy evaluation or persistence as a `LockdownProposal`.
_Avoid_: Approved action, LockdownProposal, raw recommendation

**LockdownEngine**:
The policy and lease-lifecycle controller that evaluates `ProposalDraft` candidates through `DeadMansSwitch` and `LockdownAdapter`, persists `LockdownProposal` records, atomically claims execution via SQLite CAS, and reconciles uncertain applies, rollbacks, and expired leases.
_Avoid_: Firewall controller, remediation runner, auto-blocker

**LockdownAdapter**:
The typed containment execution seam (`preflight`, `apply`, `inspect`, `rollback`) separating `LockdownEngine` policy from host enforcement backends such as the privileged helper (`basho-lockdown-helper`) and user-space `systemctl --user` workload freeze/thaw.
_Avoid_: Shell executor, sudo wrapper, ufw client

**NotificationDispatcher**:
The alert outbox orchestrator that persists deduplicated `SecurityAlert` notices via `SecurityStore`, claims bounded `AlertDelivery` batches under timed leases, dispatches per-`AlertChannel` adapters (`in-app`, `desktop`, `ntfy`, `discord`, `telegram`) with strict origin, redirect, and secret controls and bounded retries, and projects secret-free channel health.
_Avoid_: Webhook sender, alert mailer, raw notifier

**SecurityRuntime**:
The in-process security coordinator that schedules independent non-overlapping collection, monitoring, reconciliation, delivery, and retention loops, coalesces scans with bounded event-triage cooldowns, persists validated runtime overrides, and fans out committed state updates to subscribers.
_Avoid_: Background worker, daemon manager, global singleton

**SecurityView**:
The secret-free, read-only projection returned by `SecurityRuntime.view()` summarizing host posture (`latestScan`), recent `SecurityEvent` records and 24-hour buckets, `LockdownProposal` and `LockdownAction` lists, active `SecurityAlert` items, `AlertChannel` delivery health, editable runtime settings, AI status, scan schedule state, and helper readiness for the Security UI and `/api/security/status`.
_Avoid_: Raw store dump, dashboard payload, runtime state blob

**SecurityUpdate**:
A lightweight typed invalidation notification (`{ kind: "scan" | "events" | "alert" | "containment" | "settings" | "status" }`) emitted by `SecurityRuntime` to subscribers and streamed over `/sse/security` to signal clients to refresh `/api/security/status` without embedding sensitive payloads on the event stream.
_Avoid_: Full state push, raw SSE message, websocket frame

**AuditorChat**:
The interactive, guardrailed Host Operations & Security Assistant (presented in the UI as Basho Assistant across `src/security/auditor-chat.ts`, `/api/chat`, `/chat`, and the floating `ChatSidebar`) built on `@pelen/kit` with secret-redacted SQLite session persistence. Using allowlisted tools, it supports OS and system performance telemetry, service inspection and allowlisted lifecycle control, Tailscale and network status, security scans, findings, alerts, and `InvestigationTrail` queries, `DeadMansSwitch`-enforced firewall and containment actions, and security, AI, and `AuditSystemPrompt` settings adjustments while remaining distinct from `AiAnalyst` (which runs autonomous scan-time structured investigations).
_Avoid_: Unbounded shell bot, autonomous scan analyst

**AuditSystemPrompt**:
The operator-editable system prompt (`aiSystemPrompt`, bounded to `MAX_AI_SYSTEM_PROMPT_CHARS` and persisted in `SecurityStore`) governing `AiAnalyst` scan-time investigations via `/api/security/prompt` and `/settings`, falling back to `DEFAULT_AUDIT_SYSTEM_PROMPT` when unset or reset while keeping code-level tool allowlists, evidence verification, and `DeadMansSwitch` guardrails non-bypassable.
_Avoid_: Raw prompt blob, override template

**SecurityPelenContext**:
The shared `@pelen/kit` runtime bundle (`router`, `aiSettingsService`, SQLite override/voice-override/ladder/disabled-model/chat-session stores, and quick picks) exposed by `SecurityRuntime` so `AiAnalyst`, `AuditorChat`, `/api/chat/transcribe`, and `/api/ai/settings*` share one provider router, cooldown store, and persisted model and voice configuration.
_Avoid_: Separate AI backend, duplicate router
