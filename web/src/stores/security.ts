import {
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
  untrack,
  type Accessor,
} from "solid-js";
import { toast } from "@pelen/kit/ui";
import { CRITERION_IDS } from "../lib/format";
import { navigate } from "../lib/router";
import {
  fetchSecuritySession,
  fetchSecurityStatus,
  loginSecurity,
  postSecurityMutation,
  resetSecurityPrompt,
  saveSecurityPrompt,
} from "../lib/security-api";
import type {
  AlertChannel,
  CriterionId,
  LockdownMode,
  ScanIntensity,
  SecurityDotState,
  SecuritySessionDto,
  SecurityViewDto,
} from "../lib/types";

const SSE_DEBOUNCE_MS = 150;
const SSE_INITIAL_BACKOFF_MS = 1_000;
const SSE_MAX_BACKOFF_MS = 30_000;
const CLOCK_TICK_MS = 1_000;
const FRESH_REVALIDATION_WINDOW_MS = 5_000;

export interface ActionResult {
  ok: boolean;
  message?: string;
  error?: string;
  retryAfterSec?: number;
}

export interface SaveSettingsInput {
  scanIntervalMinutes?: number;
  scheduledScansPaused?: boolean;
  scanIntensity?: ScanIntensity;
  criteria?: Partial<Record<CriterionId, boolean>>;
}

export interface SecurityStore {
  session: Accessor<SecuritySessionDto | null>;
  view: Accessor<SecurityViewDto | null>;
  dot: Accessor<SecurityDotState>;
  loading: Accessor<boolean>;
  error: Accessor<string | null>;
  busy: Accessor<boolean>;
  busyAction: Accessor<string | null>;
  isActionBusy: (action: string) => boolean;
  authenticated: Accessor<boolean>;
  canMutate: Accessor<boolean>;
  csrfToken: Accessor<string | null>;
  nowTick: Accessor<number>;
  serverNowMs: Accessor<number>;
  dirtyKeys: Accessor<ReadonlySet<string>>;
  isDirty: (key: string) => boolean;
  markDirty: (key: string) => void;
  clearDirty: (key?: string) => void;
  draftMode: Accessor<LockdownMode>;
  setDraftMode: (mode: LockdownMode) => void;
  draftScanIntervalMinutes: Accessor<string>;
  setDraftScanIntervalMinutes: (value: string) => void;
  draftScanIntensity: Accessor<ScanIntensity>;
  setDraftScanIntensity: (intensity: ScanIntensity) => void;
  draftCriteria: Accessor<Record<CriterionId, boolean>>;
  setDraftCriterion: (id: CriterionId, enabled: boolean) => void;
  draftChannel: Accessor<AlertChannel>;
  setDraftChannel: (channel: AlertChannel) => void;
  resetSettingsDraft: () => void;
  refreshSession: () => Promise<SecuritySessionDto | null>;
  refreshStatus: () => Promise<SecurityViewDto | null>;
  retry: () => Promise<SecurityViewDto | null>;
  triggerScan: () => Promise<ActionResult>;
  updateMode: (mode: LockdownMode) => Promise<ActionResult>;
  saveSettings: (input?: SaveSettingsInput) => Promise<ActionResult>;
  setScheduledScansPaused: (paused: boolean) => Promise<ActionResult>;
  saveAuditSystemPrompt: (systemPrompt: string | null) => Promise<ActionResult>;
  resetAuditSystemPrompt: () => Promise<ActionResult>;
  sendTestAlert: (channel?: AlertChannel) => Promise<ActionResult>;
  approveProposal: (id: string, revision: number) => Promise<ActionResult>;
  rejectProposal: (id: string, revision: number) => Promise<ActionResult>;
  unlockAction: (id: string) => Promise<ActionResult>;
  dismissAlert: (id: string) => Promise<ActionResult>;
  submitLogin: (token: string) => Promise<ActionResult>;
}

function defaultCriteria(): Record<CriterionId, boolean> {
  return {
    firewall_ufw: true,
    network_exposure: true,
    ssh_hardening: true,
    package_updates: true,
    disk_and_boot: true,
    kernel_sysctl: true,
    systemd_health: true,
    process_and_timers: true,
  };
}

function deriveDotFromView(view: SecurityViewDto | null): SecurityDotState {
  if (!view) return { active: false, count: 0 };
  const activeAlerts = view.alerts.length;
  const pendingProposals = view.proposals.filter((p) => p.status === "pending").length;
  const count = activeAlerts + pendingProposals;
  if (count === 0) return { active: false, count: 0 };

  let severity: SecurityDotState["severity"] = "info";
  if (
    view.alerts.some((a) => a.severity === "breach") ||
    view.latestScan?.verdict?.kind === "breach"
  ) {
    severity = "breach";
  } else if (view.alerts.some((a) => a.severity === "critical")) {
    severity = "critical";
  } else if (pendingProposals > 0 || view.alerts.some((a) => a.severity === "warning")) {
    severity = "warning";
  }

  return { active: true, severity, count };
}

function isProtectedSecurityPath(path: string): boolean {
  return path === "/security" || path === "/settings" || path === "/chat";
}

function needsStatusViewPath(path: string): boolean {
  return path === "/security" || path === "/settings";
}

function parseSecurityEventKind(event: Event | undefined): string | null {
  const raw = (event as MessageEvent | undefined)?.data;
  if (typeof raw !== "string" || raw.length === 0) return null;
  try {
    const parsed = JSON.parse(raw) as { kind?: unknown };
    return typeof parsed?.kind === "string" ? parsed.kind : null;
  } catch {
    return null;
  }
}

export function createSecurityStore(activePath: Accessor<string>): SecurityStore {
  const [session, setSession] = createSignal<SecuritySessionDto | null>(null);
  const [view, setView] = createSignal<SecurityViewDto | null>(null);
  const [dot, setDot] = createSignal<SecurityDotState>({ active: false, count: 0 });
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [pendingMutationCount, setPendingMutationCount] = createSignal(0);
  const [pendingActions, setPendingActions] = createSignal<ReadonlyMap<string, number>>(
    new Map<string, number>(),
  );
  const [busyAction, setBusyAction] = createSignal<string | null>(null);
  const [sseReconnectNonce, setSseReconnectNonce] = createSignal(0);

  const [nowTick, setNowTick] = createSignal<number>(Date.now());
  const [clockOffsetMs, setClockOffsetMs] = createSignal<number>(0);

  const [dirtyKeys, setDirtyKeys] = createSignal<ReadonlySet<string>>(new Set<string>());
  const [draftMode, setDraftModeSignal] = createSignal<LockdownMode>("approve");
  const [draftScanIntervalMinutes, setDraftScanIntervalSignal] = createSignal<string>("60");
  const [draftScanIntensity, setDraftScanIntensitySignal] =
    createSignal<ScanIntensity>("standard");
  const [draftCriteria, setDraftCriteriaSignal] =
    createSignal<Record<CriterionId, boolean>>(defaultCriteria());
  const [draftChannel, setDraftChannelSignal] = createSignal<AlertChannel>("in-app");

  const busy = createMemo(() => pendingMutationCount() > 0);
  const isActionBusy = (action: string): boolean => (pendingActions().get(action) ?? 0) > 0;
  const authenticated = createMemo(() => session()?.authenticated === true);
  const canMutate = createMemo(() => session()?.canMutate === true);
  const csrfToken = createMemo(() => session()?.csrfToken ?? null);
  const serverNowMs = createMemo(() => nowTick() + clockOffsetMs());

  const isDirty = (key: string): boolean => dirtyKeys().has(key);

  const markDirty = (key: string): void => {
    setDirtyKeys((prev) => {
      if (prev.has(key)) return prev;
      const next = new Set(prev);
      next.add(key);
      return next;
    });
  };

  const clearDirty = (key?: string): void => {
    if (key === undefined) {
      setDirtyKeys(new Set<string>());
      return;
    }
    setDirtyKeys((prev) => {
      if (!prev.has(key)) return prev;
      const next = new Set(prev);
      next.delete(key);
      return next;
    });
  };

  const clearDirtyPrefix = (prefix: string): void => {
    setDirtyKeys((prev) => {
      let changed = false;
      const next = new Set<string>();
      for (const k of prev) {
        if (k.startsWith(prefix)) {
          changed = true;
        } else {
          next.add(k);
        }
      }
      return changed ? next : prev;
    });
  };

  const syncDraftsFromView = (nextView: SecurityViewDto): void => {
    const dirty = dirtyKeys();
    if (!dirty.has("mode")) {
      setDraftModeSignal(nextView.settings.mode);
    }
    if (!dirty.has("scanIntervalMinutes")) {
      setDraftScanIntervalSignal(String(nextView.settings.scanIntervalMinutes));
    }
    if (!dirty.has("scanIntensity")) {
      setDraftScanIntensitySignal(nextView.settings.scanIntensity);
    }
    setDraftCriteriaSignal((prev) => {
      const next: Record<CriterionId, boolean> = { ...prev };
      for (const id of CRITERION_IDS) {
        if (!dirty.has(`criteria.${id}`)) {
          next[id] = nextView.settings.criteria[id];
        }
      }
      return next;
    });
  };

  const setDraftMode = (mode: LockdownMode): void => {
    markDirty("mode");
    setDraftModeSignal(mode);
  };

  const setDraftScanIntervalMinutes = (value: string): void => {
    markDirty("scanIntervalMinutes");
    setDraftScanIntervalSignal(value);
  };

  const setDraftScanIntensity = (intensity: ScanIntensity): void => {
    markDirty("scanIntensity");
    setDraftScanIntensitySignal(intensity);
  };

  const setDraftCriterion = (id: CriterionId, enabled: boolean): void => {
    markDirty(`criteria.${id}`);
    setDraftCriteriaSignal((prev) => ({ ...prev, [id]: enabled }));
  };

  const setDraftChannel = (channel: AlertChannel): void => {
    markDirty("channel");
    setDraftChannelSignal(channel);
  };

  const resetSettingsDraft = (): void => {
    clearDirty("scanIntervalMinutes");
    clearDirty("scanIntensity");
    clearDirtyPrefix("criteria.");
    const current = view();
    if (current) {
      syncDraftsFromView(current);
    }
  };

  let disposed = false;
  let hasClockSync = false;
  let lastRevalidatedAt: number | null = null;
  let sseConnectGen = 0;
  let visitStatusRequested = false;
  let viewRevision = 0;
  let authGeneration = 0;
  let sessionSeq = 0;
  let loginSeq = 0;
  let mutationSeq = 0;
  let latestAppliedMutationSeq = 0;
  let busyIdSeq = 0;
  const activeBusyEntries: Array<{ id: number; actionKey: string }> = [];
  let statusAbortController: AbortController | null = null;
  let sessionAbortController: AbortController | null = null;
  let loginAbortController: AbortController | null = null;
  const mutationAbortControllers = new Set<AbortController>();
  let authStopped = false;
  let statusInFlight: Promise<SecurityViewDto | null> | null = null;
  let statusRunSeq = 0;
  let statusInFlightId = 0;
  let pendingStatusRefresh = false;
  let tickTimer: ReturnType<typeof setInterval> | null = null;

  const isSessionExpired = (sess: SecuritySessionDto | null): boolean => {
    if (!sess || !sess.authenticated || sess.expiresAt === null) return false;
    const now = Date.now();
    const estimatedServerNow = now + untrack(() => clockOffsetMs());
    if (estimatedServerNow < sess.expiresAt) return false;
    if (
      !hasClockSync &&
      lastRevalidatedAt !== null &&
      now - lastRevalidatedAt < FRESH_REVALIDATION_WINDOW_MS
    ) {
      return false;
    }
    return true;
  };

  const stopClockTimer = (): void => {
    if (tickTimer !== null) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
  };

  const startClockTimer = (): void => {
    if (typeof window === "undefined" || disposed) return;
    stopClockTimer();
    setNowTick(Date.now());
    tickTimer = setInterval(() => {
      setNowTick(Date.now());
    }, CLOCK_TICK_MS);
  };

  const beginBusy = (actionKey: string): number => {
    const id = ++busyIdSeq;
    activeBusyEntries.push({ id, actionKey });
    setPendingMutationCount(activeBusyEntries.length);
    setPendingActions((prev) => {
      const next = new Map(prev);
      next.set(actionKey, (next.get(actionKey) ?? 0) + 1);
      return next;
    });
    setBusyAction(actionKey);
    return id;
  };

  const endBusy = (id: number): void => {
    const idx = activeBusyEntries.findIndex((entry) => entry.id === id);
    if (idx !== -1) {
      const [removed] = activeBusyEntries.splice(idx, 1);
      if (removed) {
        setPendingActions((prev) => {
          const count = prev.get(removed.actionKey) ?? 0;
          if (count <= 0) return prev;
          const next = new Map(prev);
          if (count === 1) {
            next.delete(removed.actionKey);
          } else {
            next.set(removed.actionKey, count - 1);
          }
          return next;
        });
      }
    }
    setPendingMutationCount(activeBusyEntries.length);
    setBusyAction(
      activeBusyEntries.length > 0
        ? activeBusyEntries[activeBusyEntries.length - 1]!.actionKey
        : null,
    );
  };

  const abortStatusFetch = (): void => {
    if (statusAbortController) {
      statusAbortController.abort();
      statusAbortController = null;
    }
    statusInFlight = null;
    statusInFlightId = 0;
  };

  const invalidateStatusAndStopAuth = (): void => {
    authGeneration += 1;
    authStopped = true;
    visitStatusRequested = false;
    pendingStatusRefresh = false;
    viewRevision += 1;
    abortStatusFetch();
    setView(null);
  };

  onCleanup(() => {
    disposed = true;
    loginSeq += 1;
    stopClockTimer();
    if (loginAbortController) {
      loginAbortController.abort();
      loginAbortController = null;
    }
    if (sessionAbortController) {
      sessionAbortController.abort();
      sessionAbortController = null;
    }
    for (const controller of mutationAbortControllers) {
      controller.abort();
    }
    mutationAbortControllers.clear();
    invalidateStatusAndStopAuth();
  });

  const applyView = (nextView: SecurityViewDto, explicitDot?: SecurityDotState): void => {
    const now = Date.now();
    if (Number.isFinite(nextView.serverNow)) {
      setClockOffsetMs(nextView.serverNow - now);
      hasClockSync = true;
    }
    setNowTick(now);
    setView(nextView);
    setDot(explicitDot ?? deriveDotFromView(nextView));
    setError(null);
    syncDraftsFromView(nextView);
  };

  const applyAuthoritativeView = (
    nextView: SecurityViewDto,
    explicitDot?: SecurityDotState,
  ): void => {
    viewRevision += 1;
    applyView(nextView, explicitDot);
  };

  const markUnauthenticated = (redirectIfOnSecurity = true): void => {
    invalidateStatusAndStopAuth();
    lastRevalidatedAt = null;
    setSession((prev) => ({
      authenticated: false,
      tokenConfigured: prev?.tokenConfigured ?? true,
      canMutate: false,
      csrfToken: null,
      expiresAt: null,
      demo: prev?.demo ?? false,
      dot: { active: false, count: 0 },
    }));
    setDot({ active: false, count: 0 });
    if (redirectIfOnSecurity && isProtectedSecurityPath(activePath())) {
      navigate("/security/login", { replace: true });
    }
  };

  const refreshStatus = (): Promise<SecurityViewDto | null> => {
    if (disposed || authStopped || !authenticated()) {
      return Promise.resolve(null);
    }
    if (statusInFlight) {
      pendingStatusRefresh = true;
      return statusInFlight;
    }

    if (needsStatusViewPath(activePath())) {
      visitStatusRequested = true;
    }

    const runId = ++statusRunSeq;
    statusInFlightId = runId;

    const run = (async (): Promise<SecurityViewDto | null> => {
      let latest: SecurityViewDto | null = view();
      let currentReqAuthGen = authGeneration;
      let currentReqRevision = 0;
      try {
        do {
          if (disposed || authStopped || !authenticated()) {
            pendingStatusRefresh = false;
            latest = null;
            break;
          }
          pendingStatusRefresh = false;
          const reqAuthGen = authGeneration;
          const reqRevision = ++viewRevision;
          currentReqAuthGen = reqAuthGen;
          currentReqRevision = reqRevision;
          const controller = new AbortController();
          statusAbortController = controller;
          let res: Awaited<ReturnType<typeof fetchSecurityStatus>>;
          try {
            res = await fetchSecurityStatus(controller.signal);
          } finally {
            if (statusAbortController === controller) {
              statusAbortController = null;
            }
          }
          if (disposed || controller.signal.aborted) {
            latest = disposed || authStopped || !authenticated() ? null : view();
            break;
          }
          if (res.status === 401) {
            if (reqAuthGen === authGeneration && !authStopped) {
              markUnauthenticated(true);
              latest = null;
              pendingStatusRefresh = false;
            } else {
              latest = authStopped || !authenticated() ? null : view();
            }
            break;
          }
          if (res.ok && res.data) {
            if (
              reqAuthGen === authGeneration &&
              reqRevision === viewRevision &&
              !authStopped &&
              authenticated()
            ) {
              applyView(res.data);
              latest = res.data;
            } else {
              latest = authStopped || !authenticated() ? null : view();
            }
          } else if (
            reqAuthGen === authGeneration &&
            reqRevision === viewRevision &&
            !authStopped &&
            authenticated()
          ) {
            setError(`Unable to load security status (HTTP ${res.status}).`);
          }
        } while (pendingStatusRefresh && !disposed && !authStopped && authenticated());
      } catch (err) {
        const isAbort =
          (err instanceof DOMException && err.name === "AbortError") ||
          (err instanceof Error && err.name === "AbortError");
        if (
          !disposed &&
          !isAbort &&
          currentReqAuthGen === authGeneration &&
          currentReqRevision === viewRevision &&
          !authStopped &&
          authenticated()
        ) {
          setError(err instanceof Error ? err.message : "Unable to load security status.");
        }
        if (disposed || authStopped || !authenticated()) {
          latest = null;
        }
      } finally {
        if (statusInFlightId === runId) {
          statusInFlight = null;
          statusInFlightId = 0;
          if (!disposed) {
            setLoading(false);
          }
        }
      }
      return latest;
    })();

    statusInFlight = run;
    return run;
  };

  const refreshSession = async (): Promise<SecuritySessionDto | null> => {
    if (disposed) return null;
    const reqAuthGen = authGeneration;
    const reqSessionSeq = ++sessionSeq;
    sessionAbortController?.abort();
    const controller = new AbortController();
    sessionAbortController = controller;
    let stale = false;
    try {
      const nextSession = await fetchSecuritySession(controller.signal);
      if (disposed || reqAuthGen !== authGeneration || reqSessionSeq !== sessionSeq) {
        stale = true;
        return null;
      }
      if (!nextSession.authenticated) {
        invalidateStatusAndStopAuth();
        lastRevalidatedAt = null;
        setSession(nextSession);
        setDot(nextSession.dot);
        if (isProtectedSecurityPath(activePath())) {
          navigate("/security/login", { replace: true });
        }
      } else {
        authStopped = false;
        lastRevalidatedAt = Date.now();
        setSession(nextSession);
        setDot(nextSession.dot);
        if (activePath() === "/security/login") {
          navigate("/security", { replace: true });
        }
      }
      return nextSession;
    } catch (err) {
      if (
        disposed ||
        reqAuthGen !== authGeneration ||
        reqSessionSeq !== sessionSeq ||
        controller.signal.aborted
      ) {
        stale = true;
      } else {
        setError(err instanceof Error ? err.message : "Unable to check security session.");
      }
      return null;
    } finally {
      if (sessionAbortController === controller) {
        sessionAbortController = null;
      }
      if (!disposed && !stale && (!session()?.authenticated || !needsStatusViewPath(activePath()))) {
        setLoading(false);
      }
    }
  };

  const retry = async (): Promise<SecurityViewDto | null> => {
    if (disposed) return null;
    setError(null);
    setLoading(true);
    const nextSession = await refreshSession();
    if (disposed) return null;
    if (nextSession?.authenticated) {
      if (statusInFlight) {
        return statusInFlight;
      }
      return refreshStatus();
    }
    setLoading(false);
    return null;
  };

  const onPageShow = (event: PageTransitionEvent): void => {
    if (!event.persisted || disposed) return;
    startClockTimer();
    const sseGenBefore = sseConnectGen;
    if (isSessionExpired(session())) {
      invalidateStatusAndStopAuth();
      lastRevalidatedAt = null;
      setSession(null);
      setDot({ active: false, count: 0 });
      if (needsStatusViewPath(activePath())) {
        setLoading(true);
      }
    }
    void (async () => {
      const next = await refreshSession();
      if (disposed) return;
      if (next?.authenticated && needsStatusViewPath(activePath())) {
        startClockTimer();
        if (sseConnectGen === sseGenBefore) {
          setSseReconnectNonce((n) => n + 1);
        }
        if (!statusInFlight) {
          void refreshStatus();
        }
      }
    })();
  };

  onMount(() => {
    if (typeof window !== "undefined") {
      startClockTimer();
      window.addEventListener("pagehide", stopClockTimer);
      window.addEventListener("pageshow", onPageShow);
      onCleanup(() => {
        stopClockTimer();
        window.removeEventListener("pagehide", stopClockTimer);
        window.removeEventListener("pageshow", onPageShow);
      });
    }

    void refreshSession();
  });

  // React to route changes and auth state for status hydration + login redirects.
  let previousPath: string | null = null;
  createEffect(() => {
    const path = activePath();
    const prevPath = previousPath;
    const pathChanged = prevPath !== null && path !== prevPath;
    const enteringProtected = isProtectedSecurityPath(path) && !isProtectedSecurityPath(prevPath ?? "");
    const leavingStatusView =
      needsStatusViewPath(prevPath ?? "") && !needsStatusViewPath(path);
    previousPath = path;

    if (leavingStatusView) {
      visitStatusRequested = false;
    }

    const sess = session();
    if (!sess) {
      if (enteringProtected && !sessionAbortController) {
        setError(null);
        setLoading(true);
        void refreshSession();
      }
      return;
    }

    if (
      pathChanged &&
      (isProtectedSecurityPath(path) || isProtectedSecurityPath(prevPath ?? "")) &&
      isSessionExpired(sess)
    ) {
      invalidateStatusAndStopAuth();
      lastRevalidatedAt = null;
      setSession(null);
      setDot({ active: false, count: 0 });
      if (needsStatusViewPath(path)) {
        setLoading(true);
      }
      void refreshSession();
      return;
    }

    if (isProtectedSecurityPath(path)) {
      if (!sess.authenticated) {
        navigate("/security/login", { replace: true });
      } else if (needsStatusViewPath(path) && !view()) {
        setError(null);
        setLoading(true);
        void refreshStatus();
      }
    } else if (path === "/security/login" && sess.authenticated) {
      navigate("/security", { replace: true });
    }
  });

  const isStatusViewPath = createMemo(() => needsStatusViewPath(activePath()));

  // Manage /sse/security EventSource while authenticated on /security or /settings.
  createEffect(() => {
    sseReconnectNonce();
    const shouldConnect =
      isStatusViewPath() &&
      authenticated() &&
      !untrack(() => isSessionExpired(session()));
    if (!shouldConnect) return;
    if (typeof window === "undefined" || typeof EventSource === "undefined") return;

    let closed = false;
    let source: EventSource | null = null;
    let probeAbortController: AbortController | null = null;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let backoffMs = SSE_INITIAL_BACKOFF_MS;
    let connectionAttempt = 0;

    const clearDebounce = () => {
      if (debounceTimer !== null) {
        clearTimeout(debounceTimer);
        debounceTimer = null;
      }
    };

    const clearReconnect = () => {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const closeSource = () => {
      if (source) {
        source.close();
        source = null;
      }
    };

    const scheduleDebouncedRefresh = () => {
      clearDebounce();
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        if (!closed && !disposed) {
          void refreshStatus();
        }
      }, SSE_DEBOUNCE_MS);
    };

    const scheduleReconnect = () => {
      if (closed || disposed) return;
      clearReconnect();
      const delay = backoffMs;
      backoffMs = Math.min(SSE_MAX_BACKOFF_MS, backoffMs * 2);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (!closed && !disposed) {
          connect();
        }
      }, delay);
    };

    const connect = () => {
      if (closed || disposed) return;
      closeSource();

      const isInitialConnection = connectionAttempt === 0;
      connectionAttempt += 1;
      sseConnectGen += 1;
      let sawInitialStatusEvent = false;

      const es = new EventSource("/sse/security");
      source = es;

      const onSecurityEvent = (event: Event) => {
        if (closed || disposed || source !== es) return;
        backoffMs = SSE_INITIAL_BACKOFF_MS;
        const isFirstEvent = !sawInitialStatusEvent;
        sawInitialStatusEvent = true;
        if (
          isFirstEvent &&
          parseSecurityEventKind(event) === "status" &&
          (statusInFlight !== null || (isInitialConnection && visitStatusRequested))
        ) {
          return;
        }
        scheduleDebouncedRefresh();
      };

      const onOpen = () => {
        if (closed || disposed || source !== es) return;
        backoffMs = SSE_INITIAL_BACKOFF_MS;
        if (!isInitialConnection) {
          void refreshSession();
        }
      };

      const onError = () => {
        if (closed || disposed || source !== es) return;
        closeSource();
        void (async () => {
          const reqAuthGen = authGeneration;
          const reqSessionSeq = ++sessionSeq;
          probeAbortController?.abort();
          const controller = new AbortController();
          probeAbortController = controller;
          try {
            const probed = await fetchSecuritySession(controller.signal);
            if (closed || disposed || reqAuthGen !== authGeneration) return;
            if (reqSessionSeq === sessionSeq) {
              if (!probed.authenticated) {
                invalidateStatusAndStopAuth();
                lastRevalidatedAt = null;
                setSession(probed);
                setDot(probed.dot);
                if (isProtectedSecurityPath(activePath())) {
                  navigate("/security/login", { replace: true });
                }
                return;
              }
              authStopped = false;
              lastRevalidatedAt = Date.now();
              setSession(probed);
              setDot(probed.dot);
              if (!view() && !statusInFlight) {
                void refreshStatus();
              }
            } else if (!authenticated()) {
              return;
            }
          } catch {
            if (closed || disposed || reqAuthGen !== authGeneration) return;
          } finally {
            if (probeAbortController === controller) {
              probeAbortController = null;
            }
          }
          if (!closed && !disposed && reqAuthGen === authGeneration && authenticated()) {
            scheduleReconnect();
          }
        })();
      };

      es.addEventListener("security", onSecurityEvent);
      es.addEventListener("open", onOpen);
      es.addEventListener("error", onError);
    };

    const teardown = () => {
      closed = true;
      clearDebounce();
      clearReconnect();
      probeAbortController?.abort();
      probeAbortController = null;
      closeSource();
    };

    window.addEventListener("pagehide", teardown);
    connect();

    onCleanup(() => {
      window.removeEventListener("pagehide", teardown);
      teardown();
    });
  });

  const updateSessionCsrf = (nextCsrf: string | null | undefined): void => {
    if (nextCsrf === undefined) return;
    setSession((prev) => (prev ? { ...prev, csrfToken: nextCsrf } : prev));
  };

  const runMutation = async (
    actionKey: string,
    path: string,
    fields: Record<string, string>,
    opts: {
      successTitle: string;
      onSuccess?: () => void;
    },
  ): Promise<ActionResult> => {
    if (disposed) {
      return { ok: false, error: "Security store disposed." };
    }
    const reqAuthGen = authGeneration;
    const reqMutationSeq = ++mutationSeq;
    const myBusyId = beginBusy(actionKey);
    const controller = new AbortController();
    mutationAbortControllers.add(controller);

    const applyMutationStateIfLatest = (
      nextCsrf: string | null | undefined,
      nextView: SecurityViewDto | undefined,
      nextDot: SecurityDotState | undefined,
      onBeforeView?: () => void,
    ): boolean => {
      const hasAuthoritativeState = nextView !== undefined || nextCsrf !== undefined;
      if (!hasAuthoritativeState) {
        if (nextDot && reqMutationSeq >= latestAppliedMutationSeq) {
          setDot(nextDot);
        }
        return false;
      }
      if (reqMutationSeq < latestAppliedMutationSeq) {
        return false;
      }
      latestAppliedMutationSeq = reqMutationSeq;
      updateSessionCsrf(nextCsrf);
      onBeforeView?.();
      if (nextView) {
        applyAuthoritativeView(nextView, nextDot);
      } else if (nextDot) {
        setDot(nextDot);
      }
      return true;
    };

    try {
      let token = csrfToken();
      if (!token) {
        const refreshed = await refreshSession();
        if (disposed || reqAuthGen !== authGeneration || authStopped || controller.signal.aborted) {
          return {
            ok: false,
            error: "Session changed before request completed.",
          };
        }
        token = refreshed?.csrfToken ?? csrfToken();
      }

      let res = await postSecurityMutation(path, fields, token, controller.signal);

      if (disposed || reqAuthGen !== authGeneration) {
        return {
          ok: false,
          error: res.data?.error ?? "Session changed before request completed.",
        };
      }

      if (res.status === 403) {
        const msg =
          res.data?.error ?? "Authorization or CSRF check failed. Session state refreshed.";
        const refreshed = await refreshSession();
        if (disposed || reqAuthGen !== authGeneration || controller.signal.aborted) {
          if (!disposed && refreshed && !refreshed.authenticated) {
            toast({
              title: "Session expired",
              description: "Please sign in again to continue.",
              variant: "warning",
            });
          }
          return { ok: false, error: msg };
        }
        const freshToken = refreshed?.csrfToken ?? csrfToken();
        if (
          refreshed?.authenticated !== false &&
          refreshed?.canMutate !== false &&
          freshToken &&
          freshToken !== token
        ) {
          token = freshToken;
          res = await postSecurityMutation(path, fields, token, controller.signal);
          if (disposed || reqAuthGen !== authGeneration) {
            return {
              ok: false,
              error: res.data?.error ?? "Session changed before request completed.",
            };
          }
        }
      }

      if (res.ok && res.data?.ok) {
        const applied = applyMutationStateIfLatest(
          res.data.csrfToken,
          res.data.view,
          res.data.dot,
          opts.onSuccess,
        );
        if (!applied) {
          opts.onSuccess?.();
        }
        toast({
          title: opts.successTitle,
          description: res.data.message,
          variant: "success",
        });
        return { ok: true, message: res.data.message };
      }

      if (res.status === 401) {
        const msg = res.data?.error ?? "Session expired. Please sign in again.";
        markUnauthenticated(true);
        toast({
          title: "Authentication required",
          description: msg,
          variant: "warning",
        });
        return { ok: false, error: msg };
      }

      if (res.status === 403) {
        const msg =
          res.data?.error ?? "Authorization or CSRF check failed. Session state refreshed.";
        toast({
          title: "Action rejected",
          description: msg,
          variant: "destructive",
        });
        return { ok: false, error: msg };
      }

      if (res.status === 409) {
        const msg =
          res.data?.error ?? "State changed before your request completed. View refreshed.";
        applyMutationStateIfLatest(res.data?.csrfToken, res.data?.view, res.data?.dot);
        toast({
          title: "State updated",
          description: msg,
          variant: "warning",
        });
        return { ok: false, error: msg };
      }

      if (res.status === 429) {
        const msg = res.retryAfterSec
          ? `Rate limited. Try again in ${res.retryAfterSec}s.`
          : (res.data?.error ?? "Too many requests. Try again shortly.");
        toast({
          title: "Too many requests",
          description: msg,
          variant: "warning",
        });
        return { ok: false, error: msg, retryAfterSec: res.retryAfterSec };
      }

      applyMutationStateIfLatest(res.data?.csrfToken, res.data?.view, res.data?.dot);
      const msg = res.data?.error ?? `Request failed (HTTP ${res.status}).`;
      toast({
        title: "Request failed",
        description: msg,
        variant: "destructive",
      });
      return { ok: false, error: msg };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Network request failed.";
      if (!disposed && reqAuthGen === authGeneration && !controller.signal.aborted) {
        toast({
          title: "Network error",
          description: msg,
          variant: "destructive",
        });
      }
      return { ok: false, error: msg };
    } finally {
      mutationAbortControllers.delete(controller);
      endBusy(myBusyId);
    }
  };

  const triggerScan = () =>
    runMutation("scan", "/security/scan", {}, { successTitle: "Scan queued" });

  const updateMode = async (mode: LockdownMode): Promise<ActionResult> => {
    const reqAuthGen = authGeneration;
    const submittedMode = mode;
    setDraftMode(submittedMode);
    const result = await runMutation(
      "mode",
      "/security/mode",
      { mode: submittedMode },
      {
        successTitle: "Lockdown mode updated",
        onSuccess: () => {
          if (draftMode() === submittedMode) {
            clearDirty("mode");
          }
        },
      },
    );
    if (!disposed && reqAuthGen === authGeneration && !result.ok && draftMode() === submittedMode) {
      clearDirty("mode");
      const current = view();
      if (current) {
        setDraftModeSignal(current.settings.mode);
      }
    }
    return result;
  };

  const saveSettings = (input?: SaveSettingsInput) => {
    const fields: Record<string, string> = {};
    const submittedInterval =
      input?.scanIntervalMinutes !== undefined
        ? String(input.scanIntervalMinutes).trim()
        : draftScanIntervalMinutes().trim();
    if (submittedInterval.length > 0) {
      fields.scanIntervalMinutes = submittedInterval;
    }

    const submittedIntensity: ScanIntensity =
      input?.scanIntensity ?? draftScanIntensity();
    fields.scanIntensity = submittedIntensity;

    if (input?.scheduledScansPaused !== undefined) {
      fields.scheduledScansPaused = input.scheduledScansPaused ? "true" : "false";
    }

    const criteriaSource = input?.criteria ?? draftCriteria();
    const submittedCriteria: Partial<Record<CriterionId, boolean>> = {};
    for (const id of CRITERION_IDS) {
      const val = criteriaSource[id];
      if (typeof val === "boolean") {
        submittedCriteria[id] = val;
        fields[`criteria.${id}`] = val ? "on" : "off";
      }
    }

    return runMutation("settings", "/security/settings", fields, {
      successTitle: "Settings saved",
      onSuccess: () => {
        if (
          submittedInterval.length > 0 &&
          draftScanIntervalMinutes().trim() === submittedInterval
        ) {
          clearDirty("scanIntervalMinutes");
        }
        if (draftScanIntensity() === submittedIntensity) {
          clearDirty("scanIntensity");
        }
        const liveCriteria = draftCriteria();
        for (const id of CRITERION_IDS) {
          if (
            submittedCriteria[id] !== undefined &&
            liveCriteria[id] === submittedCriteria[id]
          ) {
            clearDirty(`criteria.${id}`);
          }
        }
      },
    });
  };

  const setScheduledScansPaused = (paused: boolean): Promise<ActionResult> =>
    runMutation(
      "schedule-pause",
      "/security/settings",
      { scheduledScansPaused: paused ? "true" : "false" },
      {
        successTitle: paused ? "Scheduled scans paused" : "Scheduled scans resumed",
      },
    );

  const runPromptMutation = async (
    actionKey: string,
    executor: (csrf: string | null, signal: AbortSignal) => ReturnType<typeof saveSecurityPrompt>,
    successTitle: string,
  ): Promise<ActionResult> => {
    if (disposed) {
      return { ok: false, error: "Security store disposed." };
    }
    const reqAuthGen = authGeneration;
    const reqMutationSeq = ++mutationSeq;
    const controller = new AbortController();
    mutationAbortControllers.add(controller);
    const myBusyId = beginBusy(actionKey);
    try {
      let token = csrfToken();
      if (!token) {
        const refreshed = await refreshSession();
        token = refreshed?.csrfToken ?? csrfToken();
      }
      let res = await executor(token, controller.signal);
      if (disposed || reqAuthGen !== authGeneration || authStopped || controller.signal.aborted) {
        return { ok: false, error: "Request cancelled." };
      }

      if (res.status === 403) {
        const refreshed = await refreshSession();
        if (disposed || controller.signal.aborted) {
          return { ok: false, error: "Request cancelled." };
        }
        if ((refreshed && !refreshed.authenticated) || authStopped || !authenticated()) {
          const msg = res.data?.error ?? "Session expired. Please sign in again.";
          toast({
            title: "Session expired",
            description: "Please sign in again to continue.",
            variant: "warning",
          });
          return { ok: false, error: msg };
        }
        if (reqAuthGen !== authGeneration) {
          return { ok: false, error: "Request cancelled." };
        }
        const freshToken = refreshed?.csrfToken ?? csrfToken();
        if (freshToken && freshToken !== token) {
          res = await executor(freshToken, controller.signal);
          if (disposed || reqAuthGen !== authGeneration || authStopped || controller.signal.aborted) {
            return { ok: false, error: "Request cancelled." };
          }
        }
      }

      const applyLatest = (
        nextCsrf: string | null | undefined,
        nextView: SecurityViewDto | undefined,
        nextDot: SecurityDotState | undefined,
      ): void => {
        if (reqMutationSeq < latestAppliedMutationSeq) return;
        latestAppliedMutationSeq = reqMutationSeq;
        if (nextCsrf !== undefined) {
          setSession((prev) => (prev ? { ...prev, csrfToken: nextCsrf } : prev));
        }
        if (nextView) {
          applyAuthoritativeView(nextView, nextDot);
        } else if (nextDot) {
          setDot(nextDot);
        }
      };

      if (res.ok && res.data?.ok) {
        applyLatest(res.data.csrfToken, res.data.view, res.data.dot);
        toast({
          title: successTitle,
          description: res.data.message,
          variant: "success",
        });
        return { ok: true, message: res.data.message };
      }

      if (res.status === 401) {
        markUnauthenticated(true);
        toast({
          title: "Session expired",
          description: "Please sign in again to continue.",
          variant: "warning",
        });
        return { ok: false, error: res.data?.error ?? "Unauthorized." };
      }

      const msg = res.data?.error ?? `Request failed (HTTP ${res.status}).`;
      toast({
        title: "Unable to update system prompt",
        description: msg,
        variant: "destructive",
      });
      return { ok: false, error: msg };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Network request failed.";
      if (!disposed && reqAuthGen === authGeneration && !controller.signal.aborted) {
        toast({
          title: "Network error",
          description: msg,
          variant: "destructive",
        });
      }
      return { ok: false, error: msg };
    } finally {
      mutationAbortControllers.delete(controller);
      endBusy(myBusyId);
    }
  };

  const saveAuditSystemPrompt = (systemPrompt: string | null) =>
    runPromptMutation(
      "prompt",
      (csrf, signal) => saveSecurityPrompt(systemPrompt, csrf, signal),
      systemPrompt && systemPrompt.trim().length > 0
        ? "Audit system prompt saved"
        : "Audit system prompt reset",
    );

  const resetAuditSystemPrompt = () =>
    runPromptMutation(
      "prompt",
      (csrf, signal) => resetSecurityPrompt(csrf, signal),
      "Audit system prompt reset",
    );

  const sendTestAlert = (channel?: AlertChannel) => {
    const submittedChannel = channel ?? draftChannel();
    return runMutation(
      "test-alert",
      "/security/test-alert",
      { channel: submittedChannel },
      {
        successTitle: "Test alert queued",
        onSuccess: () => {
          if (draftChannel() === submittedChannel) {
            clearDirty("channel");
          }
        },
      },
    );
  };

  const approveProposal = (id: string, revision: number) =>
    runMutation(
      `approve:${id}`,
      `/security/proposals/${encodeURIComponent(id)}/approve`,
      { revision: String(revision) },
      { successTitle: "Containment approved" },
    );

  const rejectProposal = (id: string, revision: number) =>
    runMutation(
      `reject:${id}`,
      `/security/proposals/${encodeURIComponent(id)}/reject`,
      { revision: String(revision) },
      { successTitle: "Proposal rejected" },
    );

  const unlockAction = (id: string) =>
    runMutation(
      `unlock:${id}`,
      `/security/actions/${encodeURIComponent(id)}/unlock`,
      {},
      { successTitle: "Containment rolled back" },
    );

  const dismissAlert = (id: string) =>
    runMutation(
      `dismiss:${id}`,
      `/security/alerts/${encodeURIComponent(id)}/dismiss`,
      {},
      { successTitle: "Alert dismissed" },
    );

  const submitLogin = async (token: string): Promise<ActionResult> => {
    if (disposed) {
      return { ok: false, error: "Security store disposed." };
    }
    const reqLoginSeq = ++loginSeq;
    loginAbortController?.abort();
    const controller = new AbortController();
    loginAbortController = controller;
    const myBusyId = beginBusy("login");
    try {
      const res = await loginSecurity(token, controller.signal);
      if (disposed || reqLoginSeq !== loginSeq || controller.signal.aborted) {
        return { ok: false, error: "Sign-in cancelled." };
      }
      if (res.ok && res.data?.ok) {
        const nextDot = res.data.dot ?? deriveDotFromView(res.data.view ?? null);
        authGeneration += 1;
        authStopped = false;
        lastRevalidatedAt = Date.now();
        latestAppliedMutationSeq = ++mutationSeq;
        abortStatusFetch();
        setSession((prev) => ({
          authenticated: true,
          tokenConfigured: prev?.tokenConfigured ?? true,
          canMutate: Boolean(res.data?.csrfToken) || (prev?.canMutate ?? false),
          csrfToken: res.data?.csrfToken ?? null,
          expiresAt: res.data?.expiresAt ?? null,
          demo: prev?.demo ?? false,
          dot: nextDot,
        }));
        if (res.data.view) {
          applyAuthoritativeView(res.data.view, nextDot);
        } else {
          viewRevision += 1;
          setDot(nextDot);
          setError(null);
        }
        toast({
          title: "Security unlocked",
          description: "Operator session established.",
          variant: "success",
        });
        navigate("/security", { replace: true });
        void refreshSession();
        return { ok: true };
      }

      if (res.status === 403) {
        const msg = res.data?.error ?? "Sign-in blocked by server security policy (HTTP 403).";
        setError(msg);
        void refreshSession();
        toast({
          title: "Sign-in blocked",
          description: msg,
          variant: "destructive",
        });
        return { ok: false, error: msg };
      }

      if (res.status === 429) {
        const msg = res.retryAfterSec
          ? `Too many failed login attempts. Try again in ${res.retryAfterSec}s.`
          : (res.data?.error ?? "Too many failed login attempts. Try again later.");
        toast({
          title: "Login rate limited",
          description: msg,
          variant: "warning",
        });
        return { ok: false, error: msg, retryAfterSec: res.retryAfterSec };
      }

      const msg = res.data?.error ?? `Sign-in failed (HTTP ${res.status}).`;
      return { ok: false, error: msg };
    } catch (err) {
      if (disposed || reqLoginSeq !== loginSeq || controller.signal.aborted) {
        return { ok: false, error: "Sign-in cancelled." };
      }
      const msg = err instanceof Error ? err.message : "Network error while signing in.";
      return { ok: false, error: msg };
    } finally {
      if (loginAbortController === controller) {
        loginAbortController = null;
      }
      endBusy(myBusyId);
    }
  };

  return {
    session,
    view,
    dot,
    loading,
    error,
    busy,
    busyAction,
    isActionBusy,
    authenticated,
    canMutate,
    csrfToken,
    nowTick,
    serverNowMs,
    dirtyKeys,
    isDirty,
    markDirty,
    clearDirty,
    draftMode,
    setDraftMode,
    draftScanIntervalMinutes,
    setDraftScanIntervalMinutes,
    draftScanIntensity,
    setDraftScanIntensity,
    draftCriteria,
    setDraftCriterion,
    draftChannel,
    setDraftChannel,
    resetSettingsDraft,
    refreshSession,
    refreshStatus,
    retry,
    triggerScan,
    updateMode,
    saveSettings,
    setScheduledScansPaused,
    saveAuditSystemPrompt,
    resetAuditSystemPrompt,
    sendTestAlert,
    approveProposal,
    rejectProposal,
    unlockAction,
    dismissAlert,
    submitLogin,
  };
}
