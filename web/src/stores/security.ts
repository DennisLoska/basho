import {
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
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
} from "../lib/security-api";
import type {
  AlertChannel,
  CriterionId,
  LockdownMode,
  SecurityDotState,
  SecuritySessionDto,
  SecurityViewDto,
} from "../lib/types";

const SSE_DEBOUNCE_MS = 150;
const SSE_INITIAL_BACKOFF_MS = 1_000;
const SSE_MAX_BACKOFF_MS = 30_000;
const CLOCK_TICK_MS = 1_000;

export interface ActionResult {
  ok: boolean;
  message?: string;
  error?: string;
  retryAfterSec?: number;
}

export interface SaveSettingsInput {
  scanIntervalMinutes?: number;
  criteria?: Partial<Record<CriterionId, boolean>>;
}

export interface SecurityStore {
  session: Accessor<SecuritySessionDto | null>;
  view: Accessor<SecurityViewDto | null>;
  dot: Accessor<SecurityDotState>;
  loading: Accessor<boolean>;
  error: Accessor<string | null>;
  busyAction: Accessor<string | null>;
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
  draftCriteria: Accessor<Record<CriterionId, boolean>>;
  setDraftCriterion: (id: CriterionId, enabled: boolean) => void;
  draftChannel: Accessor<AlertChannel>;
  setDraftChannel: (channel: AlertChannel) => void;
  resetSettingsDraft: () => void;
  refreshSession: () => Promise<SecuritySessionDto | null>;
  refreshStatus: () => Promise<SecurityViewDto | null>;
  triggerScan: () => Promise<ActionResult>;
  updateMode: (mode: LockdownMode) => Promise<ActionResult>;
  saveSettings: (input?: SaveSettingsInput) => Promise<ActionResult>;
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

export function createSecurityStore(activePath: Accessor<string>): SecurityStore {
  const [session, setSession] = createSignal<SecuritySessionDto | null>(null);
  const [view, setView] = createSignal<SecurityViewDto | null>(null);
  const [dot, setDot] = createSignal<SecurityDotState>({ active: false, count: 0 });
  const [loading, setLoading] = createSignal(true);
  const [error, setError] = createSignal<string | null>(null);
  const [busyAction, setBusyAction] = createSignal<string | null>(null);

  const [nowTick, setNowTick] = createSignal<number>(Date.now());
  const [clockOffsetMs, setClockOffsetMs] = createSignal<number>(0);

  const [dirtyKeys, setDirtyKeys] = createSignal<ReadonlySet<string>>(new Set<string>());
  const [draftMode, setDraftModeSignal] = createSignal<LockdownMode>("approve");
  const [draftScanIntervalMinutes, setDraftScanIntervalSignal] = createSignal<string>("60");
  const [draftCriteria, setDraftCriteriaSignal] =
    createSignal<Record<CriterionId, boolean>>(defaultCriteria());
  const [draftChannel, setDraftChannelSignal] = createSignal<AlertChannel>("in-app");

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
    clearDirtyPrefix("criteria.");
    const current = view();
    if (current) {
      syncDraftsFromView(current);
    }
  };

  const applyView = (nextView: SecurityViewDto, explicitDot?: SecurityDotState): void => {
    const now = Date.now();
    setClockOffsetMs(nextView.serverNow - now);
    setNowTick(now);
    setView(nextView);
    setDot(explicitDot ?? deriveDotFromView(nextView));
    setError(null);
    syncDraftsFromView(nextView);
  };

  const markUnauthenticated = (redirectIfOnSecurity = true): void => {
    setSession((prev) => ({
      authenticated: false,
      tokenConfigured: prev?.tokenConfigured ?? true,
      canMutate: false,
      csrfToken: null,
      expiresAt: null,
      demo: prev?.demo ?? false,
      dot: { active: false, count: 0 },
    }));
    setView(null);
    setDot({ active: false, count: 0 });
    if (redirectIfOnSecurity && activePath() === "/security") {
      navigate("/security/login", { replace: true });
    }
  };

  let statusInFlight: Promise<SecurityViewDto | null> | null = null;
  let pendingStatusRefresh = false;

  const refreshStatus = (): Promise<SecurityViewDto | null> => {
    if (statusInFlight) {
      pendingStatusRefresh = true;
      return statusInFlight;
    }

    const run = (async (): Promise<SecurityViewDto | null> => {
      let latest: SecurityViewDto | null = view();
      try {
        do {
          pendingStatusRefresh = false;
          const res = await fetchSecurityStatus();
          if (res.status === 401) {
            markUnauthenticated(true);
            latest = null;
            pendingStatusRefresh = false;
            break;
          }
          if (res.ok && res.data) {
            applyView(res.data);
            latest = res.data;
          } else {
            setError(`Unable to load security status (HTTP ${res.status}).`);
          }
        } while (pendingStatusRefresh);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Unable to load security status.");
      } finally {
        statusInFlight = null;
        setLoading(false);
      }
      return latest;
    })();

    statusInFlight = run;
    return run;
  };

  const refreshSession = async (): Promise<SecuritySessionDto | null> => {
    try {
      const nextSession = await fetchSecuritySession();
      setSession(nextSession);
      setDot(nextSession.dot);
      if (!nextSession.authenticated) {
        setView(null);
        if (activePath() === "/security") {
          navigate("/security/login", { replace: true });
        }
      } else if (activePath() === "/security/login") {
        navigate("/security", { replace: true });
      }
      return nextSession;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to check security session.");
      return null;
    } finally {
      if (!session()?.authenticated || activePath() !== "/security") {
        setLoading(false);
      }
    }
  };

  onMount(() => {
    if (typeof window !== "undefined") {
      const tickTimer = setInterval(() => {
        setNowTick(Date.now());
      }, CLOCK_TICK_MS);
      onCleanup(() => clearInterval(tickTimer));
    }

    void (async () => {
      const next = await refreshSession();
      if (next?.authenticated && activePath() === "/security") {
        await refreshStatus();
      } else {
        setLoading(false);
      }
    })();
  });

  // React to route changes and auth state for status hydration + login redirects.
  createEffect(() => {
    const path = activePath();
    const sess = session();
    if (!sess) return;

    if (path === "/security") {
      if (!sess.authenticated) {
        navigate("/security/login", { replace: true });
      } else if (!view()) {
        setLoading(true);
        void refreshStatus();
      }
    } else if (path === "/security/login" && sess.authenticated) {
      navigate("/security", { replace: true });
    }
  });

  // Manage /sse/security EventSource only while authenticated on /security.
  createEffect(() => {
    const shouldConnect = activePath() === "/security" && authenticated();
    if (!shouldConnect) return;
    if (typeof window === "undefined" || typeof EventSource === "undefined") return;

    let closed = false;
    let source: EventSource | null = null;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let backoffMs = SSE_INITIAL_BACKOFF_MS;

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
        if (!closed) {
          void refreshStatus();
        }
      }, SSE_DEBOUNCE_MS);
    };

    const scheduleReconnect = () => {
      if (closed) return;
      clearReconnect();
      const delay = backoffMs;
      backoffMs = Math.min(SSE_MAX_BACKOFF_MS, backoffMs * 2);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (!closed) {
          connect();
        }
      }, delay);
    };

    const connect = () => {
      if (closed) return;
      closeSource();

      const es = new EventSource("/sse/security");
      source = es;

      const onSecurityEvent = () => {
        if (closed || source !== es) return;
        backoffMs = SSE_INITIAL_BACKOFF_MS;
        scheduleDebouncedRefresh();
      };

      const onOpen = () => {
        if (closed || source !== es) return;
        backoffMs = SSE_INITIAL_BACKOFF_MS;
      };

      const onError = () => {
        if (closed || source !== es) return;
        closeSource();
        void (async () => {
          try {
            const probed = await fetchSecuritySession();
            if (closed) return;
            setSession(probed);
            setDot(probed.dot);
            if (!probed.authenticated) {
              setView(null);
              navigate("/security/login", { replace: true });
              return;
            }
          } catch {
            if (closed) return;
          }
          scheduleReconnect();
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
    setBusyAction(actionKey);
    try {
      const res = await postSecurityMutation(path, fields, csrfToken());

      if (res.ok && res.data?.ok) {
        updateSessionCsrf(res.data.csrfToken);
        opts.onSuccess?.();
        if (res.data.view) {
          applyView(res.data.view, res.data.dot);
        } else if (res.data.dot) {
          setDot(res.data.dot);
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
        const refreshed = await refreshSession();
        if (refreshed && !refreshed.authenticated) {
          toast({
            title: "Session expired",
            description: "Please sign in again to continue.",
            variant: "warning",
          });
          return { ok: false, error: msg };
        }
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
        updateSessionCsrf(res.data?.csrfToken);
        if (res.data?.view) {
          applyView(res.data.view, res.data.dot);
        } else if (res.data?.dot) {
          setDot(res.data.dot);
        }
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

      updateSessionCsrf(res.data?.csrfToken);
      if (res.data?.view) {
        applyView(res.data.view, res.data.dot);
      } else if (res.data?.dot) {
        setDot(res.data.dot);
      }
      const msg = res.data?.error ?? `Request failed (HTTP ${res.status}).`;
      toast({
        title: "Request failed",
        description: msg,
        variant: "destructive",
      });
      return { ok: false, error: msg };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Network request failed.";
      toast({
        title: "Network error",
        description: msg,
        variant: "destructive",
      });
      return { ok: false, error: msg };
    } finally {
      setBusyAction(null);
    }
  };

  const triggerScan = () =>
    runMutation("scan", "/security/scan", {}, { successTitle: "Scan queued" });

  const updateMode = async (mode: LockdownMode): Promise<ActionResult> => {
    setDraftMode(mode);
    const result = await runMutation(
      "mode",
      "/security/mode",
      { mode },
      {
        successTitle: "Lockdown mode updated",
        onSuccess: () => clearDirty("mode"),
      },
    );
    if (!result.ok) {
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
    const interval =
      input?.scanIntervalMinutes !== undefined
        ? String(input.scanIntervalMinutes)
        : draftScanIntervalMinutes().trim();
    if (interval.length > 0) {
      fields.scanIntervalMinutes = interval;
    }

    const criteriaSource = input?.criteria ?? draftCriteria();
    for (const id of CRITERION_IDS) {
      const val = criteriaSource[id];
      if (typeof val === "boolean") {
        fields[`criteria.${id}`] = val ? "on" : "off";
      }
    }

    return runMutation("settings", "/security/settings", fields, {
      successTitle: "Settings saved",
      onSuccess: () => {
        clearDirty("scanIntervalMinutes");
        clearDirtyPrefix("criteria.");
      },
    });
  };

  const sendTestAlert = (channel?: AlertChannel) => {
    const chosen = channel ?? draftChannel();
    return runMutation(
      "test-alert",
      "/security/test-alert",
      { channel: chosen },
      { successTitle: "Test alert queued" },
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
    setBusyAction("login");
    try {
      const res = await loginSecurity(token);
      if (res.ok && res.data?.ok) {
        const nextDot = res.data.dot ?? deriveDotFromView(res.data.view ?? null);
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
          applyView(res.data.view, nextDot);
        } else {
          setDot(nextDot);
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
      const msg = err instanceof Error ? err.message : "Network error while signing in.";
      return { ok: false, error: msg };
    } finally {
      setBusyAction(null);
    }
  };

  return {
    session,
    view,
    dot,
    loading,
    error,
    busyAction,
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
    draftCriteria,
    setDraftCriterion,
    draftChannel,
    setDraftChannel,
    resetSettingsDraft,
    refreshSession,
    refreshStatus,
    triggerScan,
    updateMode,
    saveSettings,
    sendTestAlert,
    approveProposal,
    rejectProposal,
    unlockAction,
    dismissAlert,
    submitLogin,
  };
}
