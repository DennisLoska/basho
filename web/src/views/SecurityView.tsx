import { createEffect, createMemo, createSignal, Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  IconMessage,
  IconRefresh,
  IconSliders,
  MetricCard,
  PageHeader,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@pelen/kit/ui";
import { SecurityActivityTab } from "../components/security/SecurityActivityTab";
import { SecurityAlertsBanner } from "../components/security/SecurityAlertsBanner";
import { SecurityAuditTab } from "../components/security/SecurityAuditTab";
import { SecurityContainmentTab } from "../components/security/SecurityContainmentTab";
import { SecurityControlsBar } from "../components/security/SecurityControlsBar";
import { SecurityExposureTab } from "../components/security/SecurityExposureTab";
import {
  derivePostureSummary,
  deriveUpdatesSummary,
  formatUtcShort,
  isLanBoundExposure,
} from "../lib/format";
import { navigate } from "../lib/router";
import type { SecurityStore } from "../stores/security";

export interface SecurityViewProps {
  security: SecurityStore;
  onOpenAuditorChat?: () => void;
  onOpenSecuritySettings?: () => void;
}

type SecurityTabId = "containment" | "exposure" | "audit" | "activity";

function isActiveActionState(state: string): boolean {
  return state === "active" || state === "pending" || state === "rolling_back";
}

export function SecurityView(props: SecurityViewProps): JSX.Element {
  const [activeTab, setActiveTab] = createSignal<SecurityTabId>("exposure");
  const [tabInitialized, setTabInitialized] = createSignal(false);

  const view = () => props.security.view();
  const isDemo = () => props.security.session()?.demo === true;

  const pendingProposalsCount = createMemo(
    () => (view()?.proposals ?? []).filter((p) => p.status === "pending").length,
  );

  const activeActionsCount = createMemo(
    () => (view()?.actions ?? []).filter((a) => isActiveActionState(a.state)).length,
  );

  const containmentCount = createMemo(
    () => pendingProposalsCount() + activeActionsCount(),
  );

  // Initialize the default tab once on first view load so user selection survives SSE refreshes.
  createEffect(() => {
    const v = view();
    if (!v || tabInitialized()) return;
    setActiveTab(containmentCount() > 0 ? "containment" : "exposure");
    setTabInitialized(true);
  });

  const exposure = createMemo(() => view()?.latestScan?.exposure ?? []);

  const ufwOpenCount = createMemo(
    () =>
      exposure().filter(
        (entry) =>
          entry.reachability === "exposed_lan" || entry.reachability === "exposed_v4_v6",
      ).length,
  );

  const lanBoundCount = createMemo(
    () => exposure().filter((entry) => isLanBoundExposure(entry)).length,
  );

  const signalEventsCount = createMemo(() =>
    (view()?.hourly ?? []).reduce((acc, b) => acc + b.signal, 0),
  );

  const findingsCount = createMemo(() => view()?.latestScan?.findings.length ?? 0);

  const posture = createMemo(() => {
    const v = view();
    return v
      ? derivePostureSummary(v)
      : { label: "PENDING", tone: "normal" as const, subtext: "Awaiting first scan" };
  });

  const updates = createMemo(() => {
    const v = view();
    return v
      ? deriveUpdatesSummary(v)
      : {
          value: "Unknown",
          tone: "normal" as const,
          kernelPending: false,
          kernelLabel: "No data",
        };
  });

  const alertsTone = createMemo<"normal" | "warning" | "critical">(() => {
    const alerts = view()?.alerts ?? [];
    if (alerts.some((a) => a.severity === "breach" || a.severity === "critical")) {
      return "critical";
    }
    if (alerts.length > 0 || pendingProposalsCount() > 0) {
      return "warning";
    }
    return "normal";
  });

  const liveAnnouncement = createMemo(() => {
    const v = view();
    if (!v) return "";
    if (v.scanRunning) return `Security scan running on ${v.hostLabel}.`;
    return `Security posture ${posture().label}: ${v.alerts.length} active alerts, ${pendingProposalsCount()} pending proposals.`;
  });

  const handleJumpToProposal = (proposalId: string): void => {
    setActiveTab("containment");
    if (typeof document !== "undefined") {
      const scrollToTarget = () => {
        document
          .getElementById(`proposal-${proposalId}`)
          ?.scrollIntoView({ behavior: "smooth", block: "center" });
      };
      if (typeof requestAnimationFrame === "function") {
        requestAnimationFrame(scrollToTarget);
      } else {
        setTimeout(scrollToTarget, 0);
      }
    }
  };

  return (
    <div class="mx-auto flex w-full max-w-7xl flex-col gap-6 px-4 py-6 sm:px-6">
      <div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {liveAnnouncement()}
      </div>

      <PageHeader
        title="Security"
        description={
          <span class="inline-flex flex-wrap items-center gap-2">
            <span>Host posture audit, socket exposure, and bounded containment controls.</span>
            <Show when={view()}>
              {(v) => (
                <>
                  <Badge variant="outline" class="font-mono">
                    {v().hostLabel}
                  </Badge>
                  <Badge variant="secondary" class="font-mono tabular-nums">
                    Last scan:{" "}
                    {v().latestScan ? formatUtcShort(v().latestScan!.finishedAt) : "none"}
                  </Badge>
                </>
              )}
            </Show>
            <Show when={isDemo()}>
              <Badge variant="info">Demo mode</Badge>
            </Show>
          </span>
        }
        actions={
          <div class="flex flex-wrap items-center gap-2">
            <Show when={props.onOpenAuditorChat}>
              <Button
                variant="outline"
                size="sm"
                onClick={() => props.onOpenAuditorChat?.()}
              >
                <IconMessage size={14} />
                <span>Ask Auditor</span>
              </Button>
            </Show>
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                props.onOpenSecuritySettings
                  ? props.onOpenSecuritySettings()
                  : navigate("/settings")
              }
            >
              <IconSliders size={14} />
              <span>Security Settings</span>
            </Button>
          </div>
        }
      />

      <Show when={props.security.loading() && !view()}>
        <div class="flex flex-col gap-6" aria-busy="true">
          <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Skeleton class="h-28 w-full rounded-xl" />
            <Skeleton class="h-28 w-full rounded-xl" />
            <Skeleton class="h-28 w-full rounded-xl" />
            <Skeleton class="h-28 w-full rounded-xl" />
          </div>
          <Skeleton class="h-40 w-full rounded-xl" />
          <Skeleton class="h-64 w-full rounded-xl" />
        </div>
      </Show>

      <Show when={!props.security.loading() && !view() && props.security.error()}>
        {(msg) => (
          <Alert variant="destructive" class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex flex-col gap-1">
              <AlertTitle>Unable to load security status</AlertTitle>
              <AlertDescription>{msg()}</AlertDescription>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void props.security.retry()}
            >
              <IconRefresh size={14} />
              <span>Retry</span>
            </Button>
          </Alert>
        )}
      </Show>

      <Show when={view()}>
        {(activeView) => (
          <>
            <SecurityAlertsBanner
              security={props.security}
              view={activeView()}
              onJumpToProposal={handleJumpToProposal}
            />

            <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <MetricCard
                label="Posture"
                value={posture().label}
                tone={posture().tone}
                subtitle={posture().subtext}
              />
              <MetricCard
                label="Exposure"
                value={`${ufwOpenCount()} UFW-open`}
                tone={ufwOpenCount() > 0 ? "warning" : "normal"}
                subtitle={`${lanBoundCount()} LAN-bound · ${exposure().length} listeners`}
              />
              <MetricCard
                label="Updates"
                value={updates().value}
                delta={updates().kernelLabel}
                deltaTone={updates().kernelPending ? "negative" : "positive"}
                tone={updates().tone}
              />
              <MetricCard
                label="Alerts 24h"
                value={`${activeView().alerts.length} active`}
                tone={alertsTone()}
                subtitle={`${signalEventsCount()} signal events · ${pendingProposalsCount()} pending proposals`}
                trend={activeView().hourly.map((h) => h.signal)}
              />
            </div>

            <SecurityControlsBar security={props.security} view={activeView()} />

            <Tabs
              value={activeTab()}
              onChange={(val) => setActiveTab(val as SecurityTabId)}
              class="gap-4"
            >
              <TabsList class="grid w-full grid-cols-2 gap-1 sm:inline-flex sm:w-fit">
                <TabsTrigger value="containment" class="justify-center gap-1.5 px-2.5 sm:gap-2 sm:px-3">
                  <span>Containment</span>
                  <Show when={containmentCount() > 0}>
                    <Badge
                      variant={activeActionsCount() > 0 ? "destructive" : "warning"}
                      class="px-1.5 py-0 font-mono text-[10px] tabular-nums"
                    >
                      {containmentCount()}
                    </Badge>
                  </Show>
                </TabsTrigger>
                <TabsTrigger value="exposure" class="justify-center gap-1.5 px-2.5 sm:gap-2 sm:px-3">
                  <span>Exposure</span>
                  <Badge variant="secondary" class="px-1.5 py-0 font-mono text-[10px] tabular-nums">
                    {exposure().length}
                  </Badge>
                </TabsTrigger>
                <TabsTrigger value="audit" class="justify-center gap-1.5 px-2.5 sm:gap-2 sm:px-3">
                  <span>Posture &amp; AI Trail</span>
                  <Show when={findingsCount() > 0}>
                    <Badge
                      variant="secondary"
                      class="px-1.5 py-0 font-mono text-[10px] tabular-nums"
                    >
                      {findingsCount()}
                    </Badge>
                  </Show>
                </TabsTrigger>
                <TabsTrigger value="activity" class="justify-center gap-1.5 px-2.5 sm:gap-2 sm:px-3">
                  <span>24h Activity</span>
                  <Badge variant="secondary" class="px-1.5 py-0 font-mono text-[10px] tabular-nums">
                    {signalEventsCount()}
                  </Badge>
                </TabsTrigger>
              </TabsList>

              <TabsContent value="containment">
                <SecurityContainmentTab security={props.security} view={activeView()} />
              </TabsContent>
              <TabsContent value="exposure">
                <SecurityExposureTab security={props.security} view={activeView()} />
              </TabsContent>
              <TabsContent value="audit">
                <SecurityAuditTab security={props.security} view={activeView()} />
              </TabsContent>
              <TabsContent value="activity">
                <SecurityActivityTab security={props.security} view={activeView()} />
              </TabsContent>
            </Tabs>
          </>
        )}
      </Show>
    </div>
  );
}
