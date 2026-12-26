import { createMemo, For, Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  IconAlert,
  IconArrowRight,
  IconInfo,
  IconShield,
  IconX,
} from "@pelen/kit/ui";
import {
  formatDurationMs,
  formatTarget,
  formatUtcShort,
  severityBadgeVariant,
} from "../../lib/format";
import type { LockdownProposal, SecurityAlert, SecurityViewDto } from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityAlertsBannerProps {
  security: SecurityStore;
  view?: SecurityViewDto;
  onJumpToProposal?: (proposalId: string) => void;
}

function isUrgentSeverity(severity: SecurityAlert["severity"]): boolean {
  return severity === "breach" || severity === "critical";
}

export function SecurityAlertsBanner(props: SecurityAlertsBannerProps): JSX.Element {
  const activeView = createMemo(() => props.view ?? props.security.view());

  const urgentAlerts = createMemo(() =>
    (activeView()?.alerts ?? []).filter((a) => isUrgentSeverity(a.severity)),
  );

  const secondaryAlerts = createMemo(() =>
    (activeView()?.alerts ?? []).filter((a) => !isUrgentSeverity(a.severity)),
  );

  const linkedProposalIds = createMemo(() => {
    const ids = new Set<string>();
    for (const alert of activeView()?.alerts ?? []) {
      if (alert.proposalId) ids.add(alert.proposalId);
    }
    return ids;
  });

  const pendingProposalsById = createMemo(() => {
    const map = new Map<string, LockdownProposal>();
    for (const proposal of activeView()?.proposals ?? []) {
      if (proposal.status === "pending") {
        map.set(proposal.id, proposal);
      }
    }
    return map;
  });

  const unlinkedPendingProposals = createMemo(() =>
    (activeView()?.proposals ?? []).filter(
      (p) => p.status === "pending" && !linkedProposalIds().has(p.id),
    ),
  );

  const hasUrgentBanner = createMemo(
    () => urgentAlerts().length > 0 || unlinkedPendingProposals().length > 0,
  );

  const jumpToProposal = (proposalId: string): void => {
    props.onJumpToProposal?.(proposalId);
    if (typeof document !== "undefined") {
      queueMicrotask(() => {
        document
          .getElementById(`proposal-${proposalId}`)
          ?.scrollIntoView({ behavior: "smooth", block: "center" });
      });
    }
  };

  return (
    <div class="flex flex-col gap-3">
      <Show when={!props.security.canMutate()}>
        <Alert variant="info">
          <IconInfo size={16} />
          <AlertTitle>Read-only session</AlertTitle>
          <AlertDescription>
            Security controls are locked to read-only mode. Mutating actions require an authorized
            operator session or loopback access.
          </AlertDescription>
        </Alert>
      </Show>

      <Show when={hasUrgentBanner()}>
        <div class="flex flex-col gap-2 sm:sticky sm:top-2 sm:z-20">
          <For each={urgentAlerts()}>
            {(alert) => {
              const linkedProposal = () =>
                alert.proposalId ? pendingProposalsById().get(alert.proposalId) : undefined;
              const isDismissing = () => props.security.isActionBusy(`dismiss:${alert.id}`);

              return (
                <Alert variant="destructive" class="shadow-md">
                  <IconAlert size={16} />
                  <AlertTitle class="flex flex-wrap items-center justify-between gap-2">
                    <span class="inline-flex flex-wrap items-center gap-2">
                      <Badge variant={severityBadgeVariant(alert.severity)}>
                        {alert.severity.toUpperCase()}
                      </Badge>
                      <span>Security alert</span>
                    </span>
                    <span class="font-mono text-xs font-normal text-muted-foreground tabular-nums">
                      {formatUtcShort(alert.createdAt)}
                    </span>
                  </AlertTitle>
                  <AlertDescription class="mt-1 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-foreground">{alert.summary}</p>
                    <div class="flex shrink-0 flex-wrap items-center gap-2">
                      <Show when={linkedProposal()}>
                        {(proposal) => (
                          <Button
                            size="sm"
                            variant="destructive"
                            onClick={() => jumpToProposal(proposal().id)}
                          >
                            <span>Review Proposal</span>
                            <IconArrowRight size={14} />
                          </Button>
                        )}
                      </Show>
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={!props.security.canMutate()}
                        loading={isDismissing()}
                        onClick={() => void props.security.dismissAlert(alert.id)}
                      >
                        <Show when={!isDismissing()}>
                          <IconX size={14} />
                        </Show>
                        <span>Dismiss</span>
                      </Button>
                    </div>
                  </AlertDescription>
                </Alert>
              );
            }}
          </For>

          <For each={unlinkedPendingProposals()}>
            {(proposal) => (
              <Alert variant="warning" class="shadow-md">
                <IconShield size={16} />
                <AlertTitle class="flex flex-wrap items-center justify-between gap-2">
                  <span class="inline-flex flex-wrap items-center gap-2">
                    <Badge variant="warning">APPROVAL REQUIRED</Badge>
                    <span class="font-mono text-xs">{formatTarget(proposal.target)}</span>
                    <Badge variant="outline" class="font-mono text-[11px]">
                      rev {proposal.revision}
                    </Badge>
                  </span>
                  <span class="font-mono text-xs font-normal text-muted-foreground tabular-nums">
                    expires in {formatDurationMs(proposal.expiresAt - props.security.serverNowMs())}
                  </span>
                </AlertTitle>
                <AlertDescription class="mt-1 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                  <p class="text-foreground">{proposal.rollbackDescription}</p>
                  <Button
                    size="sm"
                    variant="outline"
                    class="shrink-0"
                    onClick={() => jumpToProposal(proposal.id)}
                  >
                    <span>Jump to Proposal</span>
                    <IconArrowRight size={14} />
                  </Button>
                </AlertDescription>
              </Alert>
            )}
          </For>
        </div>
      </Show>

      <Show when={secondaryAlerts().length > 0}>
        <div class="flex flex-col gap-2">
          <For each={secondaryAlerts()}>
            {(alert) => {
              const linkedProposal = () =>
                alert.proposalId ? pendingProposalsById().get(alert.proposalId) : undefined;
              const isDismissing = () => props.security.isActionBusy(`dismiss:${alert.id}`);
              return (
                <Alert variant={alert.severity === "warning" ? "warning" : "info"}>
                  <Show when={alert.severity === "warning"} fallback={<IconInfo size={16} />}>
                    <IconAlert size={16} />
                  </Show>
                  <AlertTitle class="flex flex-wrap items-center justify-between gap-2">
                    <span class="inline-flex flex-wrap items-center gap-2">
                      <Badge variant={severityBadgeVariant(alert.severity)}>
                        {alert.severity.toUpperCase()}
                      </Badge>
                      <span>Notice</span>
                    </span>
                    <span class="font-mono text-xs font-normal text-muted-foreground tabular-nums">
                      {formatUtcShort(alert.createdAt)}
                    </span>
                  </AlertTitle>
                  <AlertDescription class="mt-1 flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                    <p class="text-foreground">{alert.summary}</p>
                    <div class="flex shrink-0 flex-wrap items-center gap-2">
                      <Show when={linkedProposal()}>
                        {(proposal) => (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => jumpToProposal(proposal().id)}
                          >
                            <span>Jump to Proposal</span>
                            <IconArrowRight size={14} />
                          </Button>
                        )}
                      </Show>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={!props.security.canMutate()}
                        loading={isDismissing()}
                        onClick={() => void props.security.dismissAlert(alert.id)}
                      >
                        <Show when={!isDismissing()}>
                          <IconX size={14} />
                        </Show>
                        <span>Dismiss</span>
                      </Button>
                    </div>
                  </AlertDescription>
                </Alert>
              );
            }}
          </For>
        </div>
      </Show>
    </div>
  );
}
