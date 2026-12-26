import { createMemo, createSignal, For, Show, type JSX } from "solid-js";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  CodeBlock,
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
  DataTable,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Divider,
  EmptyState,
  IconCheck,
  IconChevronDown,
  IconClock,
  IconShield,
  IconX,
  type DataTableColumn,
} from "@pelen/kit/ui";
import {
  actionStateVariant,
  formatDurationMs,
  formatTarget,
  formatUtcShort,
} from "../../lib/format";
import type {
  Evidence,
  LockdownAction,
  LockdownProposal,
  SecurityViewDto,
} from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityContainmentTabProps {
  security: SecurityStore;
  view?: SecurityViewDto;
}

interface AuditHistoryRow {
  id: string;
  at: number;
  kind: "Proposal" | "Action";
  target: string;
  stateLabel: string;
  stateVariant: "destructive" | "warning" | "info" | "success" | "secondary" | "outline";
  detail: string;
}

function proposalStatusVariant(
  status: LockdownProposal["status"],
): "warning" | "info" | "secondary" | "outline" {
  switch (status) {
    case "pending":
      return "warning";
    case "claimed":
      return "info";
    case "rejected":
      return "secondary";
    case "expired":
      return "outline";
  }
}

function isActiveActionState(state: LockdownAction["state"]): boolean {
  return state === "active" || state === "pending" || state === "rolling_back";
}

export function SecurityContainmentTab(props: SecurityContainmentTabProps): JSX.Element {
  const [confirmProposal, setConfirmProposal] = createSignal<LockdownProposal | null>(null);
  const [inspectedEvidenceId, setInspectedEvidenceId] = createSignal<string | null>(null);
  const [historyOpen, setHistoryOpen] = createSignal(false);

  const activeView = createMemo(() => props.view ?? props.security.view());
  const canMutate = () => props.security.canMutate();

  const pendingProposals = createMemo(() =>
    (activeView()?.proposals ?? []).filter((p) => p.status === "pending"),
  );

  const activeActions = createMemo(() =>
    (activeView()?.actions ?? []).filter((a) => isActiveActionState(a.state)),
  );

  const evidenceMap = createMemo(() => {
    const map = new Map<string, Evidence>();
    for (const ev of activeView()?.latestScan?.snapshot.evidence ?? []) {
      map.set(ev.id, ev);
    }
    return map;
  });

  const inspectedEvidence = createMemo(() => {
    const id = inspectedEvidenceId();
    if (!id) return null;
    return evidenceMap().get(id) ?? null;
  });

  const auditHistoryRows = createMemo<AuditHistoryRow[]>(() => {
    const v = activeView();
    if (!v) return [];

    const rows: AuditHistoryRow[] = [];

    for (const p of v.proposals) {
      if (p.status === "pending") continue;
      rows.push({
        id: `proposal:${p.id}`,
        at: p.createdAt,
        kind: "Proposal",
        target: formatTarget(p.target),
        stateLabel: p.status,
        stateVariant: proposalStatusVariant(p.status),
        detail: `rev ${p.revision} · ${p.rollbackDescription}`,
      });
    }

    for (const a of v.actions) {
      if (isActiveActionState(a.state)) continue;
      rows.push({
        id: `action:${a.id}`,
        at: a.updatedAt,
        kind: "Action",
        target: formatTarget(a.target),
        stateLabel: a.state,
        stateVariant: actionStateVariant(a.state),
        detail: a.rollbackHandle ? `handle ${a.rollbackHandle}` : `proposal ${a.proposalId}`,
      });
    }

    rows.sort((a, b) => b.at - a.at);
    return rows;
  });

  const historyColumns: readonly DataTableColumn<AuditHistoryRow>[] = [
    {
      key: "at",
      header: "Time (UTC)",
      sortable: true,
      accessor: (row) => row.at,
      cell: (row) => (
        <span class="font-mono text-xs text-muted-foreground tabular-nums">
          {formatUtcShort(row.at)}
        </span>
      ),
    },
    {
      key: "kind",
      header: "Type",
      sortable: true,
      cell: (row) => <Badge variant="outline">{row.kind}</Badge>,
    },
    {
      key: "target",
      header: "Target",
      sortable: true,
      cell: (row) => <span class="font-mono text-xs">{row.target}</span>,
    },
    {
      key: "stateLabel",
      header: "State",
      sortable: true,
      cell: (row) => <Badge variant={row.stateVariant}>{row.stateLabel}</Badge>,
    },
    {
      key: "detail",
      header: "Detail",
      cell: (row) => <span class="text-xs text-muted-foreground">{row.detail}</span>,
    },
  ];

  const handleConfirmApprove = async (): Promise<void> => {
    const target = confirmProposal();
    if (!target) return;
    await props.security.approveProposal(target.id, target.revision);
    setConfirmProposal(null);
  };

  return (
    <Show when={activeView()}>
      {(view) => (
        <div class="flex flex-col gap-6">
          <Show
            when={pendingProposals().length > 0 || activeActions().length > 0}
            fallback={
              <EmptyState
                icon={<IconShield size={24} />}
                title="No active containment actions"
                description="No pending containment proposals or active leases on this host."
              />
            }
          >
            <Show when={pendingProposals().length > 0}>
              <section class="flex flex-col gap-3">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <h3 class="text-sm font-semibold tracking-tight text-foreground">
                    Pending Containment Proposals
                  </h3>
                  <Badge variant="warning" class="font-mono tabular-nums">
                    {pendingProposals().length} pending
                  </Badge>
                </div>

                <div class="grid grid-cols-1 gap-4">
                  <For each={pendingProposals()}>
                    {(proposal) => {
                      const approveBusy = () =>
                        props.security.isActionBusy(`approve:${proposal.id}`);
                      const rejectBusy = () =>
                        props.security.isActionBusy(`reject:${proposal.id}`);
                      const anyBusy = () => approveBusy() || rejectBusy();

                      return (
                        <Card
                          id={`proposal-${proposal.id}`}
                          class="border-warning/50 scroll-mt-24"
                        >
                          <CardHeader class="pb-3">
                            <div class="flex flex-wrap items-start justify-between gap-2">
                              <div class="flex flex-col gap-1">
                                <CardTitle class="font-mono text-base">
                                  {formatTarget(proposal.target)}
                                </CardTitle>
                                <CardDescription>
                                  Created {formatUtcShort(proposal.createdAt)} · scan{" "}
                                  <span class="font-mono">{proposal.scanId}</span>
                                </CardDescription>
                              </div>
                              <div class="flex flex-wrap items-center gap-1.5">
                                <Badge variant="outline" class="font-mono">
                                  rev {proposal.revision}
                                </Badge>
                                <Badge variant="secondary" class="font-mono tabular-nums">
                                  {proposal.leaseSeconds}s lease
                                </Badge>
                                <Badge variant="warning" class="font-mono tabular-nums">
                                  <IconClock size={12} />
                                  <span>
                                    {formatDurationMs(
                                      proposal.expiresAt - props.security.serverNowMs(),
                                    )}
                                  </span>
                                </Badge>
                              </div>
                            </div>
                          </CardHeader>

                          <CardContent class="flex flex-col gap-3">
                            <div class="rounded-md border border-border bg-muted/30 p-3 text-sm">
                              <div class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                                Rollback Plan
                              </div>
                              <p class="mt-1 text-foreground">{proposal.rollbackDescription}</p>
                            </div>

                            <Show when={proposal.evidenceIds.length > 0}>
                              <div class="flex flex-wrap items-center gap-1.5">
                                <span class="text-xs font-medium text-muted-foreground">
                                  Cited evidence:
                                </span>
                                <For each={proposal.evidenceIds}>
                                  {(evId) => (
                                    <Button
                                      type="button"
                                      variant="outline"
                                      size="sm"
                                      touchTarget="compact"
                                      class="h-6 px-2 font-mono text-[11px]"
                                      onClick={() => setInspectedEvidenceId(evId)}
                                    >
                                      {evId}
                                    </Button>
                                  )}
                                </For>
                              </div>
                            </Show>
                          </CardContent>

                          <CardFooter class="flex flex-wrap items-center justify-end gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={!canMutate() || anyBusy()}
                              loading={rejectBusy()}
                              onClick={() =>
                                void props.security.rejectProposal(
                                  proposal.id,
                                  proposal.revision,
                                )
                              }
                            >
                              <Show when={!rejectBusy()}>
                                <IconX size={14} />
                              </Show>
                              <span>Reject</span>
                            </Button>
                            <Button
                              variant="destructive"
                              size="sm"
                              disabled={!canMutate() || anyBusy()}
                              loading={approveBusy()}
                              onClick={() => setConfirmProposal(proposal)}
                            >
                              <Show when={!approveBusy()}>
                                <IconCheck size={14} />
                              </Show>
                              <span>Approve Containment</span>
                            </Button>
                          </CardFooter>
                        </Card>
                      );
                    }}
                  </For>
                </div>
              </section>
            </Show>

            <Show when={activeActions().length > 0}>
              <section class="flex flex-col gap-3">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <h3 class="text-sm font-semibold tracking-tight text-foreground">
                    Active Containment Leases
                  </h3>
                  <Badge variant="destructive" class="font-mono tabular-nums">
                    {activeActions().length} active
                  </Badge>
                </div>

                <div class="grid grid-cols-1 gap-4">
                  <For each={activeActions()}>
                    {(action) => {
                      const unlockBusy = () =>
                        props.security.isActionBusy(`unlock:${action.id}`);

                      return (
                        <Card class="border-destructive/50">
                          <CardHeader class="pb-3">
                            <div class="flex flex-wrap items-start justify-between gap-2">
                              <div class="flex flex-col gap-1">
                                <CardTitle class="font-mono text-base">
                                  {formatTarget(action.target)}
                                </CardTitle>
                                <CardDescription>
                                  Started {formatUtcShort(action.createdAt)} · updated{" "}
                                  {formatUtcShort(action.updatedAt)}
                                </CardDescription>
                              </div>
                              <div class="flex flex-wrap items-center gap-1.5">
                                <Badge variant={actionStateVariant(action.state)}>
                                  {action.state}
                                </Badge>
                                <Badge variant="outline" class="font-mono tabular-nums">
                                  <IconClock size={12} />
                                  <span>
                                    {formatDurationMs(
                                      action.expiresAt - props.security.serverNowMs(),
                                    )}
                                  </span>
                                </Badge>
                              </div>
                            </div>
                          </CardHeader>

                          <CardContent class="flex flex-wrap items-center justify-between gap-3">
                            <div class="flex flex-col gap-0.5 text-xs">
                              <span class="text-muted-foreground">Rollback handle</span>
                              <code class="font-mono text-foreground">
                                {action.rollbackHandle ?? "pending-handle"}
                              </code>
                            </div>

                            <Button
                              variant="outline"
                              size="sm"
                              disabled={!canMutate() || action.state === "rolling_back"}
                              loading={unlockBusy()}
                              onClick={() => void props.security.unlockAction(action.id)}
                            >
                              <Show when={!unlockBusy()}>
                                <IconX size={14} />
                              </Show>
                              <span>Unlock / Rollback</span>
                            </Button>
                          </CardContent>
                        </Card>
                      );
                    }}
                  </For>
                </div>
              </section>
            </Show>
          </Show>

          <Card>
            <Collapsible open={historyOpen()} onOpenChange={setHistoryOpen}>
              <CollapsibleTrigger class="flex w-full cursor-pointer items-center justify-between gap-4 rounded-lg p-5 text-left transition-colors hover:bg-accent/40">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="text-sm font-semibold text-foreground">
                    Recent Containment Audit History
                  </span>
                  <Badge variant="secondary" class="font-mono tabular-nums">
                    {auditHistoryRows().length}
                  </Badge>
                </div>
                <IconChevronDown
                  size={16}
                  class={
                    historyOpen()
                      ? "shrink-0 rotate-180 text-muted-foreground transition-transform duration-150"
                      : "shrink-0 text-muted-foreground transition-transform duration-150"
                  }
                />
              </CollapsibleTrigger>
              <CollapsibleContent>
                <Divider decorative />
                <div class="p-5">
                  <DataTable
                    rows={auditHistoryRows()}
                    columns={historyColumns}
                    getRowId={(row) => row.id}
                    density="compact"
                    responsive="stack"
                    emptyState={
                      <p class="py-4 text-center text-sm text-muted-foreground">
                        No settled proposals or rolled-back actions recorded yet.
                      </p>
                    }
                  />
                </div>
              </CollapsibleContent>
            </Collapsible>
          </Card>

          <Dialog
            open={confirmProposal() !== null}
            onOpenChange={(open) => {
              if (!open) setConfirmProposal(null);
            }}
          >
            <DialogContent>
              <Show when={confirmProposal()}>
                {(proposal) => (
                  <>
                    <DialogHeader>
                      <DialogTitle>Confirm Containment Execution</DialogTitle>
                      <DialogDescription>
                        Review the target, preconditions, and rollback plan before approving this
                        bounded containment lease.
                      </DialogDescription>
                    </DialogHeader>

                    <div class="mt-4 flex flex-col gap-3 text-sm">
                      <div class="rounded-md border border-border bg-muted/30 p-3">
                        <div class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Target
                        </div>
                        <div class="mt-1 flex flex-wrap items-center gap-2">
                          <code class="font-mono text-xs text-foreground">
                            {formatTarget(proposal().target)}
                          </code>
                          <Badge variant="outline" class="font-mono">
                            rev {proposal().revision}
                          </Badge>
                          <Badge variant="secondary" class="font-mono tabular-nums">
                            {proposal().leaseSeconds}s lease
                          </Badge>
                        </div>
                      </div>

                      <div class="rounded-md border border-border bg-muted/30 p-3">
                        <div class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Preconditions
                        </div>
                        <ul class="mt-1.5 flex list-disc flex-col gap-1 pl-4 text-xs text-muted-foreground">
                          <li>
                            Proposal revision <span class="font-mono text-foreground">{proposal().revision}</span>{" "}
                            must match server state (stale approvals return HTTP 409).
                          </li>
                          <li>
                            Privileged helper status:{" "}
                            <span class="font-medium text-foreground">
                              {view().helperReady ? "ready" : "offline (simulated/dry-run or rejected)"}
                            </span>
                            .
                          </li>
                          <li>
                            Interfaces <span class="font-mono text-foreground">lo</span> and{" "}
                            <span class="font-mono text-foreground">tailscale0</span> remain
                            protected and excluded from containment.
                          </li>
                          <li>
                            Proposal expires in{" "}
                            <span class="font-mono text-foreground tabular-nums">
                              {formatDurationMs(
                                proposal().expiresAt - props.security.serverNowMs(),
                              )}
                            </span>
                            .
                          </li>
                        </ul>
                      </div>

                      <div class="rounded-md border border-border bg-muted/30 p-3">
                        <div class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                          Rollback Plan
                        </div>
                        <p class="mt-1 text-xs text-foreground">
                          {proposal().rollbackDescription}
                        </p>
                      </div>
                    </div>

                    <DialogFooter>
                      <Button variant="outline" onClick={() => setConfirmProposal(null)}>
                        Cancel
                      </Button>
                      <Button
                        variant="destructive"
                        loading={props.security.isActionBusy(`approve:${proposal().id}`)}
                        onClick={() => void handleConfirmApprove()}
                      >
                        <Show when={!props.security.isActionBusy(`approve:${proposal().id}`)}>
                          <IconCheck size={14} />
                        </Show>
                        <span>Approve Containment</span>
                      </Button>
                    </DialogFooter>
                  </>
                )}
              </Show>
            </DialogContent>
          </Dialog>

          <Dialog
            open={inspectedEvidenceId() !== null}
            onOpenChange={(open) => {
              if (!open) setInspectedEvidenceId(null);
            }}
          >
            <DialogContent>
              <DialogHeader>
                <DialogTitle class="font-mono text-base">
                  Evidence {inspectedEvidenceId()}
                </DialogTitle>
                <DialogDescription>
                  Raw structured facts captured in the latest security posture snapshot.
                </DialogDescription>
              </DialogHeader>
              <div class="mt-3">
                <Show
                  when={inspectedEvidence()}
                  fallback={
                    <p class="rounded-md border border-border bg-muted/30 p-3 text-sm text-muted-foreground">
                      This evidence ID is not present in the latest scan snapshot (it may belong
                      to an earlier scan).
                    </p>
                  }
                >
                  {(ev) => (
                    <CodeBlock
                      language="json"
                      filename={`${ev().id}.json`}
                      maxHeight={320}
                      code={JSON.stringify(ev(), null, 2)}
                    />
                  )}
                </Show>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setInspectedEvidenceId(null)}>
                  Close
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </div>
      )}
    </Show>
  );
}
