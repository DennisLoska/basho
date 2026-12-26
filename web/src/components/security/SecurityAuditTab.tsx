import { createEffect, createMemo, createSignal, For, Show, type JSX } from "solid-js";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  CodeBlock,
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  EmptyState,
  IconChevronDown,
  IconShield,
  SequenceCard,
  Separator,
  type SequenceSnapshot,
} from "@pelen/kit/ui";
import { checkStatusVariant, severityBadgeVariant } from "../../lib/format";
import type {
  Coverage,
  Evidence,
  PostureCheck,
  SecurityViewDto,
} from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityAuditTabProps {
  security: SecurityStore;
  view?: SecurityViewDto;
}

function coverageBadgeVariant(coverage: Coverage): "success" | "warning" | "secondary" {
  switch (coverage) {
    case "complete":
      return "success";
    case "partial":
      return "warning";
    case "unavailable":
      return "secondary";
  }
}

interface PostureCheckCardProps {
  check: PostureCheck;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onInspectEvidence: (evidenceId: string) => void;
}

function PostureCheckCard(props: PostureCheckCardProps): JSX.Element {
  const coverageEntries = createMemo(() => Object.entries(props.check.sourceCoverage));

  return (
    <Card>
      <Collapsible open={props.open} onOpenChange={props.onOpenChange}>
        <CollapsibleTrigger class="flex w-full cursor-pointer items-center justify-between gap-3 rounded-lg p-4 text-left transition-colors hover:bg-accent/40">
          <div class="flex min-w-0 flex-wrap items-center gap-2">
            <Badge variant={checkStatusVariant(props.check.status)} class="uppercase">
              {props.check.status}
            </Badge>
            <span class="truncate text-sm font-semibold text-foreground">
              {props.check.title}
            </span>
            <Badge variant="outline" class="font-mono text-[11px]">
              {props.check.category}
            </Badge>
          </div>
          <IconChevronDown
            size={16}
            class={
              props.open
                ? "shrink-0 rotate-180 text-muted-foreground transition-transform duration-150"
                : "shrink-0 text-muted-foreground transition-transform duration-150"
            }
          />
        </CollapsibleTrigger>

        <CollapsibleContent>
          <Separator decorative />
          <div class="flex flex-col gap-3 p-4 text-sm">
            <p class="text-foreground">{props.check.summary}</p>

            <Show when={props.check.remediation}>
              {(remediation) => (
                <div class="rounded-md border border-border bg-muted/30 p-3">
                  <div class="text-xs font-medium uppercase tracking-wide text-muted-foreground">
                    Remediation
                  </div>
                  <p class="mt-1 font-mono text-xs text-foreground">{remediation()}</p>
                </div>
              )}
            </Show>

            <Show when={coverageEntries().length > 0}>
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="text-xs font-medium text-muted-foreground">Coverage:</span>
                <For each={coverageEntries()}>
                  {([source, level]) => (
                    <Badge
                      variant={coverageBadgeVariant(level)}
                      class="font-mono text-[11px]"
                    >
                      {source}: {level}
                    </Badge>
                  )}
                </For>
              </div>
            </Show>

            <Show when={props.check.evidenceIds.length > 0}>
              <div class="flex flex-wrap items-center gap-1.5">
                <span class="text-xs font-medium text-muted-foreground">Evidence:</span>
                <For each={props.check.evidenceIds}>
                  {(evId) => (
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      touchTarget="compact"
                      class="h-6 px-2 font-mono text-[11px]"
                      onClick={() => props.onInspectEvidence(evId)}
                    >
                      {evId}
                    </Button>
                  )}
                </For>
              </div>
            </Show>
          </div>
        </CollapsibleContent>
      </Collapsible>
    </Card>
  );
}

export function SecurityAuditTab(props: SecurityAuditTabProps): JSX.Element {
  const [inspectedEvidenceId, setInspectedEvidenceId] = createSignal<string | null>(null);
  const [expanded, setExpanded] = createSignal<Set<string>>(new Set());
  const seenCheckIds = new Set<string>();

  const activeView = createMemo(() => props.view ?? props.security.view());
  const latestScan = createMemo(() => activeView()?.latestScan ?? null);

  createEffect(() => {
    const checks = latestScan()?.snapshot.checks ?? [];
    const toAutoExpand: string[] = [];
    for (const check of checks) {
      if (!seenCheckIds.has(check.id)) {
        seenCheckIds.add(check.id);
        if (check.status === "fail" || check.status === "warn") {
          toAutoExpand.push(check.id);
        }
      }
    }
    if (toAutoExpand.length > 0) {
      setExpanded((prev) => {
        const next = new Set(prev);
        for (const id of toAutoExpand) next.add(id);
        return next;
      });
    }
  });

  const setCheckOpen = (id: string, open: boolean): void => {
    setExpanded((prev) => {
      if (prev.has(id) === open) return prev;
      const next = new Set(prev);
      if (open) next.add(id);
      else next.delete(id);
      return next;
    });
  };

  const evidenceMap = createMemo(() => {
    const map = new Map<string, Evidence>();
    for (const ev of latestScan()?.snapshot.evidence ?? []) {
      map.set(ev.id, ev);
    }
    return map;
  });

  const inspectedEvidence = createMemo(() => {
    const id = inspectedEvidenceId();
    if (!id) return null;
    return evidenceMap().get(id) ?? null;
  });

  const trailSnapshot = createMemo<SequenceSnapshot | null>(() => {
    const view = activeView();
    const scan = latestScan();
    if (!view || !scan) return null;

    return {
      id: scan.id,
      title: "AI Investigation Trail",
      subtitle: scan.verdict
        ? `${scan.verdict.kind.toUpperCase()} (${Math.round(scan.verdict.confidence * 100)}% confidence) · ${scan.verdict.summary}`
        : `AI status: ${view.aiStatus}`,
      status:
        scan.verdict?.kind === "breach"
          ? "failed"
          : scan.verdict?.kind === "warn"
            ? "warning"
            : "ok",
      startedAt: scan.startedAt,
      endedAt: scan.finishedAt,
      durationMs: Math.max(0, scan.finishedAt - scan.startedAt),
      steps: scan.trail.steps.map((step, idx) => ({
        id: `${scan.id}-step-${idx}`,
        label: step.tool,
        detail: step.reason,
        tone:
          step.outcome === "ok"
            ? "ok"
            : step.outcome === "rejected"
              ? "warning"
              : "skipped",
        metrics:
          step.evidenceIds.length > 0
            ? [{ label: "evidence", value: String(step.evidenceIds.length) }]
            : undefined,
      })),
    };
  });

  return (
    <Show
      when={latestScan()}
      fallback={
        <EmptyState
          icon={<IconShield size={24} />}
          title="No posture audit available"
          description="Trigger a security scan to populate posture checks, findings, and the AI investigation trail."
        />
      }
    >
      {(scan) => (
        <div class="flex flex-col gap-6">
          <section class="flex flex-col gap-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h3 class="text-sm font-semibold tracking-tight text-foreground">
                Posture Checklist
              </h3>
              <Badge variant="outline" class="font-mono tabular-nums">
                {scan().snapshot.checks.length} checks
              </Badge>
            </div>

            <Show
              when={scan().snapshot.checks.length > 0}
              fallback={
                <EmptyState
                  icon={<IconShield size={20} />}
                  title="No checks recorded"
                  description="No posture criteria were evaluated in the latest scan."
                />
              }
            >
              <div class="grid grid-cols-1 gap-3">
                <For each={scan().snapshot.checks}>
                  {(check) => (
                    <PostureCheckCard
                      check={check}
                      open={expanded().has(check.id)}
                      onOpenChange={(open) => setCheckOpen(check.id, open)}
                      onInspectEvidence={setInspectedEvidenceId}
                    />
                  )}
                </For>
              </div>
            </Show>
          </section>

          <section class="flex flex-col gap-3">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h3 class="text-sm font-semibold tracking-tight text-foreground">
                Findings
              </h3>
              <Badge variant="outline" class="font-mono tabular-nums">
                {scan().findings.length} findings
              </Badge>
            </div>

            <Show
              when={scan().findings.length > 0}
              fallback={
                <EmptyState
                  icon={<IconShield size={20} />}
                  title="No findings reported"
                  description="No deterministic or AI security findings were raised in the latest scan."
                />
              }
            >
              <div class="grid grid-cols-1 gap-3">
                <For each={scan().findings}>
                  {(finding) => (
                    <Card>
                      <CardHeader class="pb-2">
                        <div class="flex flex-wrap items-center justify-between gap-2">
                          <div class="flex flex-wrap items-center gap-2">
                            <Badge variant={severityBadgeVariant(finding.severity)}>
                              {finding.severity.toUpperCase()}
                            </Badge>
                            <Badge variant={finding.source === "ai" ? "info" : "outline"}>
                              {finding.source === "ai" ? "AI Analyst" : "Deterministic"}
                            </Badge>
                          </div>
                          <CardDescription class="font-mono text-xs">
                            {finding.id}
                          </CardDescription>
                        </div>
                        <CardTitle class="pt-1 text-sm font-medium leading-snug">
                          {finding.summary}
                        </CardTitle>
                      </CardHeader>

                      <Show when={finding.evidenceIds.length > 0}>
                        <CardContent class="pt-0">
                          <div class="flex flex-wrap items-center gap-1.5">
                            <span class="text-xs font-medium text-muted-foreground">
                              Evidence:
                            </span>
                            <For each={finding.evidenceIds}>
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
                        </CardContent>
                      </Show>
                    </Card>
                  )}
                </For>
              </div>
            </Show>
          </section>

          <section class="flex flex-col gap-3">
            <h3 class="text-sm font-semibold tracking-tight text-foreground">
              Investigation Trail
            </h3>
            <Show when={trailSnapshot()}>
              {(snapshot) => <SequenceCard snapshot={snapshot()} orientation="vertical" />}
            </Show>
          </section>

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
                  Structured facts captured in the latest security posture snapshot.
                </DialogDescription>
              </DialogHeader>
              <div class="mt-3">
                <Show
                  when={inspectedEvidence()}
                  fallback={
                    <p class="rounded-md border border-border bg-muted/30 p-3 text-sm text-muted-foreground">
                      This evidence ID is not present in the latest scan snapshot.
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
