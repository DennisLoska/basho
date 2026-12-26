import { createMemo, createSignal, Show, type JSX } from "solid-js";
import {
  Badge,
  Button,
  DataTable,
  EmptyState,
  IconShield,
  Select,
  type DataTableColumn,
  type SelectOption,
} from "@pelen/kit/ui";
import { REACHABILITY_LABELS, reachabilityVariant } from "../../lib/format";
import type { ExposureEntry, SecurityViewDto } from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityExposureTabProps {
  security: SecurityStore;
  view?: SecurityViewDto;
}

const REACHABILITY_OPTIONS: SelectOption[] = [
  { value: "all", label: "All reachability" },
  { value: "exposed_v4_v6", label: REACHABILITY_LABELS.exposed_v4_v6 },
  { value: "exposed_lan", label: REACHABILITY_LABELS.exposed_lan },
  { value: "tailnet", label: REACHABILITY_LABELS.tailnet },
  { value: "blocked_by_ufw", label: REACHABILITY_LABELS.blocked_by_ufw },
  { value: "local_only", label: REACHABILITY_LABELS.local_only },
  { value: "unknown", label: REACHABILITY_LABELS.unknown },
];

function firewallBadgeVariant(
  rule: ExposureEntry["firewallV4"],
): "warning" | "success" | "secondary" | "outline" {
  switch (rule) {
    case "allow":
      return "warning";
    case "deny":
      return "success";
    case "unknown":
      return "secondary";
    case "na":
      return "outline";
  }
}

function publicationBadgeVariant(
  pub: ExposureEntry["publication"],
): "warning" | "info" | "outline" | "secondary" {
  switch (pub) {
    case "funnel":
      return "warning";
    case "serve":
      return "info";
    case "none":
      return "outline";
    case "unknown":
      return "secondary";
  }
}

function formatSocketAddress(entry: ExposureEntry): string {
  const { address, port } = entry.listener;
  if (address.includes(":") && !address.startsWith("[")) {
    return `[${address}]:${port}`;
  }
  return `${address}:${port}`;
}

export function SecurityExposureTab(props: SecurityExposureTabProps): JSX.Element {
  const [reachabilityFilter, setReachabilityFilter] = createSignal<string>("all");

  const activeView = createMemo(() => props.view ?? props.security.view());
  const allEntries = createMemo(() => activeView()?.latestScan?.exposure ?? []);

  const filteredEntries = createMemo(() => {
    const filter = reachabilityFilter();
    const entries = allEntries();
    if (filter === "all") return entries;
    return entries.filter((entry) => entry.reachability === filter);
  });

  const columns: readonly DataTableColumn<ExposureEntry>[] = [
    {
      key: "socket",
      header: "Process / Socket",
      sortable: true,
      accessor: (entry) =>
        `${entry.listener.process ?? "unknown"} ${entry.listener.protocol} ${entry.listener.address}:${entry.listener.port} ${entry.listener.interfaceName ?? ""}`,
      cell: (entry) => (
        <div class="flex min-w-0 flex-col gap-0.5">
          <div class="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" class="font-mono text-[11px] uppercase">
              {entry.listener.protocol}
            </Badge>
            <code class="font-mono text-xs font-medium text-foreground tabular-nums">
              {formatSocketAddress(entry)}
            </code>
          </div>
          <div class="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
            <span>{entry.listener.process ?? "unknown process"}</span>
            <Show when={entry.listener.pid !== undefined}>
              <span class="font-mono tabular-nums">pid {entry.listener.pid}</span>
            </Show>
            <Show when={entry.listener.interfaceName}>
              {(iface) => <span class="font-mono">({iface()})</span>}
            </Show>
          </div>
        </div>
      ),
    },
    {
      key: "reachability",
      header: "Reachability",
      sortable: true,
      accessor: (entry) => entry.reachability,
      cell: (entry) => (
        <Badge variant={reachabilityVariant(entry.reachability)}>
          {REACHABILITY_LABELS[entry.reachability]}
        </Badge>
      ),
    },
    {
      key: "ufw",
      header: "UFW v4/v6",
      sortable: true,
      accessor: (entry) => `${entry.firewallV4}/${entry.firewallV6}`,
      cell: (entry) => (
        <div class="flex flex-wrap items-center gap-1.5">
          <Badge variant={firewallBadgeVariant(entry.firewallV4)} class="font-mono text-[11px]">
            v4: {entry.firewallV4}
          </Badge>
          <Badge variant={firewallBadgeVariant(entry.firewallV6)} class="font-mono text-[11px]">
            v6: {entry.firewallV6}
          </Badge>
        </div>
      ),
    },
    {
      key: "publication",
      header: "Tailscale",
      sortable: true,
      accessor: (entry) => entry.publication,
      cell: (entry) => (
        <Badge variant={publicationBadgeVariant(entry.publication)} class="font-mono text-[11px]">
          {entry.publication}
        </Badge>
      ),
    },
    {
      key: "expected",
      header: "Expected",
      sortable: true,
      accessor: (entry) => (entry.expected ? "expected" : "unexpected"),
      cell: (entry) => (
        <Badge variant={entry.expected ? "success" : "destructive"}>
          {entry.expected ? "Expected" : "Unexpected"}
        </Badge>
      ),
    },
  ];

  return (
    <DataTable
      rows={filteredEntries()}
      columns={columns}
      getRowId={(entry) => entry.id}
      searchable
      searchPlaceholder="Filter listeners by process, port, address, or interface..."
      responsive="stack"
      toolbar={
        <Select
          aria-label="Filter by reachability"
          size="sm"
          class="w-44"
          value={reachabilityFilter()}
          onChange={setReachabilityFilter}
          options={REACHABILITY_OPTIONS}
        />
      }
      emptyState={
        <EmptyState
          icon={<IconShield size={24} />}
          title="No matching listeners"
          description={
            allEntries().length === 0
              ? "No listening sockets have been captured in the latest scan yet."
              : "Adjust the reachability filter or search query to inspect other listeners."
          }
          action={
            <Show when={reachabilityFilter() !== "all"}>
              <Button size="sm" variant="outline" onClick={() => setReachabilityFilter("all")}>
                Clear filter
              </Button>
            </Show>
          }
        />
      }
    />
  );
}
