import { createEffect, createMemo, createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  DataTable,
  EmptyState,
  Grid,
  IconExternalLink,
  IconRefresh,
  IconServer,
  MetricCard,
  PageHeader,
  Select,
  VStack,
  type DataTableColumn,
} from "@pelen/kit/ui";
import { classifyServiceProbeStatus, isSafeHttpUrl, rewriteServiceUrl } from "../lib/format";
import { fetchServices } from "../lib/security-api";
import type { ServiceEntryDto } from "../lib/types";

type ProbeStatus = "checking" | "online" | "offline" | "demo";

interface ServiceRow {
  id: string;
  name: string;
  description: string;
  rawUrl: string;
  resolvedUrl: string;
  safeUrl: boolean;
  port: string;
  status: ProbeStatus;
}

const PROBE_TIMEOUT_MS = 2_500;

function extractPort(url: string): string {
  if (!isSafeHttpUrl(url)) return "-";
  try {
    const parsed = new URL(url);
    if (parsed.port) return parsed.port;
    return parsed.protocol === "https:" ? "443" : "80";
  } catch {
    return "-";
  }
}

function extractHost(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

function isSameOriginAsPage(url: string): boolean {
  if (typeof window === "undefined") return false;
  try {
    return new URL(url).origin === window.location.origin;
  } catch {
    return false;
  }
}

export function ServicesView(): JSX.Element {
  const [services, setServices] = createSignal<ServiceEntryDto[]>([]);
  const [demo, setDemo] = createSignal(false);
  const [loading, setLoading] = createSignal(true);
  const [refreshing, setRefreshing] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [statusMap, setStatusMap] = createSignal<Record<string, ProbeStatus>>({});
  const [statusFilter, setStatusFilter] = createSignal<string>("all");

  let probeController: AbortController | null = null;
  let loadSeq = 0;
  let disposed = false;

  const runProbes = (list: ServiceEntryDto[]) => {
    probeController?.abort();
    const controller = new AbortController();
    probeController = controller;

    const initial: Record<string, ProbeStatus> = {};
    const host = typeof window !== "undefined" ? window.location.hostname : "localhost";
    const isDemo = demo() === true;

    for (const svc of list) {
      const targetUrl = rewriteServiceUrl(svc.url, host);
      if (!isSafeHttpUrl(targetUrl)) {
        initial[svc.url] = "offline";
        continue;
      }
      const targetHost = extractHost(targetUrl);
      initial[svc.url] = classifyServiceProbeStatus(
        targetHost,
        isDemo,
        isSameOriginAsPage(targetUrl),
      );
    }
    setStatusMap(initial);

    for (const svc of list) {
      if (initial[svc.url] !== "checking") continue;
      const targetUrl = rewriteServiceUrl(svc.url, host);
      if (!isSafeHttpUrl(targetUrl)) continue;
      void (async () => {
        const itemAc = new AbortController();
        const timer = setTimeout(() => itemAc.abort(), PROBE_TIMEOUT_MS);
        const onParentAbort = () => itemAc.abort();
        controller.signal.addEventListener("abort", onParentAbort, { once: true });
        try {
          await fetch(targetUrl, { mode: "no-cors", signal: itemAc.signal });
          if (!controller.signal.aborted) {
            setStatusMap((prev) => ({ ...prev, [svc.url]: "online" }));
          }
        } catch {
          if (!controller.signal.aborted) {
            setStatusMap((prev) => ({ ...prev, [svc.url]: "offline" }));
          }
        } finally {
          clearTimeout(timer);
          controller.signal.removeEventListener("abort", onParentAbort);
        }
      })();
    }
  };

  const load = async (forceRefresh: boolean) => {
    const seq = ++loadSeq;
    if (forceRefresh) setRefreshing(true);
    else setLoading(true);
    setError(null);
    try {
      const payload = await fetchServices(forceRefresh);
      if (disposed || seq !== loadSeq) return;
      setServices(payload.services);
      setDemo(payload.demo);
      runProbes(payload.services);
    } catch (err) {
      if (disposed || seq !== loadSeq) return;
      setError(err instanceof Error ? err.message : "Unable to load services.");
    } finally {
      if (!disposed && seq === loadSeq) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  };

  onMount(() => {
    void load(false);
  });

  onCleanup(() => {
    disposed = true;
    probeController?.abort();
  });

  const rows = createMemo<ServiceRow[]>(() => {
    const host = typeof window !== "undefined" ? window.location.hostname : "localhost";
    const statuses = statusMap();
    return services().map((svc) => {
      const resolvedUrl = rewriteServiceUrl(svc.url, host);
      const safeUrl = isSafeHttpUrl(resolvedUrl);
      return {
        id: svc.url,
        name: svc.name,
        description: svc.description,
        rawUrl: svc.url,
        resolvedUrl,
        safeUrl,
        port: safeUrl ? extractPort(resolvedUrl) : "-",
        status: safeUrl ? (statuses[svc.url] ?? "checking") : "offline",
      };
    });
  });

  const filteredRows = createMemo(() => {
    const filter = statusFilter();
    if (filter === "all") return rows();
    return rows().filter((r) => r.status === filter);
  });

  const counts = createMemo(() => {
    const all = rows();
    return {
      total: all.length,
      online: all.filter((r) => r.status === "online").length,
      offline: all.filter((r) => r.status === "offline").length,
      checking: all.filter((r) => r.status === "checking").length,
      demoCount: all.filter((r) => r.status === "demo").length,
    };
  });

  const columns: DataTableColumn<ServiceRow>[] = [
    {
      key: "name",
      header: "Service",
      sortable: true,
      accessor: (r) => `${r.name} ${r.description}`,
      cell: (r) => (
        <div class="flex min-w-0 flex-col">
          <span class="truncate font-medium text-foreground">{r.name}</span>
          <span class="truncate text-xs text-muted-foreground">{r.description}</span>
        </div>
      ),
    },
    {
      key: "port",
      header: "Port",
      sortable: true,
      align: "right",
      accessor: (r) => Number(r.port) || 0,
      cell: (r) => <span class="font-mono text-xs tabular-nums">:{r.port}</span>,
    },
    {
      key: "status",
      header: "Status",
      sortable: true,
      accessor: (r) => r.status,
      cell: (r) => (
        <Badge
          variant={
            r.status === "online"
              ? "success"
              : r.status === "offline"
                ? "destructive"
                : r.status === "demo"
                  ? "info"
                  : "secondary"
          }
        >
          {r.status === "online"
            ? "Online"
            : r.status === "offline"
              ? "Offline"
              : r.status === "demo"
                ? "Demo"
                : "Checking"}
        </Badge>
      ),
    },
    {
      key: "resolvedUrl",
      header: "Endpoint",
      accessor: (r) => r.resolvedUrl,
      cell: (r) => (
        <Show
          when={r.safeUrl}
          fallback={
            <span class="inline-flex items-center gap-1.5 font-mono text-xs text-muted-foreground">
              <Badge variant="warning">Unsafe URL</Badge>
              <span class="max-w-[200px] truncate">{r.resolvedUrl}</span>
            </span>
          }
        >
          <a
            href={r.resolvedUrl}
            target="_blank"
            rel="noopener noreferrer"
            class="inline-flex items-center gap-1 font-mono text-xs text-primary hover:underline"
          >
            <span class="max-w-[240px] truncate">{r.resolvedUrl}</span>
            <IconExternalLink size={12} />
          </a>
        </Show>
      ),
    },
  ];

  createEffect(() => {
    if (!demo() && statusFilter() === "demo") {
      setStatusFilter("all");
    }
  });

  return (
    <VStack gap="xl" class="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
      <PageHeader
        title="Services"
        description="Localhost port discovery (excluding :22) merged with config/services.json and LAN hostname rewrite."
        actions={
          <Button
            variant="outline"
            size="sm"
            loading={refreshing()}
            onClick={() => {
              void load(true);
            }}
          >
            <Show when={!refreshing()}>
              <IconRefresh size={14} />
            </Show>
            <span>Rescan</span>
          </Button>
        }
      />

      <Show when={error()}>
        {(msg) => (
          <Alert variant="destructive">
            <AlertTitle>Service discovery failed</AlertTitle>
            <AlertDescription>{msg()}</AlertDescription>
          </Alert>
        )}
      </Show>

      <Grid columns={{ base: 1, sm: 3 }} gap="lg">
        <MetricCard
          label="Total"
          value={counts().total}
          subtitle={demo() ? "Synthetic lab-node-01 fixtures" : "Static + TCP scan"}
        />
        <MetricCard
          label="Online"
          value={counts().online}
          deltaTone={counts().online > 0 ? "positive" : "neutral"}
          subtitle={
            counts().demoCount > 0
              ? `${counts().demoCount} simulated demo`
              : "Live reachability probes"
          }
        />
        <MetricCard
          label={counts().checking > 0 ? "Offline / Checking" : "Offline"}
          value={counts().offline + counts().checking}
          tone={counts().offline > 0 ? "warning" : "normal"}
          subtitle={
            counts().checking > 0
              ? `${counts().offline} offline, ${counts().checking} checking`
              : "Unreachable from this browser"
          }
        />
      </Grid>

      <DataTable
        rows={filteredRows()}
        columns={columns}
        getRowId={(row) => row.id}
        searchable
        searchPlaceholder="Filter services by name, port, or URL..."
        responsive="stack"
        loading={loading()}
        toolbar={
          <Select
            aria-label="Filter by status"
            size="sm"
            class="w-36"
            value={statusFilter()}
            onChange={setStatusFilter}
            options={[
              { value: "all", label: "All statuses" },
              { value: "online", label: "Online" },
              { value: "offline", label: "Offline" },
              ...(demo() ? [{ value: "demo", label: "Demo" }] : []),
            ]}
          />
        }
        emptyState={
          <EmptyState
            icon={<IconServer size={24} />}
            title="No matching services"
            description="Adjust your search query or trigger a fresh port scan."
            action={
              <div class="flex flex-wrap items-center justify-center gap-2">
                <Show when={statusFilter() !== "all"}>
                  <Button size="sm" variant="outline" onClick={() => setStatusFilter("all")}>
                    Clear filters
                  </Button>
                </Show>
                <Button
                  size="sm"
                  variant="outline"
                  loading={refreshing()}
                  onClick={() => {
                    void load(true);
                  }}
                >
                  <Show when={!refreshing()}>
                    <IconRefresh size={14} />
                  </Show>
                  <span>Rescan</span>
                </Button>
              </div>
            }
          />
        }
      />
    </VStack>
  );
}
