import { createMemo, createSignal, Show, type JSX } from "solid-js";
import {
  Badge,
  BarChart,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  DataTable,
  EmptyState,
  IconClock,
  ScrollArea,
  ScrollBar,
  Select,
  Switch,
  type BarChartItem,
  type BarChartSeries,
  type DataTableColumn,
  type SelectOption,
} from "@pelen/kit/ui";
import { formatUtcShort, severityBadgeVariant } from "../../lib/format";
import type { SecurityEvent, SecurityViewDto } from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityActivityTabProps {
  security: SecurityStore;
  view?: SecurityViewDto;
}

const CATEGORY_OPTIONS: SelectOption[] = [
  { value: "all", label: "All categories" },
  { value: "auth", label: "auth" },
  { value: "firewall", label: "firewall" },
  { value: "network", label: "network" },
  { value: "units", label: "units" },
  { value: "packages", label: "packages" },
];

const ACTIVITY_SERIES: readonly BarChartSeries[] = [
  { key: "signal", label: "Signal", color: "var(--chart-0)" },
  { key: "noise", label: "Noise", color: "var(--muted-foreground)" },
];

function formatHourBucketLabel(hourMs: number): string {
  if (!Number.isFinite(hourMs) || hourMs <= 0) return "--";
  const hh = String(new Date(hourMs).getUTCHours()).padStart(2, "0");
  return `${hh}Z`;
}

export function SecurityActivityTab(props: SecurityActivityTabProps): JSX.Element {
  const [categoryFilter, setCategoryFilter] = createSignal<string>("all");
  const [hideNoise, setHideNoise] = createSignal<boolean>(true);

  const activeView = createMemo(() => props.view ?? props.security.view());
  const hourly = createMemo(() => activeView()?.hourly ?? []);
  const allEvents = createMemo(() => activeView()?.events ?? []);

  const hourlyTotals = createMemo(() => {
    let signal = 0;
    let noise = 0;
    for (const bucket of hourly()) {
      signal += bucket.signal;
      noise += bucket.noise;
    }
    return { signal, noise };
  });

  const chartData = createMemo<BarChartItem[]>(() =>
    hourly().map((bucket) => ({
      id: String(bucket.hour),
      label: formatHourBucketLabel(bucket.hour),
      values: {
        signal: bucket.signal,
        noise: bucket.noise,
      },
    })),
  );

  const categoryEvents = createMemo(() => {
    const filter = categoryFilter();
    const list = allEvents();
    if (filter === "all") return list;
    return list.filter((ev) => ev.category === filter);
  });

  const hiddenNoiseCount = createMemo(() =>
    categoryEvents().filter((ev) => ev.isNoise).length,
  );

  const filteredEvents = createMemo(() => {
    const list = categoryEvents();
    return hideNoise() ? list.filter((ev) => !ev.isNoise) : list;
  });

  const columns: readonly DataTableColumn<SecurityEvent>[] = [
    {
      key: "lastAt",
      header: "Time",
      sortable: true,
      accessor: (ev) => ev.lastAt,
      cell: (ev) => (
        <span class="font-mono text-xs text-muted-foreground tabular-nums">
          {formatUtcShort(ev.lastAt)}
        </span>
      ),
    },
    {
      key: "severity",
      header: "Severity",
      sortable: true,
      accessor: (ev) => ev.severity,
      cell: (ev) => (
        <Badge variant={severityBadgeVariant(ev.severity)}>
          {ev.severity.toUpperCase()}
        </Badge>
      ),
    },
    {
      key: "category",
      header: "Category",
      sortable: true,
      accessor: (ev) => ev.category,
      cell: (ev) => (
        <Badge variant="outline" class="font-mono text-[11px]">
          {ev.category}
        </Badge>
      ),
    },
    {
      key: "rule",
      header: "Rule / Target",
      sortable: true,
      accessor: (ev) => `${ev.rule} ${ev.target}`,
      cell: (ev) => (
        <div class="flex min-w-0 flex-col gap-0.5">
          <code class="truncate font-mono text-xs font-medium text-foreground">
            {ev.rule}
          </code>
          <span class="truncate font-mono text-xs text-muted-foreground">
            {ev.target}
          </span>
        </div>
      ),
    },
    {
      key: "count",
      header: "Count",
      sortable: true,
      align: "right",
      accessor: (ev) => ev.count,
      cell: (ev) => (
        <span class="font-mono text-xs font-medium tabular-nums">x{ev.count}</span>
      ),
    },
    {
      key: "summary",
      header: "Summary",
      accessor: (ev) => ev.summary,
      cell: (ev) => (
        <div class="flex flex-wrap items-center gap-1.5">
          <span class="text-xs text-foreground">{ev.summary}</span>
          <Show when={ev.isNoise}>
            <Badge variant="secondary" class="font-mono text-[10px]">
              noise
            </Badge>
          </Show>
        </div>
      ),
    },
  ];

  const hasActiveFilters = () => categoryFilter() !== "all" || hideNoise();

  return (
    <div class="flex flex-col gap-6">
      <Card>
        <CardHeader class="pb-3">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle class="text-base">24h Activity</CardTitle>
              <CardDescription>
                Hourly UTC security signal vs. multicast/background noise buckets.
              </CardDescription>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <Badge variant="outline" class="font-mono tabular-nums">
                {hourlyTotals().signal} signal
              </Badge>
              <Badge variant="secondary" class="font-mono tabular-nums">
                {hourlyTotals().noise} noise
              </Badge>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Show
            when={chartData().length > 0}
            fallback={
              <EmptyState
                icon={<IconClock size={20} />}
                title="No hourly telemetry yet"
                description="Activity buckets populate as journal and socket events are ingested."
              />
            }
          >
            <ScrollArea
              orientation="horizontal"
              class="w-full"
              role="region"
              aria-label="24-hour security activity chart"
              tabIndex={0}
            >
              <div class="min-w-[640px]">
                <BarChart
                  orientation="vertical"
                  data={chartData()}
                  series={ACTIVITY_SERIES}
                  height={220}
                  ariaLabel="24-hour security signal and noise event counts"
                  class="border-0 bg-transparent p-0 shadow-none"
                />
              </div>
              <ScrollBar orientation="horizontal" />
            </ScrollArea>
          </Show>
        </CardContent>
      </Card>

      <DataTable
        rows={filteredEvents()}
        columns={columns}
        getRowId={(ev) => ev.id}
        searchable
        searchPlaceholder="Filter events by rule, target, or summary..."
        responsive="stack"
        toolbar={
          <div class="flex flex-wrap items-center gap-3">
            <Select
              aria-label="Filter by category"
              size="sm"
              class="w-40"
              value={categoryFilter()}
              onChange={setCategoryFilter}
              options={CATEGORY_OPTIONS}
            />
            <div class="flex items-center gap-2">
              <Switch
                id="activity-hide-noise"
                label="Hide Noise"
                checked={hideNoise()}
                onChange={setHideNoise}
              />
              <Show when={hideNoise() && hiddenNoiseCount() > 0}>
                <Badge variant="secondary" class="font-mono text-[11px] tabular-nums">
                  {hiddenNoiseCount()} hidden
                </Badge>
              </Show>
            </div>
          </div>
        }
        emptyState={
          <EmptyState
            icon={<IconClock size={24} />}
            title="No matching events"
            description={
              hideNoise() && hiddenNoiseCount() > 0
                ? `${hiddenNoiseCount()} noise events are hidden by the noise filter.`
                : "Adjust the category filter or search query to inspect other events."
            }
            action={
              <Show when={hasActiveFilters()}>
                <div class="flex flex-wrap items-center justify-center gap-2">
                  <Show when={categoryFilter() !== "all"}>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setCategoryFilter("all")}
                    >
                      All categories
                    </Button>
                  </Show>
                  <Show when={hideNoise() && hiddenNoiseCount() > 0}>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setHideNoise(false)}
                    >
                      Show noise ({hiddenNoiseCount()})
                    </Button>
                  </Show>
                </div>
              </Show>
            }
          />
        }
      />
    </div>
  );
}
