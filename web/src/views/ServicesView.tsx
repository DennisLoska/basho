import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
  EmptyState,
  Grid,
  HStack,
  IconChevronDown,
  IconChevronRight,
  IconExternalLink,
  IconRefresh,
  IconSearch,
  IconServer,
  Input,
  MetricCard,
  PageHeader,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  toast,
  VStack,
} from "@pelen/kit/ui";
import {
  formatLocalMetadata,
  isSafeHttpUrl,
  partitionServices,
  resolveDisplayUrl,
  resolveIpUrl,
  serviceUrlSourceLabel,
  systemdStateVariant,
} from "../lib/format";
import { fetchServices, restartService } from "../lib/security-api";
import type { ServiceEntryDto, ServicesTailscaleDto } from "../lib/types";
import type { SecurityStore } from "../stores/security";

export interface ServicesViewProps {
  security?: Pick<SecurityStore, "session" | "canMutate" | "csrfToken" | "refreshSession">;
  authorizedFetch?: typeof fetch;
}

interface CardFeedback {
  tone: "success" | "error";
  message: string;
}

interface PreparedService {
  key: string;
  id?: string;
  entry: ServiceEntryDto;
  displayUrl: string;
  safeUrl: boolean;
  ipUrl: string | null;
  localMeta: string;
  online: boolean;
}

function matchesSearch(item: PreparedService, rawQuery: string): boolean {
  const query = rawQuery.trim().toLowerCase();
  if (!query) return true;
  const hay = [
    item.entry.name,
    item.entry.description,
    item.entry.systemdUnit ?? "",
    item.displayUrl,
    item.ipUrl ?? "",
    item.localMeta,
    item.entry.port ? String(item.entry.port) : "",
    item.entry.category ?? "",
  ]
    .join(" ")
    .toLowerCase();
  return hay.includes(query);
}

function urlSourceBadgeVariant(
  source: ServiceEntryDto["urlSource"],
): "info" | "success" | "secondary" | "outline" {
  switch (source) {
    case "public":
      return "info";
    case "tailscale-serve":
      return "success";
    case "tailscale-direct":
      return "secondary";
    case "local":
    default:
      return "outline";
  }
}

export function ServicesView(props: ServicesViewProps = {}): JSX.Element {
  const [services, setServices] = createSignal<ServiceEntryDto[]>([]);
  const [demo, setDemo] = createSignal(false);
  const [tailscale, setTailscale] = createSignal<ServicesTailscaleDto | null>(null);
  const [loading, setLoading] = createSignal(true);
  const [refreshing, setRefreshing] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [searchQuery, setSearchQuery] = createSignal("");
  const [statusFilter, setStatusFilter] = createSignal<string>("all");
  const [stoppedOpen, setStoppedOpen] = createSignal(false);
  const [restartingIds, setRestartingIds] = createSignal<ReadonlySet<string>>(new Set());
  const [feedbackById, setFeedbackById] = createSignal<Record<string, CardFeedback>>({});

  let loadSeq = 0;
  let disposed = false;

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
      setTailscale(payload.tailscale ?? null);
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
  });

  const canMutate = () => {
    if (!props.security) return true;
    return props.security.canMutate();
  };

  const restartDisabledReason = (entry: ServiceEntryDto): string | undefined => {
    if (!entry.id) return "Service has no restart identifier.";
    if (!entry.restartable) {
      return entry.systemdUnit?.toLowerCase().startsWith("basho")
        ? "Restarting Basho itself is disabled."
        : "Unit is not currently loaded in systemd.";
    }
    if (!canMutate()) {
      const session = props.security?.session();
      if (session?.tokenConfigured && !session.authenticated) {
        return "Sign in under Security to restart services.";
      }
      return "Restart requires localhost, Tailscale, or an authenticated session.";
    }
    return undefined;
  };

  const handleRestart = async (entry: ServiceEntryDto) => {
    const id = entry.id;
    if (!id || !entry.systemdUnit || !entry.restartable) return;
    if (restartingIds().has(id)) return;

    setRestartingIds((prev) => {
      const next = new Set(prev);
      next.add(id);
      return next;
    });
    setFeedbackById((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });

    try {
      const fetchImpl = props.authorizedFetch ?? fetch;
      const result = await restartService(id, fetchImpl);
      if (disposed) return;

      if (result.ok && result.data?.ok) {
        const msg =
          result.data.message ?? `Restarted ${entry.name} (${entry.systemdUnit}).`;
        setFeedbackById((prev) => ({
          ...prev,
          [id]: { tone: "success", message: msg },
        }));
        toast({
          title: `Restarted ${entry.name}`,
          description: msg,
          variant: "success",
        });
        await load(true);
      } else {
        const errMsg =
          result.data?.error ?? `Restart failed (HTTP ${result.status}).`;
        setFeedbackById((prev) => ({
          ...prev,
          [id]: { tone: "error", message: errMsg },
        }));
        toast({
          title: `Restart failed for ${entry.name}`,
          description: errMsg,
          variant: "destructive",
        });
      }
    } catch (err) {
      if (disposed) return;
      const errMsg =
        err instanceof Error ? err.message : "Network error while restarting service.";
      setFeedbackById((prev) => ({
        ...prev,
        [id]: { tone: "error", message: errMsg },
      }));
      toast({
        title: `Restart failed for ${entry.name}`,
        description: errMsg,
        variant: "destructive",
      });
    } finally {
      if (!disposed) {
        setRestartingIds((prev) => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
      }
    }
  };

  const prepared = createMemo<PreparedService[]>(() => {
    const host = typeof window !== "undefined" ? window.location.hostname : "localhost";
    return services().map((entry, idx) => {
      const displayUrl = resolveDisplayUrl(entry, host);
      const safeUrl = isSafeHttpUrl(displayUrl);
      const ipUrl = resolveIpUrl(entry, host);
      return {
        key: entry.id ?? `${entry.url}#${idx}`,
        id: entry.id,
        entry,
        displayUrl,
        safeUrl,
        ipUrl,
        localMeta: formatLocalMetadata(entry),
        online: entry.online === true,
      };
    });
  });

  const partitioned = createMemo(() => {
    const { primary, stoppedOptional } = partitionServices(services());
    const byKey = new Map(prepared().map((p) => [p.entry, p]));
    return {
      primary: primary.map((e) => byKey.get(e)!).filter(Boolean),
      stoppedOptional: stoppedOptional.map((e) => byKey.get(e)!).filter(Boolean),
    };
  });

  const filterItem = (item: PreparedService): boolean => {
    const filter = statusFilter();
    if (filter === "online" && !item.online) return false;
    if (filter === "offline" && item.online) return false;
    return matchesSearch(item, searchQuery());
  };

  const filteredPrimary = createMemo(() => partitioned().primary.filter(filterItem));
  const filteredStopped = createMemo(() => partitioned().stoppedOptional.filter(filterItem));

  createEffect(() => {
    if (searchQuery().trim().length > 0 || statusFilter() === "offline") {
      setStoppedOpen(true);
    }
  });

  const counts = createMemo(() => {
    const all = prepared();
    const hosted = all.filter((item) => !item.entry.optional);
    const activeOptional = all.filter((item) => item.entry.optional && item.online);
    const online = all.filter((item) => item.online);
    const httpsCount = online.filter(
      (item) =>
        item.entry.urlSource === "public" || item.entry.urlSource === "tailscale-serve",
    ).length;
    const offlineHosted = hosted.filter((item) => !item.online);
    const failedUnits = all.filter((item) => item.entry.systemdState === "failed");
    const activeUnits = all.filter((item) => item.entry.systemdState === "active");
    return {
      hostedTotal: hosted.length,
      activeOptionalCount: activeOptional.length,
      onlineCount: online.length,
      httpsCount,
      offlineHostedCount: offlineHosted.length,
      failedUnitsCount: failedUnits.length,
      activeUnitsCount: activeUnits.length,
      stoppedOptionalCount: partitioned().stoppedOptional.length,
    };
  });

  const headerDescription = createMemo(() => {
    if (demo()) {
      return "Synthetic lab-node-01 services with simulated Tailscale HTTPS links and systemd restart controls.";
    }
    const host = tailscale()?.magicDnsHost;
    if (host) {
      return `Curated host services on ${host} with Tailscale HTTPS link resolution, local health probes, and systemd restart controls.`;
    }
    return "Curated host services with local health probes and systemd user service controls.";
  });

  const renderCard = (item: PreparedService, muted = false): JSX.Element => {
    const entry = item.entry;
    const isRestarting = () => Boolean(item.id && restartingIds().has(item.id));
    const feedback = () => (item.id ? feedbackById()[item.id] : undefined);
    const disabledReason = () => restartDisabledReason(entry);

    return (
      <Card
        class={
          muted
            ? "flex flex-col justify-between border-dashed opacity-85 transition-opacity hover:opacity-100"
            : "flex flex-col justify-between"
        }
      >
        <CardHeader class="gap-2 pb-3">
          <div class="flex items-start justify-between gap-2">
            <div class="flex min-w-0 items-center gap-2">
              <Show when={entry.icon}>
                <span class="shrink-0 text-base leading-none" aria-hidden="true">
                  {entry.icon}
                </span>
              </Show>
              <CardTitle class="truncate text-base">{entry.name}</CardTitle>
              <Show when={entry.category === "dev"}>
                <Badge variant="outline" class="shrink-0 text-[10px] uppercase">
                  Dev
                </Badge>
              </Show>
            </div>
            <div class="flex shrink-0 flex-wrap items-center justify-end gap-1.5">
              <Badge variant={item.online ? "success" : "destructive"}>
                {item.online ? "Online" : "Offline"}
              </Badge>
              <Show when={entry.systemdState}>
                {(state) => (
                  <Badge variant={systemdStateVariant(state())} class="font-mono text-[10px]">
                    {state()}
                  </Badge>
                )}
              </Show>
            </div>
          </div>
          <CardDescription class="line-clamp-2 text-xs">{entry.description}</CardDescription>
        </CardHeader>

        <CardContent class="flex flex-col gap-3 pt-0">
          <div class="flex flex-col gap-1.5 rounded-md border border-border/60 bg-muted/30 px-2.5 py-2">
            <div class="flex items-center justify-between gap-2">
              <Badge variant={urlSourceBadgeVariant(entry.urlSource)} class="text-[10px]">
                {serviceUrlSourceLabel(entry.urlSource)}
              </Badge>
              <span class="font-mono text-[11px] text-muted-foreground tabular-nums">
                {item.localMeta}
              </span>
            </div>
            <Show
              when={item.safeUrl}
              fallback={
                <span class="truncate font-mono text-xs text-muted-foreground">
                  Unsafe URL
                </span>
              }
            >
              <a
                href={item.displayUrl}
                target="_blank"
                rel="noopener noreferrer"
                class="inline-flex min-w-0 items-center gap-1 font-mono text-xs text-primary hover:underline"
              >
                <span class="truncate">{item.displayUrl}</span>
                <IconExternalLink size={12} class="shrink-0" />
              </a>
            </Show>
            <Show when={item.ipUrl && item.ipUrl !== item.displayUrl ? item.ipUrl : undefined}>
              {(ipUrl) => (
                <div class="flex min-w-0 items-center gap-1.5 border-t border-border/50 pt-1.5">
                  <Badge variant="outline" class="shrink-0 px-1.5 py-0 text-[10px]">
                    IP
                  </Badge>
                  <a
                    href={ipUrl()}
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex min-w-0 items-center gap-1 font-mono text-xs text-muted-foreground hover:text-primary hover:underline"
                  >
                    <span class="truncate">{ipUrl()}</span>
                    <IconExternalLink size={11} class="shrink-0" />
                  </a>
                </div>
              )}
            </Show>
          </div>

          <Show when={entry.systemdUnit}>
            {(unit) => (
              <div class="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span class="truncate font-mono text-[11px]">{unit()}</span>
                <Show when={entry.systemdSubState && entry.systemdSubState !== entry.systemdState}>
                  <span class="shrink-0 font-mono text-[10px] opacity-80">
                    ({entry.systemdSubState})
                  </span>
                </Show>
              </div>
            )}
          </Show>

          <Show when={feedback()}>
            {(fb) => (
              <p
                class={
                  fb().tone === "success"
                    ? "rounded-md bg-emerald-500/10 px-2 py-1 text-xs text-emerald-600 dark:text-emerald-400"
                    : "rounded-md bg-destructive/10 px-2 py-1 text-xs text-destructive"
                }
                role="status"
              >
                {fb().message}
              </p>
            )}
          </Show>
        </CardContent>

        <Show when={entry.systemdUnit}>
          <CardFooter class="flex items-center justify-end gap-2 pt-2">
            <Button
              variant="outline"
              size="sm"
              loading={isRestarting()}
              disabled={isRestarting() || Boolean(disabledReason())}
              title={disabledReason() ?? `Restart ${entry.systemdUnit}`}
              aria-label={`Restart ${entry.name}`}
              onClick={() => {
                void handleRestart(entry);
              }}
            >
              <Show when={!isRestarting()}>
                <IconRefresh size={13} />
              </Show>
              <span>{isRestarting() ? "Restarting..." : "Restart"}</span>
            </Button>
          </CardFooter>
        </Show>
      </Card>
    );
  };

  const renderRow = (item: PreparedService, muted = false): JSX.Element => {
    const entry = item.entry;
    const isRestarting = () => Boolean(item.id && restartingIds().has(item.id));
    const feedback = () => (item.id ? feedbackById()[item.id] : undefined);
    const disabledReason = () => restartDisabledReason(entry);

    return (
      <TableRow class={muted ? "opacity-80 transition-opacity hover:opacity-100" : undefined}>
        <TableCell class="max-w-[280px] align-middle">
          <div class="flex min-w-0 flex-col gap-0.5">
            <div class="flex min-w-0 items-center gap-2">
              <Show when={entry.icon}>
                <span class="shrink-0 text-base leading-none" aria-hidden="true">
                  {entry.icon}
                </span>
              </Show>
              <span class="truncate font-medium text-foreground">{entry.name}</span>
              <Show when={entry.category === "dev"}>
                <Badge variant="outline" class="shrink-0 text-[10px] uppercase">
                  Dev
                </Badge>
              </Show>
            </div>
            <span class="truncate text-xs text-muted-foreground" title={entry.description}>
              {entry.description}
            </span>
            <Show when={feedback()}>
              {(fb) => (
                <p
                  class={
                    fb().tone === "success"
                      ? "mt-1 rounded-md bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-600 dark:text-emerald-400"
                      : "mt-1 rounded-md bg-destructive/10 px-2 py-0.5 text-xs text-destructive"
                  }
                  role="status"
                >
                  {fb().message}
                </p>
              )}
            </Show>
          </div>
        </TableCell>

        <TableCell class="whitespace-nowrap align-middle">
          <div class="flex items-center gap-1.5">
            <Badge variant={item.online ? "success" : "destructive"}>
              {item.online ? "Online" : "Offline"}
            </Badge>
            <Show when={entry.systemdState}>
              {(state) => (
                <Badge variant={systemdStateVariant(state())} class="font-mono text-[10px]">
                  {state()}
                </Badge>
              )}
            </Show>
          </div>
        </TableCell>

        <TableCell class="max-w-[340px] align-middle">
          <div class="flex min-w-0 flex-col gap-1">
            <div class="flex min-w-0 items-center gap-1.5">
              <Badge variant={urlSourceBadgeVariant(entry.urlSource)} class="shrink-0 text-[10px]">
                {serviceUrlSourceLabel(entry.urlSource)}
              </Badge>
              <Show
                when={item.safeUrl}
                fallback={
                  <span class="truncate font-mono text-xs text-muted-foreground">
                    Unsafe URL
                  </span>
                }
              >
                <a
                  href={item.displayUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  class="inline-flex min-w-0 items-center gap-1 font-mono text-xs text-primary hover:underline"
                >
                  <span class="truncate">{item.displayUrl}</span>
                  <IconExternalLink size={12} class="shrink-0" />
                </a>
              </Show>
            </div>
            <Show when={item.ipUrl && item.ipUrl !== item.displayUrl ? item.ipUrl : undefined}>
              {(ipUrl) => (
                <div class="flex min-w-0 items-center gap-1.5">
                  <Badge variant="outline" class="shrink-0 px-1.5 py-0 text-[10px]">
                    IP
                  </Badge>
                  <a
                    href={ipUrl()}
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex min-w-0 items-center gap-1 font-mono text-xs text-muted-foreground hover:text-primary hover:underline"
                  >
                    <span class="truncate">{ipUrl()}</span>
                    <IconExternalLink size={11} class="shrink-0" />
                  </a>
                </div>
              )}
            </Show>
          </div>
        </TableCell>

        <TableCell class="whitespace-nowrap align-middle">
          <div class="flex flex-col gap-0.5">
            <Show
              when={entry.systemdUnit}
              fallback={<span class="font-mono text-xs text-muted-foreground">-</span>}
            >
              {(unit) => (
                <div class="flex items-center gap-1.5 font-mono text-xs text-foreground">
                  <span class="truncate">{unit()}</span>
                  <Show when={entry.systemdSubState && entry.systemdSubState !== entry.systemdState}>
                    <span class="text-[10px] text-muted-foreground">
                      ({entry.systemdSubState})
                    </span>
                  </Show>
                </div>
              )}
            </Show>
            <span class="font-mono text-[11px] text-muted-foreground tabular-nums">
              {item.localMeta}
            </span>
          </div>
        </TableCell>

        <TableCell class="whitespace-nowrap text-right align-middle">
          <Show when={entry.systemdUnit}>
            <Button
              variant="outline"
              size="sm"
              loading={isRestarting()}
              disabled={isRestarting() || Boolean(disabledReason())}
              title={disabledReason() ?? `Restart ${entry.systemdUnit}`}
              aria-label={`Restart ${entry.name}`}
              onClick={() => {
                void handleRestart(entry);
              }}
            >
              <Show when={!isRestarting()}>
                <IconRefresh size={13} />
              </Show>
              <span>{isRestarting() ? "Restarting..." : "Restart"}</span>
            </Button>
          </Show>
        </TableCell>
      </TableRow>
    );
  };

  const renderServiceCollection = (
    items: readonly PreparedService[],
    muted = false,
  ): JSX.Element => (
    <>
      <div
        class={
          muted
            ? "hidden overflow-hidden rounded-xl border border-dashed border-border/60 bg-card/60 lg:block"
            : "hidden overflow-hidden rounded-xl border border-border/60 bg-card lg:block"
        }
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Service</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Endpoints</TableHead>
              <TableHead>Unit / Local</TableHead>
              <TableHead class="text-right">Action</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            <For each={items}>{(item) => renderRow(item, muted)}</For>
          </TableBody>
        </Table>
      </div>

      <div class="lg:hidden">
        <Grid columns={{ base: 1, md: 2 }} gap="md">
          <For each={items}>{(item) => renderCard(item, muted)}</For>
        </Grid>
      </div>
    </>
  );

  return (
    <VStack gap="xl" class="mx-auto w-full max-w-7xl px-4 py-6 md:px-6">
      <PageHeader
        title="Services"
        description={headerDescription()}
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
            <span>Refresh</span>
          </Button>
        }
      />

      <Show when={error()}>
        {(msg) => (
          <Alert variant="destructive">
            <AlertTitle>Service status check failed</AlertTitle>
            <AlertDescription>{msg()}</AlertDescription>
          </Alert>
        )}
      </Show>

      <Grid columns={{ base: 1, sm: 3 }} gap="lg">
        <MetricCard
          label="Hosted Services"
          value={counts().hostedTotal}
          subtitle={
            counts().activeOptionalCount > 0
              ? `+${counts().activeOptionalCount} active dev / preview`
              : `${counts().stoppedOptionalCount} stopped dev tracked`
          }
        />
        <MetricCard
          label="Online"
          value={counts().onlineCount}
          deltaTone={counts().onlineCount > 0 ? "positive" : "neutral"}
          subtitle={
            counts().httpsCount > 0
              ? `${counts().httpsCount} via HTTPS (Public / Tailscale Serve)`
              : "Server-verified local probes"
          }
        />
        <MetricCard
          label={counts().failedUnitsCount > 0 ? "Offline / Failed" : "Offline Hosted"}
          value={counts().offlineHostedCount}
          tone={
            counts().offlineHostedCount > 0 || counts().failedUnitsCount > 0
              ? "warning"
              : "normal"
          }
          subtitle={
            counts().failedUnitsCount > 0
              ? `${counts().failedUnitsCount} failed systemd unit(s)`
              : `${counts().activeUnitsCount} active systemd units`
          }
        />
      </Grid>

      <HStack gap="md" class="flex-wrap items-center justify-between">
        <div class="relative min-w-[220px] flex-1 sm:max-w-sm">
          <IconSearch
            size={14}
            class="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            type="search"
            aria-label="Filter services"
            placeholder="Filter by name, unit, port, or URL..."
            class="pl-8"
            value={searchQuery()}
            onInput={(e) => setSearchQuery(e.currentTarget.value)}
          />
        </div>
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
          ]}
        />
      </HStack>

      <Show
        when={!loading()}
        fallback={
          <>
            <div
              class="hidden flex-col gap-3 rounded-xl border border-border/60 bg-card p-4 lg:flex"
              aria-busy="true"
            >
              <Skeleton class="h-10 rounded-md" />
              <Skeleton class="h-12 rounded-md" />
              <Skeleton class="h-12 rounded-md" />
              <Skeleton class="h-12 rounded-md" />
              <Skeleton class="h-12 rounded-md" />
            </div>
            <div class="lg:hidden" aria-busy="true">
              <Grid columns={{ base: 1, md: 2 }} gap="md">
                <Skeleton class="h-48 rounded-xl" />
                <Skeleton class="h-48 rounded-xl" />
                <Skeleton class="h-48 rounded-xl" />
                <Skeleton class="h-48 rounded-xl" />
              </Grid>
            </div>
          </>
        }
      >
        <Show
          when={filteredPrimary().length > 0 || filteredStopped().length > 0}
          fallback={
            <EmptyState
              icon={<IconServer size={24} />}
              title="No matching services"
              description="Adjust your search filter or refresh live service status."
              action={
                <HStack gap="sm" class="flex-wrap justify-center">
                  <Show when={statusFilter() !== "all" || searchQuery().trim().length > 0}>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setStatusFilter("all");
                        setSearchQuery("");
                      }}
                    >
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
                    <span>Refresh</span>
                  </Button>
                </HStack>
              }
            />
          }
        >
          <Show when={filteredPrimary().length > 0}>
            {renderServiceCollection(filteredPrimary(), false)}
          </Show>

          <Show when={filteredStopped().length > 0}>
            <Collapsible
              open={stoppedOpen()}
              onOpenChange={setStoppedOpen}
              class="rounded-xl border border-border/60 bg-muted/20 p-4"
            >
              <CollapsibleTrigger class="flex w-full items-center justify-between gap-2 text-left text-sm font-medium text-muted-foreground hover:text-foreground">
                <span class="inline-flex items-center gap-2">
                  <Show when={stoppedOpen()} fallback={<IconChevronRight size={15} />}>
                    <IconChevronDown size={15} />
                  </Show>
                  <span>Stopped Dev &amp; Preview Services</span>
                  <Badge variant="secondary" class="font-mono text-[10px]">
                    {filteredStopped().length}
                  </Badge>
                </span>
                <span class="text-xs font-normal">
                  {stoppedOpen() ? "Hide" : "Show"}
                </span>
              </CollapsibleTrigger>
              <CollapsibleContent class="pt-4">
                {renderServiceCollection(filteredStopped(), true)}
              </CollapsibleContent>
            </Collapsible>
          </Show>
        </Show>
      </Show>
    </VStack>
  );
}
