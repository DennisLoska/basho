import {
  createEffect,
  createMemo,
  createSignal,
  Match,
  Show,
  Switch,
  type JSX,
} from "solid-js";
import type {
  AiCatalogModel,
  AiModelOverride,
  AiProviderModelSource,
  AiSettingsSnapshot,
} from "@pelen/kit/chat";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  cn,
  createAiSettings,
  FallbackLadderEditor,
  formatCooldownTime,
  IconAlert,
  IconRefresh,
  ModelManager,
  ModelPicker,
  ProviderStatusList,
  Skeleton,
  type AiModelsController,
} from "@pelen/kit/ui";

type SelectableModel = AiCatalogModel & { source?: AiProviderModelSource };

function routeKey({ provider, model }: AiModelOverride): string {
  return `${provider}\0${model}`;
}

function mergeSelectableModels(
  snapshot: AiSettingsSnapshot,
  models: AiModelsController | undefined,
): SelectableModel[] {
  if (models === undefined) return snapshot.catalog;
  const disabled = new Set(snapshot.modelSettings?.disabled.map(routeKey));
  const rows = new Map<string, SelectableModel>();
  for (const row of snapshot.catalog) rows.set(routeKey(row), row);
  for (const { id } of snapshot.providers) {
    for (const option of models.entry(id).result?.models ?? []) {
      const key = routeKey(option);
      const known = rows.get(key);
      rows.set(key, known === undefined ? option : { ...known, source: option.source });
    }
  }
  return [...rows].filter(([key]) => !disabled.has(key)).map(([, row]) => row);
}

function keepOrder<T extends AiModelOverride>(
  previous: readonly string[],
  rows: readonly T[],
): T[] {
  const rank = new Map(previous.map((key, index) => [key, index]));
  return rows
    .map((row, index) => ({ row, order: rank.get(routeKey(row)) ?? previous.length + index }))
    .sort((a, b) => a.order - b.order)
    .map(({ row }) => row);
}

function ladderSummary(snapshot: AiSettingsSnapshot): string {
  const routes = snapshot.ladderRoutes;
  if (
    routes !== undefined &&
    routes.length > 0 &&
    new Set(routes.map((route) => route.provider)).size < routes.length
  ) {
    return routes.map((route) => `${route.provider}/${route.model}`).join(" → ");
  }
  return snapshot.ladder.join(" → ");
}

export interface AiSettingsSectionProps {
  apiBase?: string;
  fetch?: typeof fetch;
  onSaveOverride?: (override: AiModelOverride) => void | Promise<void>;
  onResetOverride?: () => void | Promise<void>;
  onRefresh?: () => void | Promise<void>;
  class?: string;
}

export function AiSettingsSection(props: AiSettingsSectionProps): JSX.Element {
  const [errorKind, setErrorKind] = createSignal<"load" | "mutate">("load");
  const ctrl = createAiSettings({
    apiBase: props.apiBase ?? "/api",
    ...(props.fetch ? { fetch: props.fetch } : {}),
  });
  void ctrl.refresh();

  const activeModels = (): AiModelsController | undefined =>
    ctrl.snapshot()?.modelSettings !== undefined ? ctrl.models : undefined;

  createEffect(() => {
    activeModels()?.ensure(ctrl.snapshot()?.providers.map((provider) => provider.id) ?? []);
  });

  const pickerCatalog = createMemo<SelectableModel[]>((previous) => {
    const snapshot = ctrl.snapshot();
    if (snapshot === undefined) return [];
    return keepOrder(
      previous.map(routeKey),
      mergeSelectableModels(snapshot, activeModels()),
    );
  }, []);

  const discovering = () =>
    ctrl.snapshot()?.providers.some((provider) => activeModels()?.entry(provider.id).loading) ??
    false;

  const handleRefresh = async (): Promise<void> => {
    setErrorKind("load");
    await ctrl.refresh();
    if (!ctrl.error()) {
      await props.onRefresh?.();
    }
  };

  const handleSave = async (override: AiModelOverride): Promise<void> => {
    setErrorKind("mutate");
    await ctrl.save(override);
    if (!ctrl.error()) {
      await props.onSaveOverride?.(override);
    }
  };

  const handleReset = async (): Promise<void> => {
    setErrorKind("mutate");
    await ctrl.reset();
    if (!ctrl.error()) {
      await props.onResetOverride?.();
    }
  };

  return (
    <div class={cn("grid gap-6", props.class)}>
      <Switch>
        <Match when={ctrl.snapshot()}>
          {(snap) => {
            const effectiveStatus = (): AiSettingsSnapshot["effectiveStatus"] =>
              snap().effectiveStatus ??
              (snap().effective
                ? snap().providers.find((provider) => provider.id === snap().effective?.provider)
                : undefined);

            const isEffectiveUnavailable = (): boolean => {
              if (snap().effective === null) {
                return true;
              }
              const provider = effectiveStatus();
              return provider !== undefined && provider.state !== "ready";
            };

            return (
              <>
                <Show when={ctrl.error()}>
                  <Show
                    when={errorKind() === "load"}
                    fallback={
                      <Alert variant="destructive">
                        <IconAlert size={16} />
                        <AlertTitle>Could not update AI settings.</AlertTitle>
                        <AlertDescription>Please try again.</AlertDescription>
                      </Alert>
                    }
                  >
                    <Alert variant="destructive">
                      <IconAlert size={16} />
                      <AlertTitle>Could not load AI settings.</AlertTitle>
                      <AlertDescription class="flex flex-wrap items-center justify-between gap-3">
                        <span>Check your connection and try again.</span>
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => void handleRefresh()}
                        >
                          Try again
                        </Button>
                      </AlertDescription>
                    </Alert>
                  </Show>
                </Show>

                <Card>
                  <CardHeader>
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <CardTitle>Active AI Model</CardTitle>
                      <Badge variant={snap().source === "override" ? "default" : "secondary"}>
                        {snap().source === "override" ? "Model Override" : "Deployment Defaults"}
                      </Badge>
                    </div>
                    <CardDescription>
                      Effective provider and model currently serving AI requests.
                    </CardDescription>
                  </CardHeader>
                  <CardContent class="flex flex-col gap-3">
                    <div class="font-mono text-sm text-foreground">
                      {snap().effective !== null
                        ? `${snap().effective!.provider} / ${snap().effective!.model}`
                        : "No active model"}
                    </div>

                    <Show when={snap().ladder.length > 0 || (snap().ladderRoutes?.length ?? 0) > 0}>
                      <div class="text-xs text-muted-foreground">
                        <span class="font-medium text-foreground">Fallback ladder: </span>
                        <span>{ladderSummary(snap())}</span>
                      </div>
                    </Show>

                    <Show when={isEffectiveUnavailable()}>
                      <Alert variant="destructive" class="border-warning/50 text-warning">
                        <IconAlert size={16} />
                        <AlertTitle>Active model unavailable</AlertTitle>
                        <AlertDescription>
                          <Show
                            when={snap().effective !== null || effectiveStatus() !== undefined}
                            fallback="No active model is configured and the effective route is currently unavailable."
                          >
                            The active model is currently unavailable
                            <Show when={effectiveStatus()?.cooldownUntil}>
                              {(until) => (
                                <>
                                  {" until "}
                                  <time datetime={until()}>{formatCooldownTime(until())}</time>
                                </>
                              )}
                            </Show>
                            .
                          </Show>
                        </AlertDescription>
                      </Alert>
                    </Show>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle>
                      {snap().ladderSettings === undefined ? "Choose a model" : "Model override"}
                    </CardTitle>
                    <CardDescription>
                      Select a curated quick pick or search the allowed model catalog.
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <ModelPicker
                      catalog={pickerCatalog()}
                      quickPicks={snap().quickPicks}
                      current={snap().override}
                      source={snap().source}
                      saving={ctrl.saving()}
                      discovering={discovering()}
                      onSave={handleSave}
                      onReset={handleReset}
                    />
                  </CardContent>
                </Card>

                <Show when={snap().ladderSettings}>
                  {(state) => (
                    <FallbackLadderEditor
                      state={state()}
                      routes={snap().ladderRoutes}
                      providers={snap().providers}
                      activeOverride={snap().override}
                      client={ctrl.ladder}
                      models={activeModels()}
                      disabled={snap().modelSettings?.disabled}
                      onSaved={ctrl.applySnapshot}
                      onReload={ctrl.refresh}
                    />
                  )}
                </Show>

                <Show when={activeModels()}>
                  {(models) => (
                    <Show when={snap().modelSettings}>
                      {(modelSettings) => (
                        <ModelManager
                          providers={snap().providers}
                          catalog={snap().catalog}
                          modelSettings={modelSettings()}
                          models={models()}
                        />
                      )}
                    </Show>
                  )}
                </Show>

                <Card>
                  <CardHeader>
                    <div class="flex flex-wrap items-center justify-between gap-2">
                      <CardTitle>Providers</CardTitle>
                      <Button
                        variant="outline"
                        size="sm"
                        aria-label="Refresh providers"
                        loading={ctrl.loading()}
                        onClick={() => void handleRefresh()}
                      >
                        <Show when={!ctrl.loading()}>
                          <IconRefresh size={14} />
                        </Show>
                        Refresh
                      </Button>
                    </div>
                    <CardDescription>
                      Provider availability in fallback ladder order.
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <ProviderStatusList
                      providers={snap().providers}
                      ladder={snap().ladder}
                    />
                  </CardContent>
                </Card>
              </>
            );
          }}
        </Match>

        <Match when={ctrl.loading()}>
          <Card>
            <CardHeader>
              <Skeleton data-slot="skeleton" class="h-5 w-40" />
              <Skeleton data-slot="skeleton" class="h-4 w-64" />
            </CardHeader>
            <CardContent class="flex flex-col gap-3">
              <Skeleton data-slot="skeleton" class="h-5 w-48" />
              <Skeleton data-slot="skeleton" class="h-4 w-72" />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <Skeleton data-slot="skeleton" class="h-5 w-36" />
            </CardHeader>
            <CardContent class="grid grid-cols-[repeat(auto-fit,minmax(min(100%,13rem),1fr))] gap-3">
              <Skeleton data-slot="skeleton" class="h-24 w-full" />
              <Skeleton data-slot="skeleton" class="h-24 w-full" />
              <Skeleton data-slot="skeleton" class="h-24 w-full" />
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <Skeleton data-slot="skeleton" class="h-5 w-28" />
            </CardHeader>
            <CardContent class="flex flex-col gap-2">
              <Skeleton data-slot="skeleton" class="h-10 w-full" />
              <Skeleton data-slot="skeleton" class="h-10 w-full" />
            </CardContent>
          </Card>
        </Match>

        <Match when={ctrl.error()}>
          <Alert variant="destructive">
            <IconAlert size={16} />
            <AlertTitle>Could not load AI settings.</AlertTitle>
            <AlertDescription class="flex flex-wrap items-center justify-between gap-3">
              <span>Check your connection and try again.</span>
              <Button variant="outline" size="sm" onClick={() => void handleRefresh()}>
                Try again
              </Button>
            </AlertDescription>
          </Alert>
        </Match>
      </Switch>
    </div>
  );
}
