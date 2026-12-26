import { createMemo, createSignal, For, Show, type JSX } from "solid-js";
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
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Divider,
  Field,
  Grid,
  HStack,
  IconBell,
  IconClock,
  IconPause,
  IconPlay,
  IconRefresh,
  IconShield,
  Input,
  Select,
  Skeleton,
  Switch,
  VStack,
  type SelectOption,
} from "@pelen/kit/ui";
import {
  ALERT_CHANNELS,
  CRITERION_IDS,
  CRITERION_LABELS,
  formatDurationMs,
  formatUtcShort,
  LOCKDOWN_MODES,
  MODE_LABELS,
  SCAN_INTENSITIES,
  SCAN_INTENSITY_DESCRIPTIONS,
  SCAN_INTENSITY_LABELS,
} from "../../lib/format";
import type {
  AlertChannel,
  ChannelHealthEntry,
  LockdownMode,
  ScanIntensity,
} from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityScheduleSettingsTabProps {
  security: SecurityStore;
}

const MODE_OPTIONS: SelectOption[] = LOCKDOWN_MODES.map((mode) => ({
  value: mode,
  label: MODE_LABELS[mode],
  description:
    mode === "monitor"
      ? "Observe only; no containment proposals"
      : mode === "approve"
        ? "Require operator approval before containment"
        : "Auto-execute bounded containment on corroborated breach",
}));

const INTENSITY_OPTIONS: SelectOption[] = SCAN_INTENSITIES.map((intensity) => ({
  value: intensity,
  label: SCAN_INTENSITY_LABELS[intensity],
  description: SCAN_INTENSITY_DESCRIPTIONS[intensity],
}));

const CHANNEL_OPTIONS: SelectOption[] = ALERT_CHANNELS.map((channel) => ({
  value: channel,
  label: channel,
}));

function channelHealthVariant(
  entry: ChannelHealthEntry | undefined,
): "success" | "warning" | "destructive" | "outline" {
  if (!entry) return "outline";
  switch (entry.status) {
    case "sent":
      return "success";
    case "retrying":
      return "warning";
    case "failed":
      return "destructive";
  }
}

export function SecurityScheduleSettingsTab(
  props: SecurityScheduleSettingsTabProps,
): JSX.Element {
  const [confirmAutoOpen, setConfirmAutoOpen] = createSignal(false);

  const view = () => props.security.view();
  const canMutate = () => props.security.canMutate();
  const isSavingSchedule = () => props.security.isActionBusy("settings");
  const isTogglingPause = () => props.security.isActionBusy("schedule-pause");

  const scheduledPaused = createMemo(
    () => view()?.settings.scheduledScansPaused === true,
  );

  const nextScanLabel = createMemo(() => {
    const v = view();
    if (!v) return "Unknown";
    if (v.scanRunning) return "Scanning now";
    if (v.settings.scheduledScansPaused) return "Paused";
    if (v.nextScanAt === null) return "Unscheduled";
    return formatDurationMs(v.nextScanAt - props.security.serverNowMs());
  });

  const enabledCriteriaCount = createMemo(() => {
    const criteria = props.security.draftCriteria();
    let count = 0;
    for (const id of CRITERION_IDS) {
      if (criteria[id]) count += 1;
    }
    return count;
  });

  const hasDirtyScheduleSettings = createMemo(() => {
    const dirty = props.security.dirtyKeys();
    if (dirty.has("scanIntervalMinutes") || dirty.has("scanIntensity")) {
      return true;
    }
    for (const id of CRITERION_IDS) {
      if (dirty.has(`criteria.${id}`)) return true;
    }
    return false;
  });

  const intervalError = createMemo(() => {
    const raw = props.security.draftScanIntervalMinutes().trim();
    if (raw.length === 0) return "Scan interval is required.";
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 1440) {
      return "Enter a whole number between 1 and 1440 minutes.";
    }
    return undefined;
  });

  const modeChanged = createMemo(() => {
    const v = view();
    if (!v) return false;
    return props.security.draftMode() !== v.settings.mode;
  });

  const handleSaveSchedule = async (event: SubmitEvent): Promise<void> => {
    event.preventDefault();
    if (!canMutate() || intervalError()) return;
    await props.security.saveSettings();
  };

  const handleSetModeClick = (): void => {
    const selected = props.security.draftMode();
    const current = view()?.settings.mode;
    if (selected === "auto-lockdown" && current !== "auto-lockdown") {
      setConfirmAutoOpen(true);
      return;
    }
    void props.security.updateMode(selected);
  };

  const confirmAutoLockdown = async (): Promise<void> => {
    setConfirmAutoOpen(false);
    await props.security.updateMode("auto-lockdown");
  };

  return (
    <Show
      when={view()}
      fallback={
        <Show
          when={props.security.loading()}
          fallback={
            <Alert
              variant="destructive"
              class="flex-row flex-wrap items-center justify-between gap-3"
            >
              <VStack gap="xs">
                <AlertTitle>Unable to load security settings</AlertTitle>
                <AlertDescription>
                  {props.security.error() ?? "Security status is currently unavailable."}
                </AlertDescription>
              </VStack>
              <Button
                variant="outline"
                size="sm"
                onClick={() => void props.security.retry()}
              >
                <IconRefresh size={14} />
                <span>Retry</span>
              </Button>
            </Alert>
          }
        >
          <VStack gap="xl" aria-busy="true">
            <Skeleton class="h-64 w-full rounded-xl" />
            <Skeleton class="h-40 w-full rounded-xl" />
            <Skeleton class="h-40 w-full rounded-xl" />
          </VStack>
        </Show>
      }
    >
      {(activeView) => (
        <VStack gap="xl">
          <Card>
            <form onSubmit={handleSaveSchedule}>
              <CardHeader>
                <HStack justify="between" gap="sm" wrap>
                  <CardTitle>Scan Schedule &amp; Intensity</CardTitle>
                  <HStack gap="sm" wrap>
                    <Badge
                      variant={
                        scheduledPaused()
                          ? "warning"
                          : activeView().scanRunning
                            ? "info"
                            : activeView().nextScanAt === null
                              ? "secondary"
                              : "success"
                      }
                    >
                      {scheduledPaused()
                        ? "Paused"
                        : activeView().scanRunning
                          ? "Scanning now"
                          : activeView().nextScanAt === null
                            ? "Unscheduled"
                            : "Scheduled"}
                    </Badge>
                    <Badge variant="outline" class="font-mono tabular-nums">
                      <IconClock size={12} />
                      <span>Next scan: {nextScanLabel()}</span>
                    </Badge>
                    <Show when={hasDirtyScheduleSettings()}>
                      <Badge variant="warning">Unsaved changes</Badge>
                    </Show>
                  </HStack>
                </HStack>
                <CardDescription>
                  Pause or resume periodic security scans, adjust scan cadence, set AI investigation intensity, and choose active posture checks.
                </CardDescription>
              </CardHeader>

              <CardContent class="flex flex-col gap-5">
                <div class="flex flex-col justify-between gap-3 rounded-lg border border-border bg-muted/30 p-4 sm:flex-row sm:items-center">
                  <div class="flex flex-col gap-1">
                    <span class="text-sm font-medium text-foreground">
                      Scheduled Security Scans
                    </span>
                    <span class="text-xs text-muted-foreground">
                      <Show
                        when={scheduledPaused()}
                        fallback={
                          <>
                            Periodic scans run every{" "}
                            <strong class="font-mono text-foreground">
                              {activeView().settings.scanIntervalMinutes}m
                            </strong>
                            . Manual scans and event-triggered triage remain active.
                          </>
                        }
                      >
                        Periodic scans are paused and survive restarts until resumed. Manual scans and event-triggered triage remain active.
                      </Show>
                    </span>
                  </div>
                  <Button
                    type="button"
                    variant={scheduledPaused() ? "default" : "outline"}
                    disabled={!canMutate()}
                    loading={isTogglingPause()}
                    onClick={() =>
                      void props.security.setScheduledScansPaused(!scheduledPaused())
                    }
                    class="shrink-0"
                  >
                    <Show when={!isTogglingPause()}>
                      <Show when={scheduledPaused()} fallback={<IconPause size={14} />}>
                        <IconPlay size={14} />
                      </Show>
                    </Show>
                    <span>{scheduledPaused() ? "Resume Schedule" : "Pause Schedule"}</span>
                  </Button>
                </div>

                <Grid columns={{ base: 1, sm: 2 }} gap="lg">
                  <Field
                    label="Scan Interval (minutes)"
                    description="Scheduled posture scan cadence (1 to 1440 minutes)."
                    error={intervalError()}
                  >
                    {(field) => (
                      <Input
                        id={field.id}
                        name="scanIntervalMinutes"
                        type="number"
                        min={1}
                        max={1440}
                        step={1}
                        disabled={!canMutate()}
                        aria-describedby={field.describedBy}
                        invalid={field.invalid}
                        value={props.security.draftScanIntervalMinutes()}
                        onInput={(e) =>
                          props.security.setDraftScanIntervalMinutes(e.currentTarget.value)
                        }
                      />
                    )}
                  </Field>

                  <Field
                    label="Scan Intensity"
                    description="Controls AI analyst tool rounds, evidence payload budget, and investigation depth."
                  >
                    {(field) => (
                      <Select
                        id={field.id}
                        name="scanIntensity"
                        aria-describedby={field.describedBy}
                        options={INTENSITY_OPTIONS}
                        value={props.security.draftScanIntensity()}
                        disabled={!canMutate()}
                        onChange={(val) =>
                          props.security.setDraftScanIntensity(val as ScanIntensity)
                        }
                      />
                    )}
                  </Field>
                </Grid>

                <Divider decorative />

                <VStack gap="md">
                  <HStack justify="between" gap="sm" wrap>
                    <span class="text-sm font-medium text-foreground">
                      Posture Check Criteria
                    </span>
                    <Badge variant="outline" class="font-mono tabular-nums">
                      {enabledCriteriaCount()} / {CRITERION_IDS.length} active
                    </Badge>
                  </HStack>
                  <Grid columns={{ base: 1, sm: 2 }} gap="md">
                    <For each={CRITERION_IDS}>
                      {(id) => (
                        <div class="flex items-center justify-between gap-3 rounded-md border border-border bg-muted/20 px-3 py-2">
                          <Switch
                            id={`criterion-${id}`}
                            name={`criteria.${id}`}
                            label={CRITERION_LABELS[id]}
                            checked={props.security.draftCriteria()[id]}
                            disabled={!canMutate()}
                            onChange={(checked) =>
                              props.security.setDraftCriterion(id, checked)
                            }
                            class="w-full"
                          />
                        </div>
                      )}
                    </For>
                  </Grid>
                </VStack>
              </CardContent>

              <CardFooter class="flex flex-wrap items-center justify-end gap-2 border-t border-border pt-4">
                <Button
                  type="button"
                  variant="outline"
                  disabled={!hasDirtyScheduleSettings() || isSavingSchedule()}
                  onClick={() => props.security.resetSettingsDraft()}
                >
                  Reset
                </Button>
                <Button
                  type="submit"
                  disabled={
                    !canMutate() ||
                    Boolean(intervalError()) ||
                    !hasDirtyScheduleSettings()
                  }
                  loading={isSavingSchedule()}
                >
                  Save Schedule &amp; Policy
                </Button>
              </CardFooter>
            </form>
          </Card>

          <Card>
            <CardHeader>
              <HStack justify="between" gap="sm" wrap>
                <CardTitle>Containment &amp; Lockdown Mode</CardTitle>
                <HStack gap="sm" wrap>
                  <Badge variant="info">
                    <IconShield size={12} />
                    <span>lo + tailscale0 PROTECTED</span>
                  </Badge>
                  <Badge variant={activeView().helperReady ? "success" : "secondary"}>
                    {activeView().helperReady ? "Helper ready" : "Helper offline"}
                  </Badge>
                </HStack>
              </HStack>
              <CardDescription>
                Control whether corroborated breaches are observed only, queued for manual approval, or contained automatically under DeadMansSwitch leases.
              </CardDescription>
            </CardHeader>

            <CardContent class="flex flex-col gap-3">
              <div class="flex flex-col gap-2 sm:flex-row sm:items-end">
                <Select
                  label="Lockdown Mode"
                  options={MODE_OPTIONS}
                  value={props.security.draftMode()}
                  disabled={!canMutate()}
                  onChange={(val) => props.security.setDraftMode(val as LockdownMode)}
                  class="min-w-0 flex-1"
                />
                <Button
                  type="button"
                  variant={
                    props.security.draftMode() === "auto-lockdown"
                      ? "destructive"
                      : "secondary"
                  }
                  disabled={!canMutate() || !modeChanged()}
                  loading={props.security.isActionBusy("mode")}
                  onClick={handleSetModeClick}
                  class="shrink-0"
                >
                  Set Mode
                </Button>
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Alert Channels &amp; Delivery Test</CardTitle>
              <CardDescription>
                Inspect recent notification channel health and queue a test alert for an eligible channel.
              </CardDescription>
            </CardHeader>

            <CardContent class="flex flex-col gap-4">
              <div class="flex flex-col gap-2 sm:flex-row sm:items-end">
                <Select
                  label="Alert Channel"
                  options={CHANNEL_OPTIONS}
                  value={props.security.draftChannel()}
                  disabled={!canMutate()}
                  onChange={(val) => props.security.setDraftChannel(val as AlertChannel)}
                  class="min-w-0 flex-1"
                />
                <Button
                  type="button"
                  variant="outline"
                  disabled={!canMutate()}
                  loading={props.security.isActionBusy("test-alert")}
                  onClick={() => void props.security.sendTestAlert()}
                  class="shrink-0"
                >
                  <Show when={!props.security.isActionBusy("test-alert")}>
                    <IconBell size={15} />
                  </Show>
                  <span>Test Alert</span>
                </Button>
              </div>

              <HStack gap="sm" wrap class="pt-1">
                <span class="text-xs font-medium text-muted-foreground">
                  Channel health:
                </span>
                <For each={ALERT_CHANNELS}>
                  {(channel) => {
                    const health = () => activeView().channelHealth[channel];
                    return (
                      <Badge
                        variant={channelHealthVariant(health())}
                        class="font-mono text-[11px] tabular-nums"
                      >
                        <span>{channel}</span>
                        <span>·</span>
                        <span>{health()?.status ?? "idle"}</span>
                        <Show when={health()}>
                          {(entry) => <span>({formatUtcShort(entry().at)})</span>}
                        </Show>
                      </Badge>
                    );
                  }}
                </For>
              </HStack>
            </CardContent>
          </Card>

          <Dialog open={confirmAutoOpen()} onOpenChange={setConfirmAutoOpen}>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Enable Auto-Lockdown Mode?</DialogTitle>
                <DialogDescription>
                  Auto-Lockdown executes bounded containment actions automatically whenever a
                  corroborated breach is detected without waiting for manual approval.
                </DialogDescription>
              </DialogHeader>
              <div class="mt-3 flex flex-col gap-2 rounded-md border border-border bg-muted/40 p-3 text-xs text-muted-foreground">
                <p>
                  Protected interfaces: <strong class="text-foreground">lo</strong> and{" "}
                  <strong class="text-foreground">tailscale0</strong> remain excluded from
                  containment rules.
                </p>
                <p>
                  Every containment lease expires automatically and can be rolled back from the
                  Containment tab on the Security page.
                </p>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setConfirmAutoOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  loading={props.security.isActionBusy("mode")}
                  onClick={() => void confirmAutoLockdown()}
                >
                  Enable Auto-Lockdown
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </VStack>
      )}
    </Show>
  );
}
