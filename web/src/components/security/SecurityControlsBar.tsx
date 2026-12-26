import { createMemo, createSignal, For, Show, type JSX } from "solid-js";
import {
  Badge,
  Button,
  Card,
  CardContent,
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Separator,
  IconBell,
  IconClock,
  IconRefresh,
  IconServer,
  IconShield,
  Select,
  type SelectOption,
} from "@pelen/kit/ui";
import {
  ALERT_CHANNELS,
  formatDurationMs,
  formatUtcShort,
  LOCKDOWN_MODES,
  MODE_LABELS,
} from "../../lib/format";
import type {
  AlertChannel,
  ChannelHealthEntry,
  LockdownMode,
  SecurityViewDto,
} from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityControlsBarProps {
  security: SecurityStore;
  view?: SecurityViewDto;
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

const CHANNEL_OPTIONS: SelectOption[] = ALERT_CHANNELS.map((channel) => ({
  value: channel,
  label: channel,
}));

function aiStatusVariant(
  status: SecurityViewDto["aiStatus"],
): "success" | "warning" | "destructive" {
  switch (status) {
    case "ready":
      return "success";
    case "unconfigured":
      return "warning";
    case "offline":
      return "destructive";
  }
}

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

export function SecurityControlsBar(props: SecurityControlsBarProps): JSX.Element {
  const [confirmAutoOpen, setConfirmAutoOpen] = createSignal(false);

  const activeView = createMemo(() => props.view ?? props.security.view());
  const canMutate = () => props.security.canMutate();

  const nextScanLabel = createMemo(() => {
    const v = activeView();
    if (!v) return "Unknown";
    if (v.scanRunning) return "Scanning now";
    if (v.nextScanAt === null) return "Unscheduled";
    return formatDurationMs(v.nextScanAt - props.security.serverNowMs());
  });

  const modeChanged = createMemo(() => {
    const v = activeView();
    if (!v) return false;
    return props.security.draftMode() !== v.settings.mode;
  });

  const handleSetModeClick = (): void => {
    const selected = props.security.draftMode();
    const current = activeView()?.settings.mode;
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
    <Show when={activeView()}>
      {(view) => (
        <Card>
          <CardContent class="flex flex-col gap-4 pt-6">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-2">
                <span class="inline-flex items-center gap-1.5 text-sm font-semibold text-foreground">
                  <IconServer size={15} class="text-muted-foreground" />
                  <span>{view().hostLabel}</span>
                </span>
                <Badge variant={aiStatusVariant(view().aiStatus)}>
                  AI: {view().aiStatus}
                </Badge>
                <Badge variant="outline" class="font-mono tabular-nums">
                  <IconClock size={12} />
                  <span>Next scan: {nextScanLabel()}</span>
                </Badge>
              </div>
              <div class="flex flex-wrap items-center gap-2">
                <Badge variant="info">
                  <IconShield size={12} />
                  <span>lo + tailscale0 PROTECTED</span>
                </Badge>
                <Badge variant={view().helperReady ? "success" : "secondary"}>
                  {view().helperReady ? "Helper ready" : "Helper offline"}
                </Badge>
              </div>
            </div>

            <Separator decorative />

            <div class="grid grid-cols-1 gap-3 lg:grid-cols-[auto_1fr_1fr] lg:items-end">
              <div>
                <Button
                  class="w-full lg:w-auto"
                  disabled={!canMutate()}
                  loading={view().scanRunning || props.security.busyAction() === "scan"}
                  onClick={() => void props.security.triggerScan()}
                >
                  <IconRefresh size={15} />
                  <span>Scan Now</span>
                </Button>
              </div>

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
                  variant={props.security.draftMode() === "auto-lockdown" ? "destructive" : "secondary"}
                  disabled={!canMutate() || !modeChanged()}
                  loading={props.security.busyAction() === "mode"}
                  onClick={handleSetModeClick}
                  class="shrink-0"
                >
                  Set Mode
                </Button>
              </div>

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
                  variant="outline"
                  disabled={!canMutate()}
                  loading={props.security.busyAction() === "test-alert"}
                  onClick={() => void props.security.sendTestAlert()}
                  class="shrink-0"
                >
                  <IconBell size={15} />
                  <span>Test Alert</span>
                </Button>
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-2 pt-1">
              <span class="text-xs font-medium text-muted-foreground">Channel health:</span>
              <For each={ALERT_CHANNELS}>
                {(channel) => {
                  const health = () => view().channelHealth[channel];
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
            </div>
          </CardContent>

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
                  Containment tab.
                </p>
              </div>
              <DialogFooter>
                <Button variant="outline" onClick={() => setConfirmAutoOpen(false)}>
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  loading={props.security.busyAction() === "mode"}
                  onClick={() => void confirmAutoLockdown()}
                >
                  Enable Auto-Lockdown
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </Card>
      )}
    </Show>
  );
}
