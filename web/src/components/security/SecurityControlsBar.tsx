import { createMemo, Show, type JSX } from "solid-js";
import {
  Badge,
  Button,
  Card,
  CardContent,
  IconClock,
  IconPause,
  IconRefresh,
  IconServer,
  IconShield,
} from "@pelen/kit/ui";
import {
  formatDurationMs,
  MODE_LABELS,
  SCAN_INTENSITY_LABELS,
} from "../../lib/format";
import type { SecurityViewDto } from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecurityControlsBarProps {
  security: SecurityStore;
  view?: SecurityViewDto;
}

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

export function SecurityControlsBar(props: SecurityControlsBarProps): JSX.Element {
  const activeView = createMemo(() => props.view ?? props.security.view());
  const canMutate = () => props.security.canMutate();

  const nextScanLabel = createMemo(() => {
    const v = activeView();
    if (!v) return "Unknown";
    if (v.scanRunning) return "Scanning now";
    if (v.settings.scheduledScansPaused) return "Schedule paused";
    if (v.nextScanAt === null) return "Unscheduled";
    return `Next scan: ${formatDurationMs(v.nextScanAt - props.security.serverNowMs())}`;
  });

  return (
    <Show when={activeView()}>
      {(view) => (
        <Card>
          <CardContent class="flex flex-wrap items-center justify-between gap-3 py-4">
            <div class="flex flex-wrap items-center gap-2">
              <span class="inline-flex items-center gap-1.5 text-sm font-semibold text-foreground">
                <IconServer size={15} class="text-muted-foreground" />
                <span>{view().hostLabel}</span>
              </span>
              <Badge variant={aiStatusVariant(view().aiStatus)}>
                AI: {view().aiStatus}
              </Badge>
              <Badge
                variant={
                  view().settings.mode === "auto-lockdown" ? "destructive" : "secondary"
                }
              >
                Mode: {MODE_LABELS[view().settings.mode]}
              </Badge>
              <Badge variant="outline">
                Intensity: {SCAN_INTENSITY_LABELS[view().settings.scanIntensity]}
              </Badge>
              <Badge
                variant={
                  view().settings.scheduledScansPaused && !view().scanRunning
                    ? "warning"
                    : "outline"
                }
                class="font-mono tabular-nums"
              >
                <Show
                  when={view().settings.scheduledScansPaused && !view().scanRunning}
                  fallback={<IconClock size={12} />}
                >
                  <IconPause size={12} />
                </Show>
                <span>{nextScanLabel()}</span>
              </Badge>
              <Badge variant="info">
                <IconShield size={12} />
                <span>lo + tailscale0 PROTECTED</span>
              </Badge>
              <Badge variant={view().helperReady ? "success" : "secondary"}>
                {view().helperReady ? "Helper ready" : "Helper offline"}
              </Badge>
            </div>

            <Button
              size="sm"
              class="w-full sm:w-auto"
              disabled={!canMutate()}
              loading={view().scanRunning || props.security.isActionBusy("scan")}
              onClick={() => void props.security.triggerScan()}
            >
              <Show when={!view().scanRunning && !props.security.isActionBusy("scan")}>
                <IconRefresh size={15} />
              </Show>
              <span>Scan Now</span>
            </Button>
          </CardContent>
        </Card>
      )}
    </Show>
  );
}
