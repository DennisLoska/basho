import { Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  CpuCard,
  DiskCard,
  GpuCard,
  IconPause,
  IconPlay,
  IconRefresh,
  PageHeader,
  RamCard,
  SystemStatusStrip,
  type SystemTelemetryController,
} from "@pelen/kit/ui";
import { formatUptimeSec } from "../lib/format";

export interface ResourcesViewProps {
  telemetry: SystemTelemetryController;
  demo?: boolean;
}

export function ResourcesView(props: ResourcesViewProps): JSX.Element {
  const snap = () => props.telemetry.snapshot();

  return (
    <div class="mx-auto flex w-full max-w-7xl flex-col gap-6 px-4 py-6 sm:px-6">
      <PageHeader
        title="Resources"
        description={
          <span class="inline-flex flex-wrap items-center gap-2">
            <span>Real-time host CPU, memory, GPU, and physical storage telemetry.</span>
            <Show when={snap()}>
              {(s) => (
                <Badge variant="outline" class="font-mono tabular-nums">
                  {s().platform} · up {formatUptimeSec(s().uptimeSec)}
                </Badge>
              )}
            </Show>
            <Show when={props.demo}>
              <Badge variant="info">Demo telemetry</Badge>
            </Show>
          </span>
        }
        actions={
          <>
            <Badge variant={props.telemetry.paused() ? "secondary" : "success"}>
              {props.telemetry.paused() ? "Paused" : "Live"}
            </Badge>
            <Button
              variant="outline"
              size="sm"
              onClick={() => props.telemetry.setPaused(!props.telemetry.paused())}
            >
              <Show when={props.telemetry.paused()} fallback={<IconPause size={14} />}>
                <IconPlay size={14} />
              </Show>
              <span>{props.telemetry.paused() ? "Resume" : "Pause"}</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                void props.telemetry.refresh();
              }}
            >
              <IconRefresh size={14} />
              <span>Refresh</span>
            </Button>
          </>
        }
      />

      <Show when={props.telemetry.error()}>
        {(err) => (
          <Alert variant="warning" class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex flex-col gap-1">
              <AlertTitle>Telemetry stream reconnecting</AlertTitle>
              <AlertDescription>{err().message}</AlertDescription>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                void props.telemetry.refresh();
              }}
            >
              <IconRefresh size={14} />
              <span>Retry</span>
            </Button>
          </Alert>
        )}
      </Show>

      <SystemStatusStrip telemetry={props.telemetry} variant="bar" />

      <div class="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <CpuCard telemetry={props.telemetry} />
        <RamCard telemetry={props.telemetry} />
        <GpuCard telemetry={props.telemetry} />
        <DiskCard telemetry={props.telemetry} title="Physical Storage & I/O" />
      </div>
    </div>
  );
}
