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
  Grid,
  IconPause,
  IconPlay,
  IconRefresh,
  PageHeader,
  RamCard,
  VStack,
  type SystemTelemetryController,
} from "@pelen/kit/ui";
import { formatUptimeSec } from "../lib/format";

export interface ResourcesViewProps {
  telemetry: SystemTelemetryController;
  reconnecting?: boolean;
  streamError?: string | null;
  demo?: boolean;
}

export function ResourcesView(props: ResourcesViewProps): JSX.Element {
  const snap = () => props.telemetry.snapshot();
  const isReconnecting = () =>
    !props.telemetry.paused() && (props.reconnecting === true || Boolean(props.telemetry.error()));
  const activeErrorMessage = () => {
    if (props.telemetry.paused()) return null;
    return props.streamError ?? props.telemetry.error()?.message ?? null;
  };

  return (
    <VStack gap="xl" class="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">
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
            <Badge
              variant={
                props.telemetry.paused()
                  ? "secondary"
                  : isReconnecting()
                    ? "warning"
                    : "success"
              }
            >
              {props.telemetry.paused()
                ? "Paused"
                : isReconnecting()
                  ? "Reconnecting"
                  : "Live"}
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

      <Show when={activeErrorMessage()}>
        {(msg) => (
          <Alert variant="warning" class="flex-row flex-wrap items-center justify-between gap-3">
            <VStack gap="xs">
              <AlertTitle>Telemetry stream reconnecting</AlertTitle>
              <AlertDescription>{msg()}</AlertDescription>
            </VStack>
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

      <Grid columns={{ base: 1, lg: 2 }} gap="lg">
        <CpuCard telemetry={props.telemetry} />
        <RamCard telemetry={props.telemetry} />
        <GpuCard telemetry={props.telemetry} />
        <DiskCard telemetry={props.telemetry} title="Physical Storage & I/O" />
      </Grid>
    </VStack>
  );
}
