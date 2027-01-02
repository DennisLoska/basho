import { Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Badge,
  Button,
  Grid,
  IconPause,
  IconPlay,
  IconRefresh,
  PageHeader,
  VStack,
  SystemMetricCard,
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
    <VStack gap="lg" class="mx-auto w-full max-w-7xl px-4 py-6 md:px-6">
      <PageHeader
        class="flex-row flex-wrap items-center justify-between gap-2 pb-3"
        title={
          <span class="inline-flex items-center gap-2">
            <span>Resources</span>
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
          </span>
        }
        description={
          <span class="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
            <span>Host telemetry</span>
            <Show when={snap()}>
              {(s) => (
                <Badge variant="outline" class="font-mono text-[11px] tabular-nums">
                  {s().platform} · up {formatUptimeSec(s().uptimeSec)}
                </Badge>
              )}
            </Show>
            <Show when={props.demo}>
              <Badge variant="info">Demo</Badge>
            </Show>
          </span>
        }
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              touchTarget="compact"
              class="px-2 sm:px-3"
              aria-label={props.telemetry.paused() ? "Resume telemetry" : "Pause telemetry"}
              title={props.telemetry.paused() ? "Resume" : "Pause"}
              onClick={() => props.telemetry.setPaused(!props.telemetry.paused())}
            >
              <Show when={props.telemetry.paused()} fallback={<IconPause size={14} />}>
                <IconPlay size={14} />
              </Show>
              <span class="hidden sm:inline">
                {props.telemetry.paused() ? "Resume" : "Pause"}
              </span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              touchTarget="compact"
              class="px-2 sm:px-3"
              aria-label="Refresh telemetry"
              title="Refresh"
              onClick={() => {
                void props.telemetry.refresh();
              }}
            >
              <IconRefresh size={14} />
              <span class="hidden sm:inline">Refresh</span>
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
        <SystemMetricCard metric="cpu" telemetry={props.telemetry} />
        <SystemMetricCard metric="ram" telemetry={props.telemetry} />
        <SystemMetricCard metric="gpu" telemetry={props.telemetry} />
        <SystemMetricCard metric="disk" telemetry={props.telemetry} title="Physical Storage & I/O" />
      </Grid>
    </VStack>
  );
}
