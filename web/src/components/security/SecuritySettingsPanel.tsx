import { createMemo, createSignal, For, Show, type JSX } from "solid-js";
import {
  Badge,
  Button,
  Card,
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
  Separator,
  Field,
  IconChevronDown,
  IconSliders,
  Input,
  Switch,
} from "@pelen/kit/ui";
import { CRITERION_IDS, CRITERION_LABELS } from "../../lib/format";
import type { SecurityViewDto } from "../../lib/types";
import type { SecurityStore } from "../../stores/security";

export interface SecuritySettingsPanelProps {
  security: SecurityStore;
  view?: SecurityViewDto;
}

export function SecuritySettingsPanel(props: SecuritySettingsPanelProps): JSX.Element {
  const [open, setOpen] = createSignal(false);

  const activeView = createMemo(() => props.view ?? props.security.view());
  const canMutate = () => props.security.canMutate();
  const isSaving = () => props.security.busyAction() === "settings";

  const enabledCount = createMemo(() => {
    const criteria = props.security.draftCriteria();
    let count = 0;
    for (const id of CRITERION_IDS) {
      if (criteria[id]) count += 1;
    }
    return count;
  });

  const hasDirtySettings = createMemo(() => {
    const dirty = props.security.dirtyKeys();
    if (dirty.has("scanIntervalMinutes")) return true;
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

  const onSave = async (event: SubmitEvent): Promise<void> => {
    event.preventDefault();
    if (!canMutate() || intervalError()) return;
    await props.security.saveSettings();
  };

  return (
    <Show when={activeView()}>
      {(view) => (
        <Card>
          <Collapsible open={open()} onOpenChange={setOpen}>
            <CollapsibleTrigger class="flex w-full cursor-pointer items-center justify-between gap-4 rounded-lg p-6 text-left transition-colors hover:bg-accent/40">
              <div class="flex min-w-0 items-center gap-3">
                <div class="flex size-9 shrink-0 items-center justify-center rounded-md bg-muted text-foreground">
                  <IconSliders size={16} />
                </div>
                <div class="min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <h3 class="text-base font-semibold leading-none tracking-tight text-foreground">
                      Policy &amp; Scan Criteria
                    </h3>
                    <Show when={hasDirtySettings()}>
                      <Badge variant="warning">Unsaved changes</Badge>
                    </Show>
                  </div>
                  <p class="mt-1 text-sm text-muted-foreground">
                    {enabledCount()}/{CRITERION_IDS.length} criteria enabled · interval{" "}
                    {view().settings.scanIntervalMinutes}m
                  </p>
                </div>
              </div>
              <IconChevronDown
                size={16}
                class={
                  open()
                    ? "shrink-0 rotate-180 text-muted-foreground transition-transform duration-150"
                    : "shrink-0 text-muted-foreground transition-transform duration-150"
                }
              />
            </CollapsibleTrigger>

            <CollapsibleContent>
              <Separator decorative />
              <form onSubmit={onSave} class="flex flex-col gap-5 p-6">
                <div class="max-w-xs">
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
                </div>

                <Separator decorative />

                <div class="flex flex-col gap-3">
                  <div class="flex flex-wrap items-center justify-between gap-2">
                    <span class="text-sm font-medium text-foreground">
                      Posture Check Criteria
                    </span>
                    <Badge variant="outline" class="font-mono tabular-nums">
                      {enabledCount()} / {CRITERION_IDS.length} active
                    </Badge>
                  </div>
                  <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <For each={CRITERION_IDS}>
                      {(id) => (
                        <div class="flex items-center justify-between gap-3 rounded-md border border-border bg-muted/20 px-3 py-2">
                          <Switch
                            id={`criterion-${id}`}
                            name={`criteria.${id}`}
                            label={CRITERION_LABELS[id]}
                            checked={props.security.draftCriteria()[id]}
                            disabled={!canMutate()}
                            onChange={(checked) => props.security.setDraftCriterion(id, checked)}
                            class="w-full"
                          />
                        </div>
                      )}
                    </For>
                  </div>
                </div>

                <Separator decorative />

                <div class="flex flex-wrap items-center justify-end gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!hasDirtySettings() || isSaving()}
                    onClick={() => props.security.resetSettingsDraft()}
                  >
                    Reset
                  </Button>
                  <Button
                    type="submit"
                    disabled={!canMutate() || Boolean(intervalError())}
                    loading={isSaving()}
                  >
                    Save Settings
                  </Button>
                </div>
              </form>
            </CollapsibleContent>
          </Collapsible>
        </Card>
      )}
    </Show>
  );
}
