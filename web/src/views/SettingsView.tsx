import { createEffect, createMemo, createSignal, Show, type Accessor, type JSX } from "solid-js";
import {
  AiSettingsPanel,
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
  ChatSettingsPanel,
  Field,
  HStack,
  IconClock,
  IconMessage,
  IconRefresh,
  IconShield,
  IconSliders,
  PageHeader,
  Skeleton,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Textarea,
  toast,
  VStack,
  type VoiceController,
} from "@pelen/kit/ui";
import { SecurityScheduleSettingsTab } from "../components/security/SecurityScheduleSettingsTab";
import type { SecurityStore } from "../stores/security";

const MAX_PROMPT_CHARS = 8_000;

export type SettingsTabId = "ai" | "chat" | "security" | "prompt";

export interface SettingsViewProps {
  security: SecurityStore;
  authorizedFetch: typeof fetch;
  voice?: VoiceController;
  activeTab?: Accessor<SettingsTabId>;
  onTabChange?: (tab: SettingsTabId) => void;
}

export function SettingsView(props: SettingsViewProps): JSX.Element {
  const [localTab, setLocalTab] = createSignal<SettingsTabId>("ai");
  const [draftPrompt, setDraftPrompt] = createSignal("");
  const [promptDirty, setPromptDirty] = createSignal(false);

  const activeTab = () => (props.activeTab ? props.activeTab() : localTab());
  const setActiveTab = (tab: SettingsTabId): void => {
    setLocalTab(tab);
    props.onTabChange?.(tab);
  };

  const view = () => props.security.view();
  const canMutate = () => props.security.canMutate();
  const isSavingPrompt = () => props.security.isActionBusy("prompt");

  const defaultPrompt = createMemo(() => view()?.settings.defaultAiSystemPrompt ?? "");
  const savedCustomPrompt = createMemo(() => view()?.settings.aiSystemPrompt ?? null);
  const effectiveSavedPrompt = createMemo(() => savedCustomPrompt() ?? defaultPrompt());
  const isCustomized = createMemo(() => savedCustomPrompt() !== null);
  const isSchedulePaused = createMemo(() => view()?.settings.scheduledScansPaused === true);

  createEffect(() => {
    const saved = effectiveSavedPrompt();
    if (!promptDirty() && saved.length > 0) {
      setDraftPrompt(saved);
    }
  });

  const promptValidationError = createMemo(() => {
    const text = draftPrompt();
    if (text.length > MAX_PROMPT_CHARS) {
      return `System prompt must be at most ${MAX_PROMPT_CHARS} characters.`;
    }
    if (text.includes("\0")) {
      return "System prompt must not contain NUL bytes.";
    }
    return undefined;
  });

  const hasUnsavedPromptChanges = createMemo(() => {
    if (!promptDirty()) return false;
    return draftPrompt().trim() !== effectiveSavedPrompt().trim();
  });

  const handlePromptInput = (value: string): void => {
    setPromptDirty(true);
    setDraftPrompt(value);
  };

  const handleDiscardPrompt = (): void => {
    setPromptDirty(false);
    setDraftPrompt(effectiveSavedPrompt());
  };

  const handleSavePrompt = async (event: SubmitEvent): Promise<void> => {
    event.preventDefault();
    if (!canMutate() || promptValidationError()) return;
    const trimmed = draftPrompt().trim();
    const isDefaultMatch = trimmed.length === 0 || trimmed === defaultPrompt().trim();
    const result = await props.security.saveAuditSystemPrompt(
      isDefaultMatch ? null : trimmed,
    );
    if (result.ok) {
      setPromptDirty(false);
      setDraftPrompt(isDefaultMatch ? defaultPrompt() : trimmed);
    }
  };

  const handleResetPrompt = async (): Promise<void> => {
    if (!canMutate()) return;
    const result = await props.security.resetAuditSystemPrompt();
    if (result.ok) {
      setPromptDirty(false);
      setDraftPrompt(defaultPrompt());
    }
  };

  return (
    <VStack gap="xl" class="mx-auto w-full max-w-5xl px-4 py-6 md:px-6">
      <PageHeader
        title="Settings"
        description="Configure AI models, chat and voice speech-to-text preferences, security scan scheduling, containment policy, alert channels, and the audit system prompt."
      />

      <Show when={props.security.session()?.authenticated && !canMutate()}>
        <Alert variant="warning">
          <IconShield size={16} />
          <AlertTitle>Read-only session</AlertTitle>
          <AlertDescription>
            Settings changes require a direct loopback/Tailscale connection or an authenticated operator token.
          </AlertDescription>
        </Alert>
      </Show>

      <Tabs
        value={activeTab()}
        onChange={(value) => setActiveTab(value as SettingsTabId)}
        class="gap-5"
      >
        <TabsList class="grid w-full grid-cols-1 gap-1 sm:inline-flex sm:w-fit">
          <TabsTrigger value="ai" class="justify-center gap-2 px-3">
            <IconSliders size={14} />
            <span>AI Model &amp; Providers</span>
          </TabsTrigger>
          <TabsTrigger value="chat" class="justify-center gap-2 px-3">
            <IconMessage size={14} />
            <span>Chat &amp; Voice</span>
          </TabsTrigger>
          <TabsTrigger value="security" class="justify-center gap-2 px-3">
            <IconClock size={14} />
            <span>Security &amp; Schedule</span>
            <Show when={isSchedulePaused()}>
              <Badge variant="warning" class="px-1.5 py-0 text-[10px]">
                Paused
              </Badge>
            </Show>
          </TabsTrigger>
          <TabsTrigger value="prompt" class="justify-center gap-2 px-3">
            <IconShield size={14} />
            <span>Audit System Prompt</span>
            <Show when={isCustomized()}>
              <Badge variant="default" class="px-1.5 py-0 text-[10px]">
                Custom
              </Badge>
            </Show>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="ai">
          <AiSettingsPanel
            apiBase="/api"
            fetch={props.authorizedFetch}
            capabilities={["chat"]}
            onSaveOverride={(override) => {
              toast({
                title: "Default AI model updated",
                description: `Security audits and auditor chat now prefer ${override.provider}/${override.model}.`,
                variant: "success",
              });
            }}
            onResetOverride={() => {
              toast({
                title: "AI model reset",
                description: "Reverted to deployment fallback defaults.",
                variant: "success",
              });
            }}
          />
        </TabsContent>

        <TabsContent value="chat">
          <ChatSettingsPanel
            apiBase="/api"
            fetch={props.authorizedFetch}
            sections={{ attachments: false }}
            {...(props.voice ? { voiceController: props.voice } : {})}
          />
        </TabsContent>

        <TabsContent value="security">
          <SecurityScheduleSettingsTab security={props.security} />
        </TabsContent>

        <TabsContent value="prompt">
          <Show
            when={view()}
            fallback={
              <Show
                when={props.security.loading()}
                fallback={
                  <Alert variant="destructive" class="flex-row flex-wrap items-center justify-between gap-3">
                    <VStack gap="xs">
                      <AlertTitle>Unable to load security audit prompt</AlertTitle>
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
                <Card>
                  <CardHeader>
                    <Skeleton class="h-5 w-52" />
                    <Skeleton class="h-4 w-80" />
                  </CardHeader>
                  <CardContent>
                    <Skeleton class="h-56 w-full rounded-lg" />
                  </CardContent>
                </Card>
              </Show>
            }
          >
            <Card>
              <form onSubmit={handleSavePrompt}>
                <CardHeader>
                  <HStack justify="between" gap="sm" wrap>
                    <CardTitle>Security Audit System Prompt</CardTitle>
                    <HStack gap="sm">
                      <Badge variant={isCustomized() ? "default" : "secondary"}>
                        {isCustomized() ? "Customized" : "Default"}
                      </Badge>
                      <Show when={hasUnsavedPromptChanges()}>
                        <Badge variant="warning">Unsaved changes</Badge>
                      </Show>
                    </HStack>
                  </HStack>
                  <CardDescription>
                    Instructions sent to the read-only AI security analyst during scheduled, manual, and event-triggered scans.
                  </CardDescription>
                </CardHeader>

                <CardContent class="flex flex-col gap-4">
                  <Field
                    label="Analyst System Prompt"
                    description={`${draftPrompt().length} / ${MAX_PROMPT_CHARS} characters. Applies immediately on the next security scan.`}
                    error={promptValidationError()}
                  >
                    {(field) => (
                      <Textarea
                        id={field.id}
                        name="aiSystemPrompt"
                        rows={11}
                        disabled={!canMutate()}
                        aria-describedby={field.describedBy}
                        invalid={field.invalid}
                        class="min-h-56 font-mono text-xs leading-relaxed"
                        value={draftPrompt()}
                        onInput={(e) => handlePromptInput(e.currentTarget.value)}
                      />
                    )}
                  </Field>

                  <Alert variant="info">
                    <IconShield size={16} />
                    <AlertTitle>Keep JSON verdict &amp; evidence citation instructions</AlertTitle>
                    <AlertDescription>
                      Preserve the structured JSON verdict format and evidence ID citation guidance so scan verdicts validate cleanly. Read-only evidence tool allowlists, evidence verification, and DeadMansSwitch containment guardrails remain enforced in code.
                    </AlertDescription>
                  </Alert>
                </CardContent>

                <CardFooter class="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-4">
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!canMutate() || (!isCustomized() && !hasUnsavedPromptChanges()) || isSavingPrompt()}
                    onClick={() => void handleResetPrompt()}
                  >
                    Reset to Default
                  </Button>
                  <HStack gap="sm">
                    <Button
                      type="button"
                      variant="ghost"
                      disabled={!hasUnsavedPromptChanges() || isSavingPrompt()}
                      onClick={handleDiscardPrompt}
                    >
                      Discard
                    </Button>
                    <Button
                      type="submit"
                      disabled={!canMutate() || Boolean(promptValidationError()) || !hasUnsavedPromptChanges()}
                      loading={isSavingPrompt()}
                    >
                      Save Prompt
                    </Button>
                  </HStack>
                </CardFooter>
              </form>
            </Card>
          </Show>
        </TabsContent>
      </Tabs>
    </VStack>
  );
}
