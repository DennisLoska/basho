import { createEffect, createMemo, createSignal, Match, on, onCleanup, Show, Switch, type JSX } from "solid-js";
import { sseTransport, type ChatAttachmentRef } from "@pelen/kit/chat";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  AppShell,
  Badge,
  Button,
  ChatLauncher,
  ChatPanel,
  ChatSettingsProvider,
  ChatSidebar,
  createPelenChat,
  createSystemTelemetry,
  createVoiceController,
  EmptyState,
  FloatingVadButton,
  IconCpu,
  IconMessage,
  IconMonitor,
  IconRefresh,
  IconServer,
  IconShield,
  IconSliders,
  PelenApiProvider,
  Skeleton,
  SystemStatusStrip,
  ThemeSwitcher,
  toast,
  Toaster,
  VStack,
  type NavItem,
} from "@pelen/kit/ui";
import { CHAT_PREFERENCES_STORAGE_KEY, migrateChatPreferences } from "./lib/chat-preferences";
import { severityBadgeVariant } from "./lib/format";
import { createAuthorizedPelenFetch } from "./lib/pelen-fetch";
import { AppLink, currentPath, navigate, useHistorySync } from "./lib/router";
import {
  createReconnectingTelemetryClient,
  type ReconnectingTelemetryState,
} from "./lib/telemetry";
import {
  createBashoLocalVoiceEngine,
  resolvePreferredLocalVoiceModelId,
} from "./lib/local-voice-engine";
import {
  appendTranscript,
  createProviderTranscriber,
  createVoiceTranscriptMerger,
} from "./lib/voice";
import type { SecurityDotState } from "./lib/types";
import { createSecurityStore } from "./stores/security";
import { AUDITOR_CHAT_SUGGESTIONS, ChatView } from "./views/ChatView";
import { ResourcesView } from "./views/ResourcesView";
import { SecurityLoginView } from "./views/SecurityLoginView";
import { SecurityView } from "./views/SecurityView";
import { ServicesView } from "./views/ServicesView";
import { SettingsView, type SettingsTabId } from "./views/SettingsView";

const DESKTOP_PUSH_BREAKPOINT_PX = 768;
const STATUS_STRIP_MIN_SHELL_WIDTH_PX = 1280;
const CHAT_SIDEBAR_MIN_WIDTH_PX = 340;
const CHAT_SIDEBAR_DEFAULT_WIDTH_PX = 420;
const CHAT_SIDEBAR_MAX_WIDTH_PX = 560;
const CHAT_MIN_PRESERVED_SHELL_WIDTH_PX = 680;

const STATIC_NAV_PREFIX: readonly NavItem[] = [
  { href: "/", label: "Resources", icon: IconCpu, match: "exact" },
  { href: "/services", label: "Services", icon: IconServer, match: "exact" },
  { href: "/chat", label: "Chat", icon: IconMessage, match: "exact" },
];

const STATIC_NAV_SUFFIX: readonly NavItem[] = [
  { href: "/settings", label: "Settings", icon: IconSliders, match: "exact" },
];

function titleForPath(path: string): string {
  switch (path) {
    case "/":
      return "Resources · Basho";
    case "/services":
      return "Services · Basho";
    case "/chat":
      return "Chat · Basho";
    case "/security":
      return "Security · Basho";
    case "/settings":
      return "Settings · Basho";
    case "/security/login":
      return "Security Login · Basho";
    default:
      return "Not Found · Basho";
  }
}

function AppContent(): JSX.Element {
  useHistorySync();

  const [telemetryStreamState, setTelemetryStreamState] =
    createSignal<ReconnectingTelemetryState>({
      reconnecting: false,
      error: null,
    });
  const [chatOpen, setChatOpen] = createSignal(false);
  const [chatSidebarWidth, setChatSidebarWidth] = createSignal(CHAT_SIDEBAR_DEFAULT_WIDTH_PX);
  const [composerDraft, setComposerDraft] = createSignal("");
  const [viewportWidth, setViewportWidth] = createSignal(
    typeof window !== "undefined" ? window.innerWidth : STATUS_STRIP_MIN_SHELL_WIDTH_PX,
  );
  const [settingsTab, setSettingsTab] = createSignal<SettingsTabId>("ai");

  if (typeof window !== "undefined") {
    const onResize = () => setViewportWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    onCleanup(() => window.removeEventListener("resize", onResize));
  }

  const telemetry = createSystemTelemetry({
    client: createReconnectingTelemetryClient({
      onStateChange: (next) => setTelemetryStreamState(next),
    }),
    historyLength: 60,
  });

  createEffect(() => {
    if (telemetry.paused()) {
      setTelemetryStreamState({ reconnecting: false, error: null });
    }
  });

  const security = createSecurityStore(currentPath);
  const authorizedFetch = createAuthorizedPelenFetch(security);

  const auditorChat = createPelenChat({
    transport: sseTransport({
      apiBase: "/api",
      fetch: authorizedFetch,
    }),
    onError: (err) => {
      toast({
        title: "Basho chat error",
        description: err.message,
        variant: "destructive",
      });
    },
  });

  const voiceTranscriptMerger = createVoiceTranscriptMerger();

  const voice = createVoiceController({
    transcribeAudio: createProviderTranscriber(authorizedFetch, "/api"),
    localEngine: createBashoLocalVoiceEngine(),
    onTranscript: (text, mode) => {
      setComposerDraft((prev) => voiceTranscriptMerger.apply(prev, text, mode));
    },
    onVadTranscript: (text) => {
      // Hands-free transcripts carry only the new words.
      setComposerDraft((prev) => appendTranscript(prev, text));
      if (!chatUiVisible()) {
        toast({ title: "Added to your chat message", description: text });
      }
    },
    onError: (message) => {
      toast({
        title: "Voice input error",
        description: message,
        variant: "destructive",
      });
    },
  });

  const initialLocalModelId = voice.localModelId();
  let localModelProbeDisposed = false;
  onCleanup(() => {
    localModelProbeDisposed = true;
  });
  void voice
    .refreshLocalRuntime()
    .then((runtime) => {
      if (localModelProbeDisposed) return;
      if (voice.localModelId() !== initialLocalModelId) return;
      const preferredModelId = resolvePreferredLocalVoiceModelId(
        initialLocalModelId,
        runtime.executionProvider === "webgpu",
      );
      if (preferredModelId !== initialLocalModelId) {
        voice.setLocalModelId(preferredModelId);
      }
    })
    .catch(() => {});

  const cancelVoice = (): void => {
    voiceTranscriptMerger.resetSession();
    voice.cancel();
  };

  createEffect(
    on(
      () => voice.state(),
      (state) => {
        if (state === "idle") {
          voiceTranscriptMerger.resetSession();
        }
      },
      { defer: true },
    ),
  );

  const handleSendChatMessage = (
    text: string,
    attachments?: ChatAttachmentRef[],
  ): void => {
    cancelVoice();
    if (composerDraft().trim() === text.trim()) {
      setComposerDraft("");
    }
    if (attachments !== undefined) {
      void auditorChat.send(text, attachments);
    } else {
      void auditorChat.send(text);
    }
  };

  const handleNewChat = (): void => {
    cancelVoice();
    auditorChat.reset();
  };

  const hideChatDrawer = () =>
    currentPath() === "/chat" ||
    currentPath() === "/security/login" ||
    security.session()?.authenticated !== true;

  const chatDrawerOpen = () => chatOpen() && !hideChatDrawer();

  const chatSidebarMaxWidth = createMemo(() =>
    Math.min(
      CHAT_SIDEBAR_MAX_WIDTH_PX,
      Math.max(CHAT_SIDEBAR_MIN_WIDTH_PX, viewportWidth() - CHAT_MIN_PRESERVED_SHELL_WIDTH_PX),
    ),
  );

  const availableShellWidth = createMemo(() => {
    const vw = viewportWidth();
    if (!chatDrawerOpen() || vw < DESKTOP_PUSH_BREAKPOINT_PX) return vw;
    return Math.max(0, vw - Math.min(chatSidebarWidth(), chatSidebarMaxWidth()));
  });

  const showStatusStrip = () => availableShellWidth() >= STATUS_STRIP_MIN_SHELL_WIDTH_PX;

  const signedIn = () => security.session()?.authenticated === true;

  // Signed out there is no VAD control on screen, so nothing may keep the microphone open.
  createEffect(
    on(
      signedIn,
      (authenticated) => {
        if (authenticated) return;
        voice.stopVad();
        cancelVoice();
      },
      { defer: true },
    ),
  );

  createEffect(() => {
    if (hideChatDrawer() && chatOpen()) {
      setChatOpen(false);
    }
  });

  const chatUiVisible = () =>
    (currentPath() === "/chat" && security.session()?.authenticated === true) ||
    chatDrawerOpen();

  createEffect(
    on(
      chatUiVisible,
      (visible) => {
        if (!visible) {
          cancelVoice();
        }
      },
      { defer: true },
    ),
  );

  createEffect(() => {
    if (typeof document !== "undefined") {
      document.title = titleForPath(currentPath());
    }
  });

  const isFullViewportView = () => currentPath() === "/chat";

  const activeSecurityBadge = createMemo<{
    count: number;
    severity: NonNullable<SecurityDotState["severity"]>;
  } | null>(
    () => {
      const dot = security.dot();
      if (!dot.active || dot.count <= 0) return null;
      return { count: dot.count, severity: dot.severity ?? "info" };
    },
    null,
    {
      equals: (prev, next) =>
        prev === next ||
        (prev !== null &&
          next !== null &&
          prev.count === next.count &&
          prev.severity === next.severity),
    },
  );

  const navItems = createMemo<NavItem[]>(() => {
    const badge = activeSecurityBadge();
    const securityItem: NavItem = badge
      ? {
          href: "/security",
          label: "Security",
          icon: IconShield,
          match: "exact",
          badge: (
            <Badge
              variant={severityBadgeVariant(badge.severity)}
              class="px-1.5 py-0 font-mono text-[10px] tabular-nums"
            >
              {badge.count}
            </Badge>
          ),
        }
      : {
          href: "/security",
          label: "Security",
          icon: IconShield,
          match: "exact",
        };
    return [...STATIC_NAV_PREFIX, securityItem, ...STATIC_NAV_SUFFIX];
  });

  const renderProtectedFallback = (): JSX.Element => (
    <Show
      when={!security.loading() && security.error()}
      fallback={
        <Show when={security.session() === null}>
          <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 px-4 py-6 md:px-6" aria-busy="true">
            <Skeleton class="h-10 w-56 rounded-lg" />
            <Skeleton class="h-48 w-full rounded-xl" />
          </div>
        </Show>
      }
    >
      {(msg) => (
        <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 px-4 py-6 md:px-6">
          <Alert variant="destructive" class="flex-row flex-wrap items-center justify-between gap-3">
            <VStack gap="xs">
              <AlertTitle>Unable to check security session</AlertTitle>
              <AlertDescription>{msg()}</AlertDescription>
            </VStack>
            <Button
              variant="outline"
              size="sm"
              onClick={() => void security.retry()}
            >
              <IconRefresh size={14} />
              <span>Retry</span>
            </Button>
          </Alert>
        </div>
      )}
    </Show>
  );

  return (
    <>
      <AppShell
        layout="header"
        mobileNav="bottom-bar"
        navVariant="tabs"
        fillViewport={isFullViewportView()}
        currentPath={currentPath()}
        link={AppLink}
        nav={navItems()}
        brand={
          <AppLink
            href="/"
            class="inline-flex shrink-0 items-center gap-2 rounded-md font-semibold tracking-tight text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <img
              src="/favicon.svg"
              alt=""
              width="20"
              height="20"
              class="size-5 shrink-0 rounded"
            />
            <span>Basho</span>
            <Show when={security.session()?.demo}>
              <Badge
                variant="info"
                class="px-1.5 py-0 text-[10px] font-semibold tracking-wider"
              >
                DEMO
              </Badge>
            </Show>
          </AppLink>
        }
        statusStrip={
          <Show when={showStatusStrip()}>
            <SystemStatusStrip
              telemetry={telemetry}
              variant="compact"
              onClick={() => navigate("/")}
              class="hidden xl:inline-flex"
            />
          </Show>
        }
        headerActions={<ThemeSwitcher align="end" />}
      >
        <Switch
          fallback={
            <div class="mx-auto flex min-h-[60vh] w-full max-w-2xl items-center justify-center px-4 py-12">
              <EmptyState
                icon={<IconMonitor size={24} />}
                title="Page not found"
                description="The requested route does not exist."
                action={<Button onClick={() => navigate("/")}>Go to Resources</Button>}
              />
            </div>
          }
        >
          <Match when={currentPath() === "/"}>
            <ResourcesView
              telemetry={telemetry}
              reconnecting={telemetryStreamState().reconnecting}
              streamError={telemetryStreamState().error}
              demo={security.session()?.demo}
            />
          </Match>
          <Match when={currentPath() === "/services"}>
            <ServicesView security={security} authorizedFetch={authorizedFetch} />
          </Match>
          <Match when={currentPath() === "/security/login"}>
            <SecurityLoginView security={security} />
          </Match>
          <Match when={currentPath() === "/security"}>
            <Show
              when={security.session()?.authenticated === true}
              fallback={renderProtectedFallback()}
            >
              <SecurityView
                security={security}
                onOpenAuditorChat={() => setChatOpen(true)}
                onOpenSecuritySettings={() => {
                  setSettingsTab("security");
                  navigate("/settings");
                }}
              />
            </Show>
          </Match>
          <Match when={currentPath() === "/chat"}>
            <Show
              when={security.session()?.authenticated === true}
              fallback={renderProtectedFallback()}
            >
              <ChatView
                chat={auditorChat}
                voice={voice}
                onCancelVoice={cancelVoice}
                composerDraft={composerDraft}
                onComposerDraftChange={setComposerDraft}
                onSendMessage={handleSendChatMessage}
                authorizedFetch={authorizedFetch}
                hostLabel={security.view()?.hostLabel}
              />
            </Show>
          </Match>
          <Match when={currentPath() === "/settings"}>
            <Show
              when={security.session()?.authenticated === true}
              fallback={renderProtectedFallback()}
            >
              <SettingsView
                security={security}
                authorizedFetch={authorizedFetch}
                voice={voice}
                activeTab={settingsTab}
                onTabChange={setSettingsTab}
              />
            </Show>
          </Match>
        </Switch>
      </AppShell>

      <FloatingVadButton
        controller={voice}
        // On /chat it would cover the history list; the composer there has its own VAD toggle.
        hidden={!signedIn() || currentPath() === "/chat"}
        {...(signedIn() ? {} : { shortcut: false as const })}
      />
      <ChatLauncher
        hidden={hideChatDrawer()}
        open={chatOpen()}
        onOpen={() => setChatOpen(true)}
        label="Open Basho Assistant"
        storageKey="basho-chat-launcher-pos"
      />
      <ChatSidebar
        open={chatDrawerOpen()}
        mode="push"
        maxWidth={chatSidebarMaxWidth()}
        onWidthChange={setChatSidebarWidth}
        onClose={() => setChatOpen(false)}
        title="Basho Assistant"
        expandHref="/chat"
        link={AppLink}
        onNewChat={handleNewChat}
      >
        <ChatPanel
          chat={auditorChat}
          variant="drawer"
          showUsage
          onSend={handleSendChatMessage}
          suggestions={AUDITOR_CHAT_SUGGESTIONS}
          emptyState={
            <div class="grid max-w-xs justify-items-center gap-2">
              <IconShield size={24} class="text-primary" />
              <p class="text-sm font-semibold text-foreground">
                Ask Basho Assistant
              </p>
              <p class="text-xs text-muted-foreground">
                Ask about system performance, services, Tailscale &amp; network, security &amp; firewall containment, or settings and prompt adjustments.
              </p>
            </div>
          }
          composer={{
            value: composerDraft(),
            onInput: setComposerDraft,
            voice: voice.composerVoice(),
            placeholder: "Ask about system performance, services, Tailscale, security, firewall, or settings...",
          }}
        />
      </ChatSidebar>
      <Toaster placement="bottom-right" />
    </>
  );
}

export function App(): JSX.Element {
  if (typeof localStorage !== "undefined") migrateChatPreferences(localStorage);

  return (
    <PelenApiProvider apiBase="/api">
      <ChatSettingsProvider
        storageKey={CHAT_PREFERENCES_STORAGE_KEY}
        defaults={{ vadEnabled: true }}
      >
        <AppContent />
      </ChatSettingsProvider>
    </PelenApiProvider>
  );
}
