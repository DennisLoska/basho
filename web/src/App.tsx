import { createEffect, createSignal, Match, Show, Switch, type JSX } from "solid-js";
import { sseTransport } from "@pelen/kit/chat";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Button,
  ChatLauncher,
  ChatPanel,
  ChatSidebar,
  createPelenChat,
  createSystemTelemetry,
  EmptyState,
  IconMonitor,
  IconRefresh,
  IconShield,
  PelenApiProvider,
  Skeleton,
  toast,
  Toaster,
  VStack,
} from "@pelen/kit/ui";
import { AppHeader } from "./components/AppHeader";
import { MobileBottomNav } from "./components/MobileBottomNav";
import { createAuthorizedPelenFetch } from "./lib/pelen-fetch";
import { AppLink, currentPath, navigate, useHistorySync } from "./lib/router";
import {
  createReconnectingTelemetryClient,
  type ReconnectingTelemetryState,
} from "./lib/telemetry";
import { createSecurityStore } from "./stores/security";
import { AUDITOR_CHAT_SUGGESTIONS, ChatView } from "./views/ChatView";
import { ResourcesView } from "./views/ResourcesView";
import { SecurityLoginView } from "./views/SecurityLoginView";
import { SecurityView } from "./views/SecurityView";
import { ServicesView } from "./views/ServicesView";
import { SettingsView, type SettingsTabId } from "./views/SettingsView";

function titleForPath(path: string): string {
  switch (path) {
    case "/":
      return "Resources · Basho";
    case "/services":
      return "Services · Basho";
    case "/security":
      return "Security · Basho";
    case "/chat":
      return "Chat · Basho";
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
  const [settingsTab, setSettingsTab] = createSignal<SettingsTabId>("ai");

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
        title: "Auditor chat error",
        description: err.message,
        variant: "destructive",
      });
    },
  });

  const hideChatDrawer = () =>
    currentPath() === "/chat" ||
    currentPath() === "/security/login" ||
    security.session()?.authenticated !== true;

  createEffect(() => {
    if (hideChatDrawer() && chatOpen()) {
      setChatOpen(false);
    }
  });

  createEffect(() => {
    if (typeof document !== "undefined") {
      document.title = titleForPath(currentPath());
    }
  });

  const isFullViewportView = () => currentPath() === "/chat";

  const renderProtectedFallback = (): JSX.Element => (
    <Show
      when={!security.loading() && security.error()}
      fallback={
        <Show when={security.session() === null}>
          <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 px-4 py-6 sm:px-6" aria-busy="true">
            <Skeleton class="h-10 w-56 rounded-lg" />
            <Skeleton class="h-48 w-full rounded-xl" />
          </div>
        </Show>
      }
    >
      {(msg) => (
        <div class="mx-auto flex w-full max-w-5xl flex-col gap-6 px-4 py-6 sm:px-6">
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
      <div
        class={
          isFullViewportView()
            ? "flex h-dvh flex-col overflow-hidden bg-background text-foreground"
            : "flex min-h-dvh flex-col bg-background text-foreground"
        }
      >
        <AppHeader
          currentPath={currentPath()}
          telemetry={telemetry}
          securityDot={security.dot()}
          demo={security.session()?.demo}
          onNavigate={(path) => navigate(path)}
        />
        <main
          class={
            isFullViewportView()
              ? "flex min-h-0 flex-1 flex-col overflow-hidden"
              : "flex-1"
          }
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
              <ServicesView />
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
                  activeTab={settingsTab}
                  onTabChange={setSettingsTab}
                />
              </Show>
            </Match>
          </Switch>
        </main>
        <MobileBottomNav
          currentPath={currentPath()}
          securityDot={security.dot()}
        />
      </div>

      <ChatLauncher
        hidden={hideChatDrawer()}
        open={chatOpen()}
        onOpen={() => setChatOpen(true)}
        label="Open Security Auditor"
        class="bottom-[calc(4.75rem+env(safe-area-inset-bottom))] md:bottom-4"
      />
      <ChatSidebar
        open={chatOpen() && !hideChatDrawer()}
        onClose={() => setChatOpen(false)}
        title="Security Auditor"
        expandHref="/chat"
        link={AppLink}
        onNewChat={() => auditorChat.reset()}
      >
        <ChatPanel
          chat={auditorChat}
          variant="drawer"
          showUsage
          suggestions={AUDITOR_CHAT_SUGGESTIONS}
          emptyState={
            <div class="grid max-w-xs justify-items-center gap-2">
              <IconShield size={24} class="text-primary" />
              <p class="text-sm font-semibold text-foreground">
                Ask the Security Auditor
              </p>
              <p class="text-xs text-muted-foreground">
                Ask about findings, warnings, exposed ports, processes, or containment proposals.
              </p>
            </div>
          }
          composer={{
            placeholder: "Ask about findings, processes, warnings...",
          }}
        />
      </ChatSidebar>
      <Toaster placement="bottom-right" />
    </>
  );
}

export function App(): JSX.Element {
  return (
    <PelenApiProvider apiBase="/api">
      <AppContent />
    </PelenApiProvider>
  );
}
