import { createEffect, createResource, createSignal, on, onCleanup, type Accessor, type JSX } from "solid-js";
import type { ChatAttachmentRef } from "@pelen/kit/chat";
import {
  Button,
  ChatPanel,
  ChatSessionList,
  cn,
  IconPlus,
  IconShield,
  toast,
  type PelenChat,
  type VoiceController,
} from "@pelen/kit/ui";
import { createChatSessionsApi } from "../lib/pelen-fetch";

export const AUDITOR_CHAT_SUGGESTIONS: string[] = [
  "Check CPU, memory, GPU, disk, and OS performance",
  "List services status and flag any that need a restart",
  "Check Tailscale status and exposed network ports",
  "Summarize latest security findings and posture",
  "Show firewall status, containment leases, and proposals",
  "Review security settings, AI model, and audit prompt",
];

export interface ChatViewProps {
  chat: PelenChat;
  voice?: VoiceController;
  onCancelVoice?: () => void;
  composerDraft?: Accessor<string>;
  onComposerDraftChange?: (value: string) => void;
  onSendMessage?: (text: string, attachments?: ChatAttachmentRef[]) => void;
  authorizedFetch: typeof fetch;
  hostLabel?: string;
}

const HISTORY_COLLAPSED_STORAGE_KEY = "basho-chat-history-collapsed";

function readInitialHistoryCollapsed(): boolean {
  try {
    return typeof localStorage !== "undefined" &&
      localStorage.getItem(HISTORY_COLLAPSED_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function ChatView(props: ChatViewProps): JSX.Element {
  const sessionsApi = createChatSessionsApi(props.authorizedFetch);
  const [historyOpen, setHistoryOpen] = createSignal(false);
  const [historyCollapsed, setHistoryCollapsed] = createSignal(readInitialHistoryCollapsed());
  const [selecting, setSelecting] = createSignal(false);

  const handleCollapsedChange = (next: boolean): void => {
    if (historyOpen()) {
      if (next) setHistoryOpen(false);
      return;
    }
    setHistoryCollapsed(next);
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(HISTORY_COLLAPSED_STORAGE_KEY, next ? "1" : "0");
      }
    } catch {
      // Ignore storage quota or privacy-mode failures.
    }
  };

  const [sessions, { refetch }] = createResource(async () => {
    try {
      return await sessionsApi.listSessions();
    } catch {
      return [];
    }
  });

  const streaming = () => props.chat.status() === "streaming";
  let requestSeq = 0;
  onCleanup(() => {
    requestSeq += 1;
  });

  createEffect(
    on(
      streaming,
      (active) => {
        if (!active) {
          void refetch();
        }
      },
      { defer: true },
    ),
  );

  const cancelActiveVoice = (): void => {
    if (props.onCancelVoice) {
      props.onCancelVoice();
      return;
    }
    props.voice?.cancel();
  };

  const startNewChat = (): void => {
    requestSeq += 1;
    setSelecting(false);
    setHistoryOpen(false);
    cancelActiveVoice();
    props.chat.reset();
  };

  const handleSelectSession = async (id: string): Promise<void> => {
    if (props.chat.sessionId() === id) {
      setHistoryOpen(false);
      return;
    }
    cancelActiveVoice();
    const seq = ++requestSeq;
    setSelecting(true);
    try {
      const detail = await sessionsApi.getSession(id);
      if (seq !== requestSeq) return;
      if (detail === null) {
        toast({ title: "Conversation no longer available", variant: "warning" });
        void refetch();
      } else {
        props.chat.loadSession(detail.id, detail.messages);
        setHistoryOpen(false);
      }
    } catch (err) {
      if (seq !== requestSeq) return;
      toast({
        title: "Unable to load conversation",
        description: err instanceof Error ? err.message : "Request failed.",
        variant: "destructive",
      });
    } finally {
      if (seq === requestSeq) {
        setSelecting(false);
      }
    }
  };

  const handleRenameSession = async (id: string, title: string): Promise<void> => {
    const renamed = await sessionsApi.renameSession(id, title);
    if (!renamed) {
      toast({ title: "Conversation no longer available", variant: "warning" });
    }
    await refetch();
  };

  const handleDeleteSession = async (id: string): Promise<void> => {
    try {
      await sessionsApi.deleteSession(id);
      if (id === props.chat.sessionId()) {
        startNewChat();
      }
      await refetch();
    } catch (err) {
      toast({
        title: "Unable to delete conversation",
        description: err instanceof Error ? err.message : "Request failed.",
        variant: "destructive",
      });
    }
  };

  const handleBulkDelete = async (ids: string[]): Promise<void> => {
    const results = await Promise.allSettled(
      ids.map((id) => sessionsApi.deleteSession(id)),
    );
    const activeId = props.chat.sessionId();
    if (
      activeId &&
      ids.some((id, idx) => id === activeId && results[idx]?.status === "fulfilled")
    ) {
      startNewChat();
    }
    await refetch();
  };

  return (
    <div class="flex min-h-0 flex-1 flex-col xl:flex-row">
      <div class="flex shrink-0 items-center justify-between gap-2 border-b border-border px-4 py-3 xl:hidden">
        <Button
          size="sm"
          variant="outline"
          aria-expanded={historyOpen()}
          onClick={() => setHistoryOpen((prev) => !prev)}
        >
          {historyOpen() ? "Back to chat" : "History"}
        </Button>
        <Button size="sm" onClick={startNewChat}>
          <IconPlus size={14} />
          <span>New Chat</span>
        </Button>
      </div>

      <aside
        class="min-h-0 w-full flex-1 flex-col border-border bg-card/40 transition-[width] duration-150 xl:flex xl:flex-none"
        classList={{
          hidden: !historyOpen(),
          flex: historyOpen(),
          "xl:w-72 xl:border-r": !historyCollapsed(),
          "xl:w-12": historyCollapsed(),
        }}
      >
        <ChatSessionList
          class="min-h-0 flex-1"
          sessions={sessions.latest ?? []}
          activeId={props.chat.sessionId()}
          onSelect={(id) => void handleSelectSession(id)}
          onNew={startNewChat}
          onRename={handleRenameSession}
          onDelete={(id) => void handleDeleteSession(id)}
          onBulkDelete={(ids) => void handleBulkDelete(ids)}
          confirmDelete
          collapsible
          collapsed={!historyOpen() && historyCollapsed()}
          onCollapsedChange={handleCollapsedChange}
          loading={sessions.state === "pending" || selecting()}
        />
      </aside>

      <div
        class={cn(
          "min-h-0 min-w-0 flex-1 flex-col",
          historyOpen() ? "hidden xl:flex" : "flex",
        )}
      >
        <ChatPanel
          chat={props.chat}
          variant="page"
          showUsage
          {...(props.onSendMessage ? { onSend: props.onSendMessage } : {})}
          suggestions={AUDITOR_CHAT_SUGGESTIONS}
          emptyState={
            <div class="grid max-w-md justify-items-center gap-3">
              <IconShield size={32} class="text-primary" />
              <p class="text-xl font-semibold text-foreground">
                Ask Basho Assistant
              </p>
              <p class="text-sm text-muted-foreground">
                Inspect system performance, manage services, check Tailscale &amp; network exposure, review security &amp; firewall containment, and adjust settings or the audit prompt
                {props.hostLabel ? ` on ${props.hostLabel}` : ""}.
              </p>
            </div>
          }
          composer={{
            ...(props.composerDraft ? { value: props.composerDraft() } : {}),
            ...(props.onComposerDraftChange ? { onInput: props.onComposerDraftChange } : {}),
            ...(props.voice ? { voice: props.voice.composerVoice() } : {}),
            disabled: selecting(),
            placeholder: "Ask about system performance, services, Tailscale, security, firewall, or settings...",
          }}
        />
      </div>
    </div>
  );
}
