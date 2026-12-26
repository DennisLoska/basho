import { createEffect, createResource, createSignal, on, onCleanup, type JSX } from "solid-js";
import {
  Button,
  ChatPanel,
  ChatSessionList,
  IconPlus,
  IconShield,
  toast,
  type PelenChat,
} from "@pelen/kit/ui";
import { createChatSessionsApi } from "../lib/pelen-fetch";

export const AUDITOR_CHAT_SUGGESTIONS: string[] = [
  "Summarize the latest security findings and warnings",
  "Which processes and ports are currently exposed?",
  "Explain the AI investigation trail and verdict",
  "Are there any pending containment proposals or active leases?",
];

export interface ChatViewProps {
  chat: PelenChat;
  authorizedFetch: typeof fetch;
  hostLabel?: string;
}

export function ChatView(props: ChatViewProps): JSX.Element {
  const sessionsApi = createChatSessionsApi(props.authorizedFetch);
  const [historyOpen, setHistoryOpen] = createSignal(false);
  const [selecting, setSelecting] = createSignal(false);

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

  const startNewChat = (): void => {
    requestSeq += 1;
    setSelecting(false);
    setHistoryOpen(false);
    props.chat.reset();
  };

  const handleSelectSession = async (id: string): Promise<void> => {
    if (props.chat.sessionId() === id) {
      setHistoryOpen(false);
      return;
    }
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
    <div class="flex h-[calc(100dvh-3.5rem)] min-h-0 flex-col md:h-dvh xl:flex-row">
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
        class="min-h-0 w-full flex-1 flex-col border-r border-border bg-card/40 xl:flex xl:w-72 xl:flex-none"
        classList={{ hidden: !historyOpen(), flex: historyOpen() }}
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
          loading={sessions.state === "pending" || selecting()}
        />
      </aside>

      <div
        class="min-h-0 min-w-0 flex-1 xl:block"
        classList={{ hidden: historyOpen() }}
      >
        <ChatPanel
          chat={props.chat}
          variant="page"
          showUsage
          title={
            <span class="inline-flex items-center gap-2">
              <IconShield size={16} class="text-primary" />
              <span>Security Auditor</span>
            </span>
          }
          suggestions={AUDITOR_CHAT_SUGGESTIONS}
          emptyState={
            <div class="grid max-w-md justify-items-center gap-3">
              <IconShield size={32} class="text-primary" />
              <p class="text-xl font-semibold text-foreground">
                Ask the Security Auditor
              </p>
              <p class="text-sm text-muted-foreground">
                Inspect findings, exposed ports, listening processes, warnings, and containment proposals
                {props.hostLabel ? ` on ${props.hostLabel}` : ""}.
              </p>
            </div>
          }
          composer={{
            disabled: selecting(),
            placeholder: "Ask about findings, processes, warnings, exposure, or proposals...",
          }}
        />
      </div>
    </div>
  );
}
