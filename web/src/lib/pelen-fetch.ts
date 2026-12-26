import type { ChatSessionSummary, UiMessage } from "@pelen/kit/chat";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export interface CsrfSessionSource {
  csrfToken: () => string | null;
  refreshSession: () => Promise<{ csrfToken: string | null } | null>;
}

export function createAuthorizedPelenFetch(security: CsrfSessionSource): typeof fetch {
  const authorizedFetch = async (
    input: Parameters<typeof fetch>[0],
    init?: RequestInit,
  ): Promise<Response> => {
    const method = (
      init?.method ??
      (input instanceof Request ? input.method : "GET")
    ).toUpperCase();

    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );

    if (!SAFE_METHODS.has(method)) {
      let token = security.csrfToken();
      if (!token) {
        const refreshed = await security.refreshSession();
        token = refreshed?.csrfToken ?? security.csrfToken();
      }
      if (token && !headers.has("x-csrf-token")) {
        headers.set("X-CSRF-Token", token);
      }
    }

    const response = await fetch(input, {
      ...init,
      credentials: "same-origin",
      headers,
    });

    if (response.status === 401) {
      void security.refreshSession();
    }

    return response;
  };

  return authorizedFetch as typeof fetch;
}

export interface ChatSessionDetail {
  id: string;
  messages: UiMessage[];
}

export interface ChatSessionsApi {
  listSessions(): Promise<ChatSessionSummary[]>;
  getSession(id: string): Promise<ChatSessionDetail | null>;
  renameSession(id: string, title: string): Promise<boolean>;
  deleteSession(id: string): Promise<boolean>;
}

export function createChatSessionsApi(authorizedFetch: typeof fetch): ChatSessionsApi {
  return {
    async listSessions(): Promise<ChatSessionSummary[]> {
      const res = await authorizedFetch("/api/chat/sessions", {
        method: "GET",
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        throw new Error(`Failed to list chat sessions (HTTP ${res.status})`);
      }
      const data = (await res.json()) as { sessions?: ChatSessionSummary[] } | ChatSessionSummary[];
      return Array.isArray(data) ? data : (data.sessions ?? []);
    },

    async getSession(id: string): Promise<ChatSessionDetail | null> {
      const res = await authorizedFetch(`/api/chat/sessions/${encodeURIComponent(id)}`, {
        method: "GET",
        headers: { Accept: "application/json" },
      });
      if (res.status === 404) return null;
      if (!res.ok) {
        throw new Error(`Failed to load chat session (HTTP ${res.status})`);
      }
      const data = (await res.json()) as ChatSessionDetail;
      return {
        id: data.id,
        messages: (data.messages ?? []).map((msg) => ({
          ...msg,
          parts: msg.parts.map((part) =>
            part.type === "tool" ? { ...part, args: part.args } : part,
          ),
        })),
      };
    },

    async renameSession(id: string, title: string): Promise<boolean> {
      const res = await authorizedFetch(`/api/chat/sessions/${encodeURIComponent(id)}`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ title }),
      });
      if (res.status === 404) return false;
      if (!res.ok) {
        throw new Error(`Failed to rename chat session (HTTP ${res.status})`);
      }
      return true;
    },

    async deleteSession(id: string): Promise<boolean> {
      const res = await authorizedFetch(`/api/chat/sessions/${encodeURIComponent(id)}`, {
        method: "DELETE",
        headers: { Accept: "application/json" },
      });
      if (res.status === 404) return false;
      if (!res.ok) {
        throw new Error(`Failed to delete chat session (HTTP ${res.status})`);
      }
      return true;
    },
  };
}
