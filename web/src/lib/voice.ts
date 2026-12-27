import { transcribeChatAudio } from "@pelen/kit/chat";
import type {
  VoiceMode,
  VoiceTranscribeAudioContext,
  VoiceTranscriptionResult,
} from "@pelen/kit/ui";

export function appendTranscript(current: string, transcript: string): string {
  const next = transcript.trim();
  if (next.length === 0) return current;
  if (current.trim().length === 0) return next;
  return /\s$/.test(current) ? `${current}${next}` : `${current} ${next}`;
}

export interface VoiceTranscriptMerger {
  apply(currentDraft: string, text: string, mode: VoiceMode): string;
  resetSession(): void;
}

/**
 * Merges incoming voice transcripts into a controlled chat composer draft.
 *
 * In `"browser"` mode, `@pelen/kit/ui`'s continuous Web Speech recognizer emits the
 * cumulative finalized session transcript on each utterance rather than only the new
 * phrase. Tracking the pre-session base draft prevents earlier phrases from duplicating
 * across utterances, while `"provider"` and `"local"` modes append once per recording.
 */
export function createVoiceTranscriptMerger(): VoiceTranscriptMerger {
  let browserBaseDraft: string | null = null;
  let lastBrowserCombined: string | null = null;
  let lastBrowserText = "";

  const resetSession = (): void => {
    browserBaseDraft = null;
    lastBrowserCombined = null;
    lastBrowserText = "";
  };

  return {
    apply(currentDraft: string, text: string, mode: VoiceMode): string {
      const next = text.trim();
      if (next.length === 0) return currentDraft;

      if (mode === "browser") {
        if (lastBrowserText.length > 0 && next === lastBrowserText) {
          return currentDraft;
        }
        if (browserBaseDraft !== null && currentDraft === lastBrowserCombined) {
          const combined = appendTranscript(browserBaseDraft, next);
          lastBrowserCombined = combined;
          lastBrowserText = next;
          return combined;
        }
        if (
          lastBrowserText.length > 0 &&
          next.startsWith(lastBrowserText) &&
          next.length > lastBrowserText.length
        ) {
          const delta = next.slice(lastBrowserText.length).trim();
          const combined = appendTranscript(currentDraft, delta);
          browserBaseDraft = null;
          lastBrowserCombined = combined;
          lastBrowserText = next;
          return combined;
        }
        browserBaseDraft = currentDraft;
        const combined = appendTranscript(browserBaseDraft, next);
        lastBrowserCombined = combined;
        lastBrowserText = next;
        return combined;
      }

      resetSession();
      return appendTranscript(currentDraft, next);
    },
    resetSession,
  };
}

export function createProviderTranscriber(
  authorizedFetch: typeof fetch,
  apiBase = "/api",
): (blob: Blob, context: VoiceTranscribeAudioContext) => Promise<VoiceTranscriptionResult> {
  return async (blob, context) => {
    const result = await transcribeChatAudio(blob, {
      apiBase,
      language: context.language,
      // Use raw audio upload so Bun's multipart parser never rewrites *.webm MIME
      // types from audio/webm to video/webm on server-side MediaRecorder uploads.
      mode: "raw",
      signal: context.signal,
      fetch: authorizedFetch,
    });
    return {
      text: result.text,
      ...(result.language !== undefined ? { language: result.language } : {}),
    };
  };
}
