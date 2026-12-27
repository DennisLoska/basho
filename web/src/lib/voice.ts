import { transcribeChatAudio } from "@pelen/kit/chat";
import type {
  VoiceTranscribeAudioContext,
  VoiceTranscriptionResult,
} from "@pelen/kit/ui";

export function appendTranscript(current: string, transcript: string): string {
  const next = transcript.trim();
  if (next.length === 0) return current;
  if (current.trim().length === 0) return next;
  return /\s$/.test(current) ? `${current}${next}` : `${current} ${next}`;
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
