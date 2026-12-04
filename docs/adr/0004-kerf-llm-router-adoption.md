# Kerf LLM router adoption for the security AI analyst

Basho previously routed AI security investigations through a local OpenCode 2.x harness (`opencode-harness` via `ai-sdk-provider-opencode-sdk`) using prompt-emulated tool calling, or a single direct OpenAI-compatible HTTP client targeting the legacy `/zen/go/v1` endpoint. That left Basho dependent on a local OpenCode server process, lacked native JSON-schema tool calling by default, had no automatic quota/rate-limit fallback to OpenAI or Anthropic, and could not share cooldown state across processes.

**Considered Options:**
- Retain `opencode-harness` alongside a hand-rolled fallback client: rejected because it preserves unused local-server lifecycle complexity, prompt-emulated tool calls, and duplicated retry/cooldown logic.
- Replace `AiAnalyst`'s internal message/tool types with `kerf` types directly: rejected because it widens the blast radius into investigation orchestration and hundreds of existing `EvidenceBroker`/`AiAnalyst` unit tests.
- Adopt `kerf` (`v0.1.0`) behind the existing `AiProviderClient` seam (`src/security/ai-provider.ts`): chosen to keep the analyst trust boundary unchanged while delegating OpenCode Go (`/inference/go/{openai,anthropic}/v1`), OpenAI, and Anthropic routing, allowlists, structured-output capability negotiation, and daemonless `fileCooldownStore()` persistence to `kerf`.

**Consequences:**
- OpenCode Go subscription inference (`deepseek-v4.1-flash`, reading `OPENCODE_API_KEY` or `~/.local/share/opencode/auth.json`) is the default primary route; optional `OPENAI_API_KEY` (`gpt-6-luna`, allowlisting `gpt-6.2-sol`) and `ANTHROPIC_API_KEY` (`claude-haiku-5-5`, allowlisting `claude-sonnet-5-5` and `claude-opus-5-5`) enable automatic quota/transient fallback.
- Every built-in provider routes through Basho's per-origin SSRF-guarded `fetch` (`redirect: "error"`), classifying destination-policy violations as `KerfError("policy")` so routing terminates immediately without fallback.
- Tool-free final verdict turns use `router.completeObject` (`modes: ["json_object", "prompt"]`), preserving `json_object` on OpenAI-chat transports while seamlessly negotiating prompt-mode JSON when falling back to Anthropic.
- Operators who want OpenCode Go quota exhaustion to trigger fallback rather than prepaid billing must disable Extra Usage in the OpenCode Console.
