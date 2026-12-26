import { createEffect, createSignal, onCleanup, Show, type JSX } from "solid-js";
import {
  Alert,
  AlertDescription,
  AlertTitle,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  Field,
  IconLock,
  Input,
} from "@pelen/kit/ui";
import { navigate } from "../lib/router";
import type { SecurityStore } from "../stores/security";

export interface SecurityLoginViewProps {
  security: SecurityStore;
}

export function SecurityLoginView(props: SecurityLoginViewProps): JSX.Element {
  const [token, setToken] = createSignal("");
  const [error, setError] = createSignal<string | null>(null);
  const [retryRemainingSec, setRetryRemainingSec] = createSignal<number>(0);
  const [submitting, setSubmitting] = createSignal(false);

  let retryTimer: ReturnType<typeof setInterval> | null = null;

  const clearRetryTimer = (): void => {
    if (retryTimer !== null) {
      clearInterval(retryTimer);
      retryTimer = null;
    }
  };

  onCleanup(clearRetryTimer);

  createEffect(() => {
    const sess = props.security.session();
    if (!sess) return;
    if (sess.authenticated || !sess.tokenConfigured) {
      navigate("/security", { replace: true });
    }
  });

  const startRetryCountdown = (seconds: number): void => {
    clearRetryTimer();
    const initial = Math.max(0, Math.ceil(seconds));
    setRetryRemainingSec(initial);
    if (initial <= 0) return;
    retryTimer = setInterval(() => {
      setRetryRemainingSec((prev) => {
        if (prev <= 1) {
          clearRetryTimer();
          return 0;
        }
        return prev - 1;
      });
    }, 1_000);
  };

  const onSubmit = async (event: SubmitEvent): Promise<void> => {
    event.preventDefault();
    const trimmed = token().trim();
    if (!trimmed) {
      setError("Access token is required.");
      return;
    }
    setSubmitting(true);
    setError(null);
    const result = await props.security.submitLogin(trimmed);
    setSubmitting(false);
    if (!result.ok) {
      setError(result.error ?? "Authentication failed.");
      if (result.retryAfterSec !== undefined && result.retryAfterSec > 0) {
        startRetryCountdown(result.retryAfterSec);
      }
      return;
    }
    clearRetryTimer();
    setRetryRemainingSec(0);
    setToken("");
  };

  return (
    <div class="mx-auto flex min-h-[70vh] w-full max-w-md items-center justify-center px-4 py-10">
      <Card class="w-full">
        <form onSubmit={onSubmit}>
          <CardHeader>
            <div class="mb-2 flex size-10 items-center justify-center rounded-lg bg-primary/10 text-primary">
              <IconLock size={20} />
            </div>
            <CardTitle>Security Authentication</CardTitle>
            <CardDescription>
              Enter your operator <code class="font-mono text-xs">BASHO_AUTH_TOKEN</code> to
              access host security controls.
            </CardDescription>
          </CardHeader>
          <CardContent class="flex flex-col gap-4">
            <Show when={error()}>
              {(msg) => (
                <Alert variant="destructive">
                  <AlertTitle>Sign-in failed</AlertTitle>
                  <AlertDescription>
                    <p>{msg()}</p>
                    <Show when={retryRemainingSec() > 0}>
                      <p class="mt-1 font-mono text-xs tabular-nums">
                        Retry-After: {retryRemainingSec()}s remaining
                      </p>
                    </Show>
                  </AlertDescription>
                </Alert>
              )}
            </Show>
            <Field
              label="Access Token"
              description="Issues a same-origin HttpOnly session cookie."
            >
              {(field) => (
                <Input
                  id={field.id}
                  name="token"
                  type="password"
                  autocomplete="current-password"
                  placeholder="Enter operator token"
                  required
                  aria-describedby={field.describedBy}
                  invalid={field.invalid || Boolean(error())}
                  disabled={submitting() || retryRemainingSec() > 0}
                  value={token()}
                  onInput={(e) => setToken(e.currentTarget.value)}
                />
              )}
            </Field>
          </CardContent>
          <CardFooter class="justify-end">
            <Button
              type="submit"
              loading={submitting()}
              disabled={retryRemainingSec() > 0}
              class="w-full sm:w-auto"
            >
              {retryRemainingSec() > 0
                ? `Wait ${retryRemainingSec()}s`
                : "Unlock Security"}
            </Button>
          </CardFooter>
        </form>
      </Card>
    </div>
  );
}
