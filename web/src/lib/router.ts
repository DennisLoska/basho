import { createSignal, mergeProps, onCleanup, onMount } from "solid-js";
import { createDynamic } from "solid-js/web";
import type { ShellLink } from "@pelen/kit/ui";

export type AppRoute =
  | "/"
  | "/services"
  | "/security"
  | "/security/login"
  | "/chat"
  | "/settings";

function normalizePathname(raw: string): string {
  const cleaned = raw.replace(/[?#].*$/, "").replace(/\/+$/, "");
  return cleaned.length > 0 ? cleaned : "/";
}

const [pathname, setPathname] = createSignal<string>(
  typeof window !== "undefined" ? normalizePathname(window.location.pathname) : "/",
);

export function currentPath(): string {
  return pathname();
}

export function navigate(to: string, opts?: { replace?: boolean }): void {
  if (typeof window === "undefined") return;
  const target = normalizePathname(to);
  if (target === pathname() && !opts?.replace) return;
  if (opts?.replace) {
    window.history.replaceState(null, "", target);
  } else {
    window.history.pushState(null, "", target);
  }
  setPathname(target);
}

export function useHistorySync(): void {
  onMount(() => {
    const onPopState = () => {
      setPathname(normalizePathname(window.location.pathname));
    };
    window.addEventListener("popstate", onPopState);
    onCleanup(() => window.removeEventListener("popstate", onPopState));
  });
}

export const AppLink: ShellLink = (props) =>
  createDynamic(
    () => "a",
    mergeProps(props, {
      onClick: (event: MouseEvent) => {
        props.onClick?.(event);
        if (
          event.defaultPrevented ||
          event.button !== 0 ||
          event.metaKey ||
          event.ctrlKey ||
          event.shiftKey ||
          event.altKey
        ) {
          return;
        }
        if (props.href.startsWith("/") && !props.href.startsWith("//")) {
          event.preventDefault();
          navigate(props.href);
        }
      },
    }),
  );
