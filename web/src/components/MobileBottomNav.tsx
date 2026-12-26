import { For, Show, type JSX } from "solid-js";
import { Badge, cn } from "@pelen/kit/ui";
import { severityBadgeVariant } from "../lib/format";
import { AppLink } from "../lib/router";
import type { SecurityDotState } from "../lib/types";
import { HEADER_NAV_ITEMS, resolveHeaderNavValue } from "./AppHeader";

export interface MobileBottomNavProps {
  currentPath: string;
  securityDot: SecurityDotState;
}

export function MobileBottomNav(props: MobileBottomNavProps): JSX.Element {
  const activeValue = () => resolveHeaderNavValue(props.currentPath);

  return (
    <nav
      aria-label="Mobile navigation"
      class="sticky bottom-0 z-30 shrink-0 border-t border-border bg-card/95 pb-[env(safe-area-inset-bottom)] backdrop-blur supports-[backdrop-filter]:bg-card/80 md:hidden"
    >
      <div class="grid h-16 grid-cols-5 items-stretch px-1">
        <For each={HEADER_NAV_ITEMS}>
          {(item) => {
            const Icon = item.icon;
            const isActive = () => activeValue() === item.href;
            return (
              <AppLink
                href={item.href}
                aria-current={isActive() ? "page" : undefined}
                class={cn(
                  "flex min-w-0 flex-col items-center justify-center gap-1 rounded-md px-1 py-1.5 text-[11px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  isActive()
                    ? "text-primary"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <span
                  class={cn(
                    "relative inline-flex h-7 w-12 items-center justify-center rounded-full transition-colors",
                    isActive() && "bg-primary/12",
                  )}
                >
                  <Icon size={18} class="shrink-0" />
                  <Show
                    when={
                      item.href === "/security" &&
                      props.securityDot.active &&
                      props.securityDot.count > 0
                    }
                  >
                    <Badge
                      variant={severityBadgeVariant(
                        props.securityDot.severity ?? "info",
                      )}
                      class="absolute -top-1 -right-1 min-w-4 justify-center px-1 py-0 font-mono text-[9px] leading-tight tabular-nums"
                    >
                      {props.securityDot.count}
                    </Badge>
                  </Show>
                </span>
                <span class="max-w-full truncate leading-none">{item.label}</span>
              </AppLink>
            );
          }}
        </For>
      </div>
    </nav>
  );
}
