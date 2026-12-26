import { For, Show, type Component, type JSX } from "solid-js";
import {
  Badge,
  IconCpu,
  IconMessage,
  IconServer,
  IconShield,
  IconSliders,
  SystemStatusStrip,
  Tabs,
  TabsList,
  TabsTrigger,
  ThemeSwitcher,
  type SystemTelemetryController,
} from "@pelen/kit/ui";
import { severityBadgeVariant } from "../lib/format";
import { AppLink } from "../lib/router";
import type { SecurityDotState } from "../lib/types";

export interface HeaderNavItem {
  href: "/" | "/services" | "/security" | "/chat" | "/settings";
  label: string;
  icon: Component<{ size?: number; class?: string }>;
}

export const HEADER_NAV_ITEMS: readonly HeaderNavItem[] = [
  { href: "/", label: "Resources", icon: IconCpu },
  { href: "/services", label: "Services", icon: IconServer },
  { href: "/security", label: "Security", icon: IconShield },
  { href: "/chat", label: "Chat", icon: IconMessage },
  { href: "/settings", label: "Settings", icon: IconSliders },
];

export function resolveHeaderNavValue(path: string): string {
  switch (path) {
    case "/":
    case "/services":
    case "/security":
    case "/chat":
    case "/settings":
      return path;
    default:
      return "";
  }
}

export interface AppHeaderProps {
  currentPath: string;
  telemetry: SystemTelemetryController;
  securityDot: SecurityDotState;
  demo?: boolean;
  onNavigate: (path: string) => void;
}

export function AppHeader(props: AppHeaderProps): JSX.Element {
  const activeValue = () => resolveHeaderNavValue(props.currentPath);

  return (
    <header class="sticky top-0 z-30 shrink-0 border-b border-border bg-card/95 backdrop-blur supports-[backdrop-filter]:bg-card/80">
      <div class="flex min-h-14 w-full flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2 sm:px-6 xl:flex-nowrap xl:py-0">
        <AppLink
          href="/"
          class="order-1 inline-flex shrink-0 items-center gap-2 rounded-md font-semibold tracking-tight text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <img
            src="/favicon.svg"
            alt=""
            width="20"
            height="20"
            class="size-5 shrink-0 rounded"
          />
          <span>Basho</span>
          <Show when={props.demo}>
            <Badge
              variant="info"
              class="px-1.5 py-0 text-[10px] font-semibold tracking-wider"
            >
              DEMO
            </Badge>
          </Show>
        </AppLink>

        <nav
          aria-label="Main navigation"
          class="order-3 hidden w-full min-w-0 md:block xl:order-2 xl:w-auto"
        >
          <Tabs
            value={activeValue()}
            onChange={(value) => {
              if (value && value !== props.currentPath) {
                props.onNavigate(value);
              }
            }}
            class="w-full xl:w-auto"
          >
            <TabsList class="w-full justify-start xl:w-auto">
              <For each={HEADER_NAV_ITEMS}>
                {(item) => {
                  const Icon = item.icon;
                  return (
                    <TabsTrigger
                      value={item.href}
                      touchTarget="compact"
                      class="gap-1.5"
                    >
                      <Icon size={14} class="shrink-0" />
                      <span>{item.label}</span>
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
                          class="px-1.5 py-0 font-mono text-[10px] tabular-nums"
                        >
                          {props.securityDot.count}
                        </Badge>
                      </Show>
                    </TabsTrigger>
                  );
                }}
              </For>
            </TabsList>
          </Tabs>
        </nav>

        <div class="order-2 ml-auto flex shrink-0 items-center gap-2 sm:gap-3 xl:order-3">
          <SystemStatusStrip
            telemetry={props.telemetry}
            variant="compact"
            onClick={() => props.onNavigate("/")}
            class="hidden sm:inline-flex"
          />
          <ThemeSwitcher align="end" />
        </div>

        <div class="order-4 w-full sm:hidden">
          <SystemStatusStrip
            telemetry={props.telemetry}
            variant="compact"
            onClick={() => props.onNavigate("/")}
            class="w-full justify-between"
          />
        </div>
      </div>
    </header>
  );
}
