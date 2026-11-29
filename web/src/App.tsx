import { Tabs } from "@base-ui/react/tabs";
import {
  type ApiMeta,
  BLACKVEIL_API_VERSION,
  CANONICAL_ERROR_CODES,
  ErrorCodeSchema,
} from "@blackveil/shared";
import {
  Activity,
  Bot,
  Database,
  GitBranch,
  LayoutDashboard,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { MotionConfig, motion } from "motion/react";
import { useState } from "react";

type RouteId = "command-deck" | "traces" | "memory" | "agents" | "safety";

interface NavRoute {
  readonly id: RouteId;
  readonly label: string;
  readonly path: string;
  readonly shortcut: string;
  readonly icon: typeof LayoutDashboard;
}

const NAV_ROUTES: readonly NavRoute[] = [
  { id: "command-deck", label: "Command Deck", path: "/", shortcut: "1", icon: LayoutDashboard },
  { id: "traces", label: "Traces", path: "/traces", shortcut: "2", icon: GitBranch },
  { id: "memory", label: "Memory", path: "/memory", shortcut: "3", icon: Database },
  { id: "agents", label: "Agents", path: "/agents", shortcut: "4", icon: Bot },
  { id: "safety", label: "Safety", path: "/safety", shortcut: "5", icon: ShieldAlert },
];

const BOOTSTRAP_META: ApiMeta = {
  request_id: "req_01JZX8Q4M2K9P7W3N5B6V8C1D0",
  latency_ms: 0,
};

const VALIDATED_GUARD_CODE = ErrorCodeSchema.parse("PANIC_HALT_ACTIVE");

export function App() {
  const [activeRoute, setActiveRoute] = useState<RouteId>("command-deck");
  const [railCollapsed, setRailCollapsed] = useState(false);
  const [panicHalted, setPanicHalted] = useState(false);

  const currentRoute = NAV_ROUTES.find((route) => route.id === activeRoute) ?? NAV_ROUTES[0];

  return (
    <MotionConfig reducedMotion="user">
      <div className="bv-app-root flex h-screen flex-col overflow-hidden bg-surface-canvas text-text-primary">
        {/* 44px Sticky Top Status & Panic Bar (docs/DESIGN.md §3.1) */}
        <header className="flex h-11 shrink-0 items-center justify-between border-b border-border-subtle bg-surface-canvas px-3">
          <div className="flex min-w-0 items-center gap-3">
            <div className="flex items-center gap-2 font-mono text-[13px] font-semibold tracking-[0.06em] text-text-primary">
              <span
                aria-hidden="true"
                className={`inline-block h-2 w-2 rounded-full ${
                  panicHalted ? "bg-danger" : "bg-safe"
                }`}
              />
              <span>BLACKVEIL</span>
            </div>

            <span className="inline-flex items-center rounded-[4px] border border-border-subtle bg-surface-base px-1.5 py-0.5 font-mono text-[11px] text-text-secondary tabular-nums">
              API v{BLACKVEIL_API_VERSION}
            </span>

            <span className="hidden truncate font-mono text-[11px] text-text-muted sm:inline">
              {panicHalted ? "PANIC HALT ACTIVE" : "ACTIVE · Phase 0 Shell"}
            </span>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden rounded-[4px] border border-border-subtle bg-surface-base px-2 py-1 font-mono text-[11px] text-text-muted tabular-nums md:inline-flex">
              0 pending approvals
            </span>

            <button
              type="button"
              onClick={() => setPanicHalted((prev) => !prev)}
              className="inline-flex h-8 min-w-[44px] cursor-pointer items-center gap-2 rounded-[4px] bg-kill px-3 font-mono text-[12px] font-semibold tracking-[0.04em] text-text-primary transition-opacity duration-[var(--duration-fast)] hover:opacity-90"
            >
              <ShieldAlert className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              <span>KILL</span>
              <kbd className="hidden rounded-[3px] border border-text-primary/25 px-1 py-0.5 text-[10px] font-normal text-text-primary/90 md:inline">
                Ctrl+Alt+Esc
              </kbd>
            </button>
          </div>
        </header>

        {panicHalted && (
          <div
            role="alert"
            className="flex shrink-0 items-center justify-between border-b border-danger bg-panic-banner px-3 py-1.5 font-mono text-[12px] text-text-primary"
          >
            <span>
              {VALIDATED_GUARD_CODE} — Local shell panic preview latched. Resume clears local state.
            </span>
            <button
              type="button"
              onClick={() => setPanicHalted(false)}
              className="cursor-pointer rounded-[4px] border border-border-strong bg-surface-elevated px-2 py-0.5 text-[11px] text-text-primary hover:bg-surface-hover"
            >
              Resume Operations
            </button>
          </div>
        )}

        <div className="flex min-h-0 flex-1">
          {/* Collapsible Left Navigation Rail: 200px expanded / 52px collapsed */}
          <aside
            aria-label="Primary navigation"
            className={`flex shrink-0 flex-col justify-between border-r border-border-subtle bg-surface-base transition-[width] duration-[var(--duration-normal)] ${
              railCollapsed ? "w-[52px]" : "w-[200px]"
            }`}
          >
            <nav className="flex flex-col gap-0.5 p-1.5">
              {NAV_ROUTES.map((route) => {
                const Icon = route.icon;
                const isActive = route.id === activeRoute;

                return (
                  <button
                    key={route.id}
                    type="button"
                    aria-current={isActive ? "page" : undefined}
                    onClick={() => setActiveRoute(route.id)}
                    title={railCollapsed ? `${route.label} (${route.shortcut})` : undefined}
                    className={`relative flex h-9 cursor-pointer items-center rounded-[4px] px-2 text-left text-[13px] transition-colors duration-[var(--duration-fast)] ${
                      isActive
                        ? "bg-surface-elevated text-text-primary"
                        : "text-text-secondary hover:bg-surface-hover hover:text-text-primary"
                    }`}
                  >
                    {isActive && (
                      <motion.span
                        layoutId="nav-active-indicator"
                        transition={{ duration: 0.16, ease: [0.2, 0, 0, 1] }}
                        className="absolute top-1.5 bottom-1.5 left-0 w-0.5 bg-info"
                        aria-hidden="true"
                      />
                    )}
                    <Icon
                      className="h-4 w-4 shrink-0 text-current"
                      strokeWidth={1.5}
                      aria-hidden="true"
                    />
                    {!railCollapsed && (
                      <>
                        <span className="ml-2.5 flex-1 truncate">{route.label}</span>
                        <span className="font-mono text-[11px] text-text-muted tabular-nums">
                          {route.shortcut}
                        </span>
                      </>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="flex items-center justify-between border-t border-border-subtle p-1.5">
              {!railCollapsed && (
                <span className="px-1.5 font-mono text-[11px] text-text-muted">WS · Offline</span>
              )}
              <button
                type="button"
                aria-expanded={!railCollapsed}
                aria-label={railCollapsed ? "Expand navigation rail" : "Collapse navigation rail"}
                onClick={() => setRailCollapsed((prev) => !prev)}
                className="flex h-8 w-8 cursor-pointer items-center justify-center rounded-[4px] text-text-secondary hover:bg-surface-hover hover:text-text-primary"
              >
                {railCollapsed ? (
                  <PanelLeftOpen className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                ) : (
                  <PanelLeftClose className="h-4 w-4" strokeWidth={1.5} aria-hidden="true" />
                )}
              </button>
            </div>
          </aside>

          {/* Main Content Workspace */}
          <main className="flex min-w-0 flex-1 flex-col overflow-hidden bg-surface-canvas">
            <div className="flex h-10 shrink-0 items-center justify-between border-b border-border-subtle bg-surface-base px-4">
              <div className="flex items-center gap-2">
                <h1 className="text-[15px] font-medium text-text-primary">{currentRoute?.label}</h1>
                <span className="font-mono text-[11px] text-text-muted">{currentRoute?.path}</span>
              </div>
              <span className="font-mono text-[11px] text-text-muted tabular-nums">
                {BOOTSTRAP_META.request_id}
              </span>
            </div>

            {activeRoute === "command-deck" ? (
              <div className="grid min-h-0 flex-1 grid-cols-1 lg:grid-cols-[42%_58%]">
                {/* Left Pane: Fail-Closed Approval Gate & Locks */}
                <section className="flex flex-col gap-3 border-b border-border-subtle p-4 lg:border-r lg:border-b-0">
                  <div className="flex items-center justify-between rounded-[6px] border border-border-subtle bg-surface-base px-3 py-2">
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="h-4 w-4 text-safe" strokeWidth={1.5} />
                      <span className="text-[13px] font-medium text-text-primary">
                        Tier-3 Approval Queue
                      </span>
                    </div>
                    <span className="rounded-[4px] border border-safe/25 bg-safe/10 px-2 py-0.5 font-mono text-[11px] text-safe">
                      ARMED
                    </span>
                  </div>

                  <div className="rounded-[6px] border border-border-subtle bg-surface-base p-3">
                    <p className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
                      Active File Locks & Running Spans
                    </p>
                    <p className="mt-2 font-mono text-[12px] text-text-secondary">
                      0 pending approvals · Fail-closed gate armed (Phase 0 shell).
                    </p>
                  </div>
                </section>

                {/* Right Pane: Base UI Tabs for Live Stream / Contract Preview */}
                <section className="flex min-h-0 flex-col p-4">
                  <Tabs.Root defaultValue="stream" className="flex min-h-0 flex-1 flex-col">
                    <Tabs.List className="flex items-center gap-1 border-b border-border-subtle pb-2">
                      <Tabs.Tab
                        value="stream"
                        className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] px-2.5 text-[12px] text-text-secondary data-[active]:bg-surface-elevated data-[active]:text-text-primary"
                      >
                        <Activity className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                        <span>Activity Stream</span>
                      </Tabs.Tab>
                      <Tabs.Tab
                        value="contracts"
                        className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[4px] px-2.5 text-[12px] text-text-secondary data-[active]:bg-surface-elevated data-[active]:text-text-primary"
                      >
                        <Terminal className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                        <span>Shared Contracts</span>
                      </Tabs.Tab>
                    </Tabs.List>

                    <Tabs.Panel
                      value="stream"
                      className="mt-3 flex-1 rounded-[6px] border border-border-subtle bg-surface-base p-3"
                    >
                      <p className="font-mono text-[12px] text-text-secondary">
                        Waiting for daemon WebSocket stream in Phase 1 / Phase 5A.
                      </p>
                    </Tabs.Panel>

                    <Tabs.Panel
                      value="contracts"
                      className="mt-3 flex-1 rounded-[6px] border border-border-subtle bg-surface-base p-3"
                    >
                      <p className="font-mono text-[12px] text-text-secondary tabular-nums">
                        @blackveil/shared API v{BLACKVEIL_API_VERSION} ·{" "}
                        {CANONICAL_ERROR_CODES.length} canonical error codes registered.
                      </p>
                    </Tabs.Panel>
                  </Tabs.Root>
                </section>
              </div>
            ) : (
              <div className="p-4">
                <div className="rounded-[6px] border border-border-subtle bg-surface-base p-4">
                  <p className="font-mono text-[11px] uppercase tracking-[0.06em] text-text-muted">
                    {currentRoute?.label}
                  </p>
                  <p className="mt-2 font-mono text-[12px] text-text-secondary">
                    Route {currentRoute?.path} scaffolded in Phase 0 Slice 0C.
                  </p>
                </div>
              </div>
            )}
          </main>
        </div>
      </div>
    </MotionConfig>
  );
}
