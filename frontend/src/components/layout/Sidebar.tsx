import { NavLink } from "react-router-dom";
import { useTheme } from "@/providers/theme-provider";
import { useQuery } from "@tanstack/react-query";
import { fetchStats, fetchVersion } from "@/lib/api";
import { isAdmin, isAuthenticated, clearAuth } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { LogOut } from "lucide-react";
import {
  IconDashboard, IconNetworkThreats, IconDevices, IconAttackPaths,
  IconSubnets, IconTopology, IconConsole, IconSources, IconPatterns, IconInterfaces,
  IconSettings, IconDocumentation, IconCapture,
} from "./SidebarIcons";
import { Brand } from "./Brand";

interface SidebarProps {
  collapsed?: boolean;
  onNavigate?: () => void;
}

export function Sidebar({ collapsed = false, onNavigate }: SidebarProps) {
  const { appearance } = useTheme();
  const { data: build } = useQuery({ queryKey: ["version"], queryFn: fetchVersion, staleTime: Infinity });
  const { data: stats, isError } = useQuery({
    queryKey: ["stats"], queryFn: fetchStats, refetchInterval: 30000, staleTime: 15000,
  });

  const capturing = isError ? undefined : stats?.capturing_count;
  const captureText = capturing == null ? "Capture unknown" : capturing ? "Capture active" : "Capture idle";
  const widths = { compact: "w-48", default: "w-58", wide: "w-64" };
  const navSections: Array<{
    label: string;
    items: Array<{ path: string; label: string; icon: typeof IconDashboard; badge?: number }>;
  }> = [
    {
      label: "",
      items: [{ path: "/", label: "Overview", icon: IconDashboard }],
    },
    {
      label: "Recon",
      items: [
        { path: "/inventory", label: "Inventory", icon: IconDevices, badge: stats?.device_count },
        { path: "/detections", label: "Detections", icon: IconNetworkThreats, badge: stats?.alert_count },
        { path: "/exposure", label: "Exposure", icon: IconAttackPaths },
        { path: "/topology", label: "Topology", icon: IconTopology },
        { path: "/subnets", label: "Subnets", icon: IconSubnets },
        { path: "/stream", label: "Stream", icon: IconConsole },
      ],
    },
    {
      label: "Intel",
      items: [
        { path: "/feeds", label: "Sources", icon: IconSources },
        { path: "/rules", label: "Rules", icon: IconPatterns },
      ],
    },
    {
      label: "System",
      items: [
        { path: "/capture-health", label: "Capture Health", icon: IconCapture },
        { path: "/adapters", label: "Adapters", icon: IconInterfaces },
        { path: "/settings", label: "Settings", icon: IconSettings },
        { path: "/docs", label: "Docs", icon: IconDocumentation },
      ],
    },
  ];

  return (
    <aside className={cn("flex h-full flex-col bg-sidebar text-sidebar-foreground",
      onNavigate ? "w-full" : collapsed ? "w-17" : widths[appearance.sidebarWidth])}>
      <div className={cn("flex h-18 shrink-0 items-center", collapsed ? "justify-center" : "px-6")}>
        <Brand compact={collapsed} />
      </div>
      <nav className="min-h-0 flex-1 overflow-y-auto px-3 pt-3" aria-label="Main">
        {navSections.map(({ label, items }) => (
          <div key={label} className={cn("space-y-1", collapsed && label && "pt-6")}>
            {label && !collapsed && (
              <div className="px-3 pt-6 pb-1.5 text-[10px] font-semibold uppercase tracking-[.17em] text-muted-foreground">
                {label}
              </div>
            )}
            {items.filter(item => item.path !== "/settings" || isAdmin()).map(({ path, label, icon: Icon, badge }) => (
              <NavLink key={path} to={path} title={label} aria-label={label} onClick={onNavigate}
                className={({ isActive }) => cn(
                  "group relative flex h-11 items-center gap-3 px-3 text-[14px] transition-colors",
                  collapsed && "justify-center px-0",
                  isActive ? "bg-primary/12 font-semibold text-primary" :
                    "text-sidebar-foreground hover:bg-accent hover:text-foreground"
                )}>
                <Icon size={20} className="shrink-0" />
                {!collapsed && <span className="flex-1">{label}</span>}
                {!!badge && (
                  <span className={cn("px-1.5 text-[11px] font-semibold tabular-nums leading-5",
                    path === "/detections" ? "bg-destructive/15 text-destructive" : "bg-secondary text-muted-foreground",
                    collapsed && "absolute right-1 top-1 size-1.5 bg-current p-0")}>
                    {!collapsed && badge.toLocaleString(undefined, { notation: "compact" })}
                  </span>
                )}
              </NavLink>
            ))}
          </div>
        ))}
      </nav>
      <div className="p-3">
        <NavLink to="/adapters" onClick={onNavigate} title={captureText} aria-label={captureText}
          className={cn("flex items-center gap-3 p-2 hover:bg-accent", collapsed && "justify-center")}>
          <IconCapture size={21} className={cn("[--icon-accent:currentColor]", capturing ? "text-success" : "text-muted-foreground")} />
          {!collapsed && (
            <div>
              <div className="text-[13px] font-medium text-foreground">{captureText}</div>
              {capturing != null && <div className="text-xs text-muted-foreground">{capturing} {capturing === 1 ? "adapter" : "adapters"}</div>}
            </div>
          )}
        </NavLink>
        <div className="flex items-center justify-between px-2 text-xs text-muted-foreground">
          {!collapsed && build?.version && <span className="py-2 font-mono">v{build.version}</span>}
          {isAuthenticated() && (
            <button onClick={() => { clearAuth(); window.location.href = "/login"; }}
              title="Sign out" className="flex items-center gap-1.5 py-2 hover:text-foreground">
              <LogOut size={15} />{!collapsed && "Sign out"}
            </button>
          )}
        </div>
      </div>
    </aside>
  );
}
