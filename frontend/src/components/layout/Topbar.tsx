import { useState } from "react";
import { Menu } from "lucide-react";
import { Moon, PanelLeftClose, PanelLeftOpen, RefreshCw, Sun } from "./TopbarIcons";
import { useQueryClient } from "@tanstack/react-query";
import { useLocation } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { useTheme } from "@/providers/theme-provider";
import { cn } from "@/lib/utils";
import { Sidebar } from "./Sidebar";
import type { WsStatus } from "@/hooks/use-websocket";

interface TopbarProps {
  title: string;
  wsStatus: WsStatus;
  collapsed: boolean;
  onToggle: () => void;
}

export function Topbar({ title, wsStatus, collapsed, onToggle }: TopbarProps) {
  const [open, setOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const { theme, toggleTheme } = useTheme();
  const { pathname } = useLocation();
  const client = useQueryClient();

  async function refresh() {
    setRefreshing(true);
    try {
      await client.refetchQueries({ type: "active", predicate: q => q.queryKey[0] !== "version" });
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <header className="flex h-16 shrink-0 items-center gap-2 px-3 text-muted-foreground sm:h-18 sm:gap-4 sm:px-6">
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetTrigger asChild>
          <Button variant="ghost" size="icon" className="md:hidden" aria-label="Open navigation"><Menu className="size-5" /></Button>
        </SheetTrigger>
        <SheetContent side="left" className="max-w-72 border-r-0" aria-describedby={undefined}>
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <Sidebar onNavigate={() => setOpen(false)} />
        </SheetContent>
      </Sheet>
      <Button variant="ghost" size="icon" onClick={onToggle} className="hidden md:flex -ml-2"
        title={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
        {collapsed ? <PanelLeftOpen className="size-5" /> : <PanelLeftClose className="size-5" />}
      </Button>
      <h1 className="mr-auto text-base font-semibold tracking-tight text-foreground sm:text-[21px]">{title}</h1>
      {wsStatus !== "idle" && (
        <span title={`Live updates: ${wsStatus}`} className={cn(
          "flex items-center gap-2 px-2.5 py-1 text-xs font-medium",
          wsStatus === "connected" ? "bg-success/10 text-success" : "bg-warning/10 text-warning"
        )}>
          <span className="size-1.5 bg-current" />
          <span className="hidden capitalize sm:inline">{wsStatus === "connected" ? "Live" : wsStatus}</span>
          <span className="sr-only sm:hidden">{wsStatus}</span>
        </span>
      )}
      <div className="flex gap-1 sm:pl-3">
        {pathname === "/" && (
          <Button variant="ghost" size="icon" title="Refresh overview" disabled={refreshing} onClick={refresh}>
            <RefreshCw className={cn("size-[17px]", refreshing && "motion-safe:animate-spin")} />
          </Button>
        )}
        <Button variant="ghost" size="icon" onClick={toggleTheme} title="Toggle theme">
          {theme === "dark" ? <Sun className="size-5" /> : <Moon className="size-5" />}
        </Button>
      </div>
    </header>
  );
}
