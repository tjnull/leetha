import { useState } from "react";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import type { WsStatus } from "@/hooks/use-websocket";

interface ShellProps {
  title: string;
  wsStatus: WsStatus;
  children: React.ReactNode;
}

const STORAGE_KEY = "leetha-sidebar-collapsed";

export function Shell({ title, wsStatus, children }: ShellProps) {
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem(STORAGE_KEY) === "1");

  function toggleSidebar() {
    localStorage.setItem(STORAGE_KEY, collapsed ? "0" : "1");
    setCollapsed(!collapsed);
  }

  return (
    <div className="flex h-dvh overflow-hidden">
      <div className="hidden shrink-0 md:block"><Sidebar collapsed={collapsed} /></div>
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar title={title} wsStatus={wsStatus} collapsed={collapsed} onToggle={toggleSidebar} />
        <main className="flex min-h-0 flex-1 flex-col overflow-auto p-4 sm:p-6">{children}</main>
      </div>
    </div>
  );
}
