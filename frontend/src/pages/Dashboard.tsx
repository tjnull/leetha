import { useState, useEffect } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  fetchDevices, fetchAlerts, fetchStats,
  fetchActivityStats, fetchProtocolStats, fetchAlertTrend,
  fetchNewDevicesTimeline, fetchTopConnections,
  acknowledgeAlert, type Device,
  authHeaders,
} from "@/lib/api";
import { StatCard } from "@/components/shared/StatCard";
import { DeviceDrawer } from "@/components/shared/DeviceDrawer";
import { ActivityChart } from "@/components/dashboard/ActivityChart";
import { ProtocolChart } from "@/components/dashboard/ProtocolChart";
import { Link } from "react-router-dom";
import { ArrowRight, ArrowRightLeft, Check } from "lucide-react";
import { IconCapture, IconDevices, IconNetworkThreats } from "@/components/layout/SidebarIcons";
import { IconProtocols } from "@/components/dashboard/IconProtocols";
import { getDeviceIcon } from "@/components/topology/icons";
import { Button } from "@/components/ui/button";
import type { WsMessage } from "@/hooks/use-websocket";
import { cn } from "@/lib/utils";

interface DashboardProps {
  subscribe: (handler: (msg: WsMessage) => void) => () => void;
}

function severityColor(severity: string) {
  switch (severity.toLowerCase()) {
    case "critical": case "high": case "threat": return "text-destructive bg-destructive/10";
    case "warning": case "suspicious": case "medium": return "text-warning bg-warning/10";
    default: return "text-info bg-info/10";
  }
}

function total(counts?: number[]) {
  return counts?.reduce((sum, n) => sum + n, 0);
}

function EmptyRow({ children }: { children: React.ReactNode }) {
  return <div className="grid min-h-36 place-items-center p-4 text-sm text-muted-foreground" role="status">{children}</div>;
}

function formatTimeAgo(ts: string | null): string {
  if (!ts) return "--";
  try {
    const diff = Date.now() - new Date(ts).getTime();
    if (!Number.isFinite(diff)) return "—";
    if (diff < 60000) return "just now";
    if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
    return `${Math.floor(diff / 86400000)}d ago`;
  } catch { return ts; }
}

function confColor(c: number): string {
  if (c >= 80) return "hsl(var(--success))"; if (c >= 50) return "hsl(var(--warning))"; return "hsl(var(--destructive))";
}

export default function Dashboard({ subscribe }: DashboardProps) {
  const queryClient = useQueryClient();
  const [drawerMac, setDrawerMac] = useState<string | null>(null);

  // --- Queries ---
  const { data: statsData, isError: statsError } = useQuery({ queryKey: ["stats"], queryFn: fetchStats, staleTime: 15000, refetchInterval: 30000 });
  const { data: recentDevices, isError: recentDevicesError } = useQuery({ queryKey: ["dashboard-recent-devices"], queryFn: () => fetchDevices({ sort: "first_seen", order: "desc", per_page: 10, raw: true }), staleTime: 15000, refetchInterval: 30000 });
  const { data: alerts, isError: alertsError } = useQuery({ queryKey: ["dashboard-alerts"], queryFn: () => fetchAlerts({ per_page: 5 }), staleTime: 15000, refetchInterval: 30000 });
  const { data: activityStats, isError: activityStatsError } = useQuery({ queryKey: ["stats-activity"], queryFn: fetchActivityStats, staleTime: 30000, refetchInterval: 30000 });
  const { data: protoStats, isError: protoStatsError } = useQuery({ queryKey: ["stats-protocols"], queryFn: fetchProtocolStats, staleTime: 30000, refetchInterval: 30000 });
  const { data: alertTrend, isError: alertTrendError } = useQuery({ queryKey: ["stats-alert-trend"], queryFn: fetchAlertTrend, staleTime: 60000, refetchInterval: 60000 });
  const { data: newDevices, isError: newDevicesError } = useQuery({ queryKey: ["stats-new-devices"], queryFn: fetchNewDevicesTimeline, staleTime: 30000, refetchInterval: 30000 });
  const { data: topConns, isError: topConnsError } = useQuery({ queryKey: ["stats-top-connections"], queryFn: fetchTopConnections, staleTime: 60000, refetchInterval: 60000 });

  // --- WS: alert + finding toasts + device updates ---
  useEffect(() => {
    return subscribe((msg) => {
      if (msg.alerts && msg.alerts.length > 0) {
        for (const a of msg.alerts) {
          const severity = (a.severity as string) ?? "info";
          const message = (a.message as string) ?? "";
          if (severity === "critical" || severity === "high") toast.error(message);
          else if (severity === "warning") toast.warning(message);
          else toast.info(message);
        }
      }
      if (msg.type === "finding_created" && msg.finding) {
        const f = msg.finding;
        const severity = f.severity ?? "info";
        if (severity === "critical" || severity === "high") toast.error(f.message);
        else if (severity === "warning") toast.warning(f.message);
        else toast.info(f.message);
        queryClient.invalidateQueries({ queryKey: ["dashboard-alerts"] });
        queryClient.invalidateQueries({ queryKey: ["stats"] });
      }
      if (msg.device) {
        queryClient.invalidateQueries({ queryKey: ["stats"] });
        queryClient.invalidateQueries({ queryKey: ["dashboard-recent-devices"] });
      }
    });
  }, [subscribe, queryClient]);

  const observations = activityStats?.hourly_counts;
  const discoveries = newDevices?.hourly_counts;
  const findings = alertTrend?.hourly_counts;
  const protocols = protoStats?.protocols;
  const devices = recentDevices?.devices;
  const connections = topConns?.connections;
  const [expanded, setExpanded] = useState(false);
  const [dismissing, setDismissing] = useState<number | null>(null);

  async function handleDismiss(id: number) {
    setDismissing(id);
    try {
      await acknowledgeAlert(id);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["dashboard-alerts"] }),
        queryClient.invalidateQueries({ queryKey: ["stats"] }),
      ]);
    } catch {
      toast.error("Could not dismiss the finding.");
    } finally {
      setDismissing(null);
    }
  }

  return (
    <div className="@container space-y-4 sm:space-y-5">
      {statsError && (
        <div role="alert" className="border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">
          Unable to refresh network totals. Check that Leetha is running.
        </div>
      )}
      <div className="grid grid-cols-2 gap-3 @[800px]:grid-cols-4 @[950px]:gap-5">
        <StatCard icon={IconDevices} label="Hosts identified" value={statsData?.device_count} accent="text-info"
          sub={discoveries ? `${total(discoveries)?.toLocaleString()} new in 24h` : "All hosts"} series={discoveries} />
        <StatCard icon={IconCapture} label="Observations" value={total(observations)} accent="text-primary"
          sub="Last 24 hours" series={observations} />
        <StatCard icon={IconNetworkThreats} label="Active findings" value={statsData?.alert_count} accent="text-destructive"
          sub={findings ? `${total(findings)?.toLocaleString()} new in 24h` : "Pending review"} series={findings} />
        <StatCard icon={IconProtocols} label="Protocols" value={protocols?.length} accent="text-violet"
          sub={protocols?.length === 15 ? "Top 15 in 24h" : "Last 24 hours"} series={protocols?.map(p => p.count)} bars />
      </div>

      <div className="grid gap-4 @[900px]:grid-cols-[minmax(0,1.6fr)_minmax(400px,1fr)] sm:gap-5">
        <ActivityChart series={[
          { counts: observations, error: activityStatsError },
          { counts: discoveries, error: newDevicesError },
          { counts: findings, error: alertTrendError },
        ]} />
        <ProtocolChart data={protocols} error={protoStatsError} />
      </div>

      <div className="grid gap-4 @[900px]:grid-cols-[minmax(0,1.6fr)_minmax(400px,1fr)] sm:gap-5">
        <section className="@container min-w-0 overflow-hidden border bg-card">
          <div className="flex items-center justify-between gap-2 p-4 sm:p-5">
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <IconDevices size={20} /> Recent hosts
            </h2>
            <Link to="/inventory" className="flex items-center gap-1.5 text-xs font-medium text-primary hover:underline">
              View inventory <ArrowRight size={14} />
            </Link>
          </div>
          {!devices?.length ? <EmptyRow>{recentDevicesError ? "Host data unavailable" : devices ? "No hosts identified yet" : "Loading hosts…"}</EmptyRow> : (
            <>
              <div className="grid grid-cols-[1fr_auto] items-center gap-3 border-y bg-secondary/35 px-4 py-2 text-xs font-medium text-muted-foreground @[470px]:grid-cols-[1.35fr_1fr_80px] @[600px]:grid-cols-[1.4fr_1fr_100px_80px] sm:px-5">
                <span>Host</span>
                <span className="hidden @[470px]:block">IP address</span>
                <span className="hidden @[600px]:block">Confidence</span>
                <span className="text-right">First seen</span>
              </div>
              <div className="divide-y">
                {devices.slice(0, expanded ? 10 : 5).map((d: Device) => {
                  const mac = d.primary_mac || d.mac;
                  const Icon = getDeviceIcon(d.device_type);
                  const ip = d.ip_v4 || d.ip_v6 || "No IP";
                  return (
                    <button key={d.mac} onClick={() => setDrawerMac(mac)}
                      className="grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-4 py-3 text-left text-[13px] transition-colors hover:bg-secondary/50 @[470px]:grid-cols-[1.35fr_1fr_80px] @[600px]:grid-cols-[1.4fr_1fr_100px_80px] sm:px-5">
                      <span className="flex min-w-0 items-center gap-3">
                        <span className="grid size-9 shrink-0 place-items-center bg-secondary text-foreground" title={d.device_type ?? "Host"}>
                          <Icon size={22} />
                        </span>
                        <span className="min-w-0">
                          <span className="block truncate font-medium" title={d.manufacturer ?? undefined}>
                            {d.hostname || d.manufacturer || d.device_type || "Unknown host"}
                          </span>
                          <span className="block truncate font-mono text-[11px] text-muted-foreground">
                            {d.is_randomized_mac && <span title="Randomized MAC" className="mr-1 text-violet">R</span>}
                            {mac}
                          </span>
                          <span className="block truncate font-mono text-xs text-muted-foreground @[470px]:hidden">{ip}</span>
                        </span>
                      </span>
                      <span className="hidden truncate font-mono text-xs @[470px]:block" title={[d.ip_v4, d.ip_v6].filter(Boolean).join(" · ")}>{ip}</span>
                      <span className="hidden items-center gap-2 @[600px]:flex" style={{ color: confColor(d.confidence) }}>
                        <span className="h-1.5 w-12 overflow-hidden bg-muted">
                          <span className="block h-full bg-current" style={{ width: `${d.confidence}%` }} />
                        </span>
                        <span className="text-xs tabular-nums">{d.confidence}%</span>
                      </span>
                      <span className="text-right text-xs text-muted-foreground" title={d.first_seen ?? undefined}>{formatTimeAgo(d.first_seen)}</span>
                    </button>
                  );
                })}
              </div>
              {devices.length > 5 && (
                <button className="w-full border-t py-3 text-xs text-muted-foreground hover:bg-secondary hover:text-foreground"
                  aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{expanded ? "Show fewer hosts" : `Show ${devices.length - 5} more hosts`}</button>
              )}
            </>
          )}
        </section>

        <section className="min-w-0 border bg-card">
          <div className="flex items-center justify-between gap-2 border-b p-4 sm:p-5">
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <IconNetworkThreats size={20} /> Recent findings
            </h2>
            <Link to="/detections?tab=findings" className="flex items-center gap-1.5 text-xs font-medium text-primary hover:underline">
              View all <ArrowRight size={14} />
            </Link>
          </div>
          {!alerts?.length ? <EmptyRow>{alertsError ? "Findings unavailable" : alerts ? "No active findings" : "Loading findings…"}</EmptyRow> : (
            <div className="divide-y px-4 sm:px-5">
              {alerts.slice(0, 5).map(alert => (
                <div key={alert.id} className="flex items-center gap-2 py-3">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={cn("px-1.5 py-0.5 text-[11px] font-semibold capitalize", severityColor(alert.severity))}>{alert.severity}</span>
                      <span className="break-all text-[13px] font-medium capitalize">{alert.alert_type.replace(/_/g, " ")}</span>
                      <span className="ml-auto text-xs text-muted-foreground" title={alert.timestamp}>{formatTimeAgo(alert.timestamp)}</span>
                    </div>
                    <p className="line-clamp-2 break-words text-xs leading-relaxed text-muted-foreground" title={alert.message}>{alert.message}</p>
                  </div>
                  <Button variant="ghost" size="icon-sm" className="text-muted-foreground" title="Dismiss finding"
                    aria-label={`Dismiss ${alert.alert_type} finding`} disabled={dismissing !== null} onClick={() => handleDismiss(alert.id)}>
                    <Check />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="border bg-card p-4 sm:p-5">
        <h2 className="mb-4 flex flex-wrap items-center gap-2 text-base font-semibold">
          <ArrowRightLeft size={18} className="text-primary" /> Top connections
          <span className="ml-auto text-xs font-normal text-muted-foreground">Observations · Last 24 hours</span>
        </h2>
        {!connections?.length ? <EmptyRow>{topConnsError ? "Connection data unavailable" : connections ? "No connections observed" : "Loading connections…"}</EmptyRow> : (
          <div className="space-y-3">
            {connections.slice(0, 10).map((c, i) => (
              <div key={i} className="grid grid-cols-[1fr_auto_1fr_auto] items-center gap-2 text-xs @[560px]:grid-cols-[1fr_auto_1fr_2fr_5rem]">
                <span className="truncate font-mono" title={c.src}>{c.src}</span>
                <ArrowRight size={14} className="text-muted-foreground" />
                <span className="truncate font-mono" title={c.dst}>{c.dst}</span>
                <div className="col-span-full row-start-2 h-1.5 bg-muted @[560px]:col-auto @[560px]:row-auto">
                  <div className="h-full bg-primary/80" style={{ width: `${100 * c.count / (connections[0]?.count || 1)}%` }} />
                </div>
                <span className="text-right font-medium tabular-nums">{c.count.toLocaleString()}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      <NetworkVisibility />

      <DeviceDrawer mac={drawerMac} open={!!drawerMac} onClose={() => setDrawerMac(null)} />
    </div>
  );
}

// ── Network Visibility Report ──

interface SubnetVisibility {
  subnet: string;
  total_devices: number;
  visibility_level: string;
  visibility_score: number;
  protocols_seen: string[];
  coverage_summary: string[];
  rich_evidence: number;
  limited_evidence: number;
  no_evidence: number;
  gaps: Array<{ protocol: string; impact: string; fix: string }>;
}

function NetworkVisibility() {
  const { data } = useQuery<{ subnets: SubnetVisibility[] }>({
    queryKey: ["capture-visibility"],
    queryFn: () => fetch("/api/capture/visibility", { headers: authHeaders() }).then((r) => r.json()),
    staleTime: 60000,
    refetchInterval: 60000,
  });

  const subnets = data?.subnets ?? [];
  if (subnets.length === 0) return null;

  const levelColors: Record<string, { bg: string; text: string; dot: string }> = {
    excellent: { bg: "bg-green-500/10 border-green-500/20", text: "text-success", dot: "bg-green-500" },
    good: { bg: "bg-blue-500/10 border-blue-500/20", text: "text-info", dot: "bg-blue-500" },
    partial: { bg: "bg-yellow-500/10 border-yellow-500/20", text: "text-warning", dot: "bg-yellow-500" },
    limited: { bg: "bg-red-500/10 border-red-500/20", text: "text-destructive", dot: "bg-red-500" },
  };

  return (
    <div className="bg-card border border-border p-4">
      <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-3">
        Network Visibility <span className="font-normal text-muted-foreground/60">by subnet</span>
      </h3>
      <div className="space-y-2">
        {subnets.map((sub) => {
          const colors = levelColors[sub.visibility_level] ?? levelColors["limited"]!;
          return (
            <div key={sub.subnet} className={`border px-4 py-3 ${colors.bg}`}>
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-3">
                  <span className={`w-2.5 h-2.5 ${colors.dot}`} />
                  <span className="font-data text-sm font-semibold">{sub.subnet}</span>
                  <span className="text-xs text-muted-foreground">{sub.total_devices} hosts</span>
                </div>
                <div className="flex items-center gap-2">
                  <span className={`text-xs font-bold uppercase ${colors.text}`}>{sub.visibility_level}</span>
                </div>
              </div>

              {/* Protocol coverage chips */}
              <div className="flex flex-wrap gap-1.5 mb-2">
                {["L2", "DHCP", "mDNS", "SSDP", "TCP/TLS", "DNS"].map((proto) => {
                  const active = sub.coverage_summary.includes(proto);
                  return (
                    <span key={proto} className={`text-xs px-2 py-0.5 border ${active ? "border-green-500/30 bg-green-500/10 text-success" : "border-border bg-secondary/30 text-muted-foreground"}`}>
                      {proto} {active ? "✓" : "✗"}
                    </span>
                  );
                })}
              </div>

              {/* Evidence breakdown */}
              <div className="flex flex-wrap items-center gap-4 text-xs text-muted-foreground mb-1">
                <span><span className="text-success font-semibold">{sub.rich_evidence}</span> well-identified</span>
                <span><span className="text-warning font-semibold">{sub.limited_evidence}</span> limited</span>
                <span><span className="text-destructive font-semibold">{sub.no_evidence}</span> unknown</span>
              </div>

              {/* Gaps */}
              {sub.gaps.length > 0 && (
                <div className="mt-2 space-y-1">
                  {sub.gaps.slice(0, 2).map((gap) => (
                    <div key={gap.protocol} className="text-xs text-muted-foreground">
                      <span className="text-warning font-medium">Missing {gap.protocol}:</span> {gap.impact}.{" "}
                      <span className="text-muted-foreground">{gap.fix}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
