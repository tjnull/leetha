import { useSearchParams } from "react-router-dom";
import { useState, useMemo, useRef, useCallback } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  fetchIncidents, fetchIncidentDetail,
  resolveIncident, reopenIncident, saveIncidentNotes,
  exportFindingsUrl,
  fetchTrustedBindings, addTrustedBinding, removeTrustedBinding,
  fetchSuppressionRules, addSuppressionRule, removeSuppressionRule,
  type Incident, type IncidentDetail,
} from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import {
  Shield, Plus, Search,
  AlertTriangle, ChevronDown,
  Trash2,
  Ban, X,
  Download,
} from "lucide-react";
import { DetectionOverview, type DetectionFilters } from "@/components/findings/DetectionOverview";
import { LoadState } from "@/components/findings/Summary";
import { IconDashboard, IconPatterns, IconSettings } from "@/components/layout/SidebarIcons";

// ═══════════════════════════════════════════
//  Constants
// ═══════════════════════════════════════════

const SUBTYPE_LABELS: Record<string, string> = {
  gateway_impersonation: "Gateway Impersonation",
  ip_conflict: "IP Conflict",
  flip_flop: "ARP Flip-Flop",
  grat_flood: "Gratuitous ARP Flood",
  fingerprint_drift: "Fingerprint Drift",
  oui_mismatch: "OUI Mismatch",
  mac_spoofing: "Identity Shift",
  infra_offline: "Device Offline",
  dhcp_anomaly: "DHCP Anomaly",
  new_device: "New Device",
  device_came_online: "Device Online",
  device_went_offline: "Device Offline",
  os_change: "OS Change",
  mac_randomized: "MAC Randomized",
  unclassified: "Low Confidence",
  source_stale: "Stale Source",
  sensor_connect: "Sensor Connected",
  sensor_disconnect: "Sensor Disconnected",
  other: "Network Anomaly",
};

const SEVERITY_COLORS = {
  threat: { border: "border-l-red-500", bg: "bg-destructive/10", text: "text-destructive", chart: "#ef4444" },
  suspicious: { border: "border-l-yellow-500", bg: "bg-warning/10", text: "text-warning", chart: "#eab308" },
  informational: { border: "border-l-blue-500", bg: "bg-info/10", text: "text-info", chart: "#3b82f6" },
};

const TABS = [
  { id: "dashboard", label: "Dashboard", icon: IconDashboard },
  { id: "findings", label: "Findings", icon: IconPatterns },
  { id: "exclusions", label: "Exclusions", icon: IconSettings },
] as const;

// ═══════════════════════════════════════════
//  Relative Time Helper
// ═══════════════════════════════════════════

function relativeTime(iso: string | null): string {
  if (!iso) return "";
  const diff = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "now";
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h`;
  return `${Math.floor(hrs / 24)}d`;
}

// ═══════════════════════════════════════════
//  Severity Badge
// ═══════════════════════════════════════════

function SeverityBadge({ severity }: { severity: Incident["severity"] }) {
  const colors = SEVERITY_COLORS[severity] ?? SEVERITY_COLORS.informational;
  return (
    <Badge className={cn("text-[10px] uppercase font-semibold", colors.bg, colors.text, "border-0")}>
      {severity}
    </Badge>
  );
}

// ═══════════════════════════════════════════
//  Main Component
// ═══════════════════════════════════════════

export default function ThreatDetection() {
  const queryClient = useQueryClient();

  // Tab state
  const [params, setParams] = useSearchParams();
  const activeTab = TABS.find(tab => tab.id === params.get("tab"))?.id ?? "dashboard";
  function setActiveTab(tab: string) {
    setParams(prev => {
      if (tab === "dashboard") prev.delete("tab");
      else prev.set("tab", tab);
      return prev;
    });
  }

  // Data queries
  const [showResolved, setShowResolved] = useState(false);
  const includeResolved = activeTab === "findings" && showResolved;
  const { data: incidentData, isError, refetch } = useQuery({
    queryKey: ["incidents", includeResolved],
    queryFn: () => fetchIncidents(includeResolved),
    refetchInterval: 15000,
  });
  const { data: bindings = [] } = useQuery({ queryKey: ["trusted-bindings"], queryFn: fetchTrustedBindings });
  const { data: rules = [] } = useQuery({ queryKey: ["suppression-rules"], queryFn: fetchSuppressionRules });



  // Findings tab state
  const [severityFilter, setSeverityFilter] = useState("all");
  const [ruleFilter, setRuleFilter] = useState("all");
  const [searchText, setSearchText] = useState("");
  const [expandedIncidentId, setExpandedIncidentId] = useState<string | null>(null);
  const [detailCache, setDetailCache] = useState<Record<string, IncidentDetail>>({});

  // Undo resolve: track pending resolves with timers
  const pendingResolves = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  const [pendingIds, setPendingIds] = useState<Set<string>>(new Set());

  const resolveWithUndo = useCallback((incidentId: string, disposition: string) => {
    // Mark as pending immediately (visual feedback)
    setPendingIds(prev => { const next = new Set(prev); next.add(incidentId); return next; });
    setExpandedIncidentId(null);

    const label = disposition.replace("_", " ");

    // Set timer to actually resolve after 5 seconds
    const timer = setTimeout(async () => {
      pendingResolves.current.delete(incidentId);
      setPendingIds(prev => { const next = new Set(prev); next.delete(incidentId); return next; });
      await resolveIncident(incidentId, disposition);
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
      queryClient.invalidateQueries({ queryKey: ["incident-timeline"] });
    }, 5000);
    pendingResolves.current.set(incidentId, timer);

    toast(`Marked as ${label}`, {
      description: "Undo within 5 seconds",
      action: {
        label: "Undo",
        onClick: () => {
          clearTimeout(timer);
          pendingResolves.current.delete(incidentId);
          setPendingIds(prev => { const next = new Set(prev); next.delete(incidentId); return next; });
          toast.success("Action undone");
        },
      },
      duration: 5000,
    });
  }, [queryClient]);

  // Exclusions tab state
  const [exclusionType, setExclusionType] = useState("trusted_binding");
  const [exMac, setExMac] = useState("");
  const [exIp, setExIp] = useState("");
  const [exSubtype, setExSubtype] = useState("");
  const [exReason, setExReason] = useState("");

  const incidents = useMemo(() => (incidentData?.incidents ?? []).filter(i => !pendingIds.has(i.id)), [incidentData, pendingIds]);
  const [focus, setFocus] = useState<DetectionFilters>({});
  function openFindings(filters: DetectionFilters) {
    setFocus({ host: filters.host, id: filters.id });
    setShowResolved(false);
    setSearchText("");
    setSeverityFilter(filters.severity ?? "all");
    setRuleFilter(filters.rule ?? "all");
    setExpandedIncidentId(null);
    setActiveTab("findings");
  }

  // --- Available rule types for filter ---
  const availableRules = useMemo(() => {
    const set = new Set(incidents.map((i) => i.subtype));
    return Array.from(set).sort();
  }, [incidents]);

  // --- Handlers ---

  const handleAddExclusion = async () => {
    try {
      if (exclusionType === "trusted_binding") {
        if (!exMac.trim() || !exIp.trim()) { toast.error("MAC and IP required"); return; }
        await addTrustedBinding(exMac.trim(), exIp.trim());
        toast.success("Trusted binding added");
      } else {
        await addSuppressionRule({
          mac: exMac.trim() || undefined,
          ip: exIp.trim() || undefined,
          subtype: exSubtype.trim() || undefined,
          reason: exReason.trim() || undefined,
        });
        toast.success("Suppression rule added");
      }
      setExMac(""); setExIp(""); setExSubtype(""); setExReason("");
      queryClient.invalidateQueries({ queryKey: ["trusted-bindings"] });
      queryClient.invalidateQueries({ queryKey: ["suppression-rules"] });
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
    } catch (err) {
      toast.error(`Failed to add exclusion: ${err}`);
    }
  };

  const handleRemoveBinding = async (mac: string) => {
    try {
      await removeTrustedBinding(mac);
      toast.success("Binding removed");
      queryClient.invalidateQueries({ queryKey: ["trusted-bindings"] });
    } catch (err) {
      toast.error(`Failed: ${err}`);
    }
  };

  const handleRemoveRule = async (id: number) => {
    try {
      await removeSuppressionRule(id);
      toast.success("Rule removed");
      queryClient.invalidateQueries({ queryKey: ["suppression-rules"] });
    } catch (err) {
      toast.error(`Failed: ${err}`);
    }
  };

  return (
    <div className="@container min-w-0 space-y-4">
      {/* Tab bar */}
      <div className="flex items-center overflow-x-auto border-b border-border">
        <div className="flex w-full flex-wrap gap-3 @[600px]:gap-6">
          {TABS.map((tab) => {
            const Icon = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                aria-pressed={isActive} onClick={() => setActiveTab(tab.id)}
                className={cn(
                  "flex shrink-0 items-center gap-2 pb-3 text-xs @[600px]:text-sm font-medium border-b-2 transition-colors",
                  isActive
                    ? "border-primary text-primary"
                    : "border-transparent text-muted-foreground hover:text-foreground hover:border-border"
                )}
              >
                <Icon size={18} className="hidden @[600px]:block" />
                {tab.label}
                {tab.id === "findings" && incidents.length > 0 && (
                  <Badge variant="secondary" className="ml-1 text-[10px] h-4 px-1.5">{incidents.length}</Badge>
                )}
                {tab.id === "exclusions" && (bindings.length + rules.length) > 0 && (
                  <Badge variant="secondary" className="ml-1 text-[10px] h-4 px-1.5">{bindings.length + rules.length}</Badge>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* ════════════════════════════════════════
          Dashboard Tab
         ════════════════════════════════════════ */}
      {activeTab !== "exclusions" && !incidentData && <LoadState error={isError} retry={refetch} />}
      {incidentData && isError && <p className="text-warning text-sm" role="status">Refresh failed. Showing the previous report.</p>}
      {activeTab === "dashboard" && incidentData && (
        <DetectionOverview incidents={incidents} labels={SUBTYPE_LABELS} open={openFindings} age={relativeTime} />
      )}

      {activeTab === "findings" && incidentData && (() => {
        // Filter incidents for the card list
        const allIncidents = incidents;
        const severityCounts = {
          threat: allIncidents.filter(i => i.severity === "threat").length,
          suspicious: allIncidents.filter(i => i.severity === "suspicious").length,
          informational: allIncidents.filter(i => i.severity === "informational").length,
        };

        const matchesFilters = (i: Incident) => {
          if (focus.host && i.device_mac !== focus.host) return false;
          if (focus.id && i.id !== focus.id) return false;
          if (severityFilter !== "all" && i.severity !== severityFilter) return false;
          if (ruleFilter !== "all" && i.subtype !== ruleFilter) return false;
          return true;
        };

        const matchesSearch = (i: Incident) => {
          if (!searchText) return true;
          const q = searchText.toLowerCase();
          return (
            (i.device_mac ?? "").toLowerCase().includes(q) ||
            (i.device_ip ?? "").toLowerCase().includes(q) ||
            (i.manufacturer ?? "").toLowerCase().includes(q) ||
            i.summary.toLowerCase().includes(q) ||
            (SUBTYPE_LABELS[i.subtype] ?? i.subtype).toLowerCase().includes(q)
          );
        };

        const sorted = allIncidents.filter(i => matchesFilters(i) && matchesSearch(i))
          .sort((a, b) => (b.last_seen ?? "").localeCompare(a.last_seen ?? ""));
        const visibleCount = sorted.length;

        return (
        <div className="space-y-3">
          {(focus.id || focus.host || severityFilter !== "all" || ruleFilter !== "all" || searchText) && (
            <button className="break-all text-xs text-primary" onClick={() => openFindings({})}>
              {focus.host ? focus.host + " · " : focus.id ? "Selected incident · " : ""}Reset filters
            </button>
          )}
          {/* Search bar */}
          <div className="relative">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-9 h-9 text-sm"
              placeholder="Search by MAC, IP, vendor or detection…"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
            />
            {searchText && (
              <button
                className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                onClick={() => setSearchText("")}
              >
                <X size={14} />
              </button>
            )}
          </div>

          <div className="flex h-1.5 gap-px overflow-hidden bg-muted" aria-label="Incidents by severity">
            {(["threat", "suspicious", "informational"] as const).map(sev => (
              <div key={sev} title={severityCounts[sev] + " " + sev}
                style={{ flex: severityCounts[sev], backgroundColor: SEVERITY_COLORS[sev].chart }} />
            ))}
          </div>
          {/* Severity pills + Rule dropdown + Export */}
          <div className="flex items-center gap-2 flex-wrap">
            <button
              onClick={() => setSeverityFilter("all")}
              className={cn(
                "px-2.5 py-1 rounded-full text-[11px] font-semibold uppercase transition-colors",
                severityFilter === "all"
                  ? "bg-primary/10 text-primary"
                  : "bg-muted/30 text-muted-foreground hover:bg-muted/50"
              )}
            >
              All
            </button>
            {(["threat", "suspicious", "informational"] as const).map((sev) => {
              const colors = SEVERITY_COLORS[sev];
              const isActive = severityFilter === sev;
              const count = severityCounts[sev];
              return (
                <button
                  key={sev}
                  onClick={() => setSeverityFilter(isActive ? "all" : sev)}
                  className={cn(
                    "px-2.5 py-1 rounded-full text-[11px] font-semibold uppercase transition-colors",
                    isActive
                      ? `${colors.bg} ${colors.text}`
                      : "bg-muted/30 text-muted-foreground hover:bg-muted/50"
                  )}
                >
                  {sev}
                  {count > 0 && <span className="ml-1 opacity-70">{count}</span>}
                </button>
              );
            })}

            <div className="w-px h-5 bg-border" />

            <Select value={ruleFilter} onValueChange={setRuleFilter}>
              <SelectTrigger className="w-44 h-8 text-xs">
                <SelectValue placeholder="All Rules" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Rules</SelectItem>
                {availableRules.map((r) => (
                  <SelectItem key={r} value={r}>
                    {SUBTYPE_LABELS[r] ?? r}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>

            <div className="ml-auto flex gap-1.5">
              <Button variant="outline" size="sm" className="text-xs h-7 gap-1" onClick={() => window.open(exportFindingsUrl("json"), "_blank")}>
                <Download size={12} /> JSON
              </Button>
              <Button variant="outline" size="sm" className="text-xs h-7 gap-1" onClick={() => window.open(exportFindingsUrl("csv"), "_blank")}>
                <Download size={12} /> CSV
              </Button>
            </div>
          </div>

          {/* Results count + Show Resolved toggle */}
          <div className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">
              Showing {visibleCount} of {allIncidents.length} incident{allIncidents.length !== 1 ? "s" : ""}
            </span>
            <button
              onClick={() => setShowResolved(!showResolved)}
              className={cn(
                "text-xs px-2.5 py-1 rounded-full transition-colors",
                showResolved
                  ? "bg-primary/10 text-primary"
                  : "bg-muted/30 text-muted-foreground hover:bg-muted/50"
              )}
            >
              {showResolved ? "Hide Resolved" : "Show Resolved"}
            </button>
          </div>

          {/* Card list */}
          <div className="space-y-2">
            {sorted.length === 0 && (
              <div className="rounded-xl bg-card border border-border flex flex-col items-center justify-center py-16 text-muted-foreground">
                <Shield size={32} className="mb-3" />
                <p className="font-medium text-foreground">No findings</p>
                <p className="text-xs mt-1">No incidents match the current view.</p>
              </div>
            )}

            {sorted.map((incident) => {
              const isExpanded = expandedIncidentId === incident.id;
              const colors = SEVERITY_COLORS[incident.severity] ?? SEVERITY_COLORS.informational;
              const showExpanded = isExpanded;
              const detail = detailCache[incident.id];
              const isResolved = incident.status === "resolved" || incident.status === "false_positive";


              return (
                <div
                  key={incident.id}
                  className={cn(
                    "transition-all duration-300",
                    isResolved && "opacity-60",
                  )}
                >
                  {/* Collapsed card */}
                  <button type="button" aria-expanded={isExpanded}
                    className={cn(
                      "w-full text-left bg-card border cursor-pointer transition-colors",
                      isExpanded ? "border-primary/40 shadow-md" : "border-border hover:border-primary/30 hover:shadow-sm",
                      colors.border, "border-l-[3px]"
                    )}
                    onClick={async () => {
                      if (isExpanded) {
                        setExpandedIncidentId(null);
                      } else {
                        setExpandedIncidentId(incident.id);
                        if (!detailCache[incident.id]) {
                          try {
                            const detail = await fetchIncidentDetail(incident.id);
                            setDetailCache((prev) => ({ ...prev, [incident.id]: detail }));
                          } catch { /* ignore */ }
                        }
                      }
                    }}
                  >
                    <div className="grid items-center grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-2 p-3 @[850px]:grid-cols-[8rem_minmax(0,1fr)_minmax(12rem,24%)_5rem] @[850px]:px-4">
                      <div className="flex items-center gap-2 flex-wrap">
                        <SeverityBadge severity={incident.severity} />
                        {isResolved && <span className="text-xs text-muted-foreground capitalize">
                          {incident.disposition?.replace(/_/g, " ") ?? "resolved"}
                        </span>}
                      </div>
                      <div className="min-w-0 col-span-full @[850px]:col-auto">
                        <div className="text-sm font-semibold break-words">
                          {SUBTYPE_LABELS[incident.subtype] ?? incident.subtype.replace(/_/g, " ")}
                          {incident.alert_count > 1 && <span className="ml-2 text-xs text-muted-foreground font-normal">{incident.alert_count} alerts</span>}
                        </div>
                        <p className="text-xs leading-5 text-muted-foreground break-words line-clamp-2">{incident.summary}</p>
                      </div>
                      <div className="min-w-0 col-span-full @[850px]:col-auto">
                        <div className="text-sm truncate">{incident.manufacturer || incident.device_ip || "Unknown host"}</div>
                        <div className="flex flex-wrap gap-x-2 font-mono text-[11px] text-muted-foreground break-all">
                          {incident.manufacturer && incident.device_ip && <span>{incident.device_ip}</span>}
                          <span>{incident.device_mac}</span>
                        </div>
                      </div>
                      <div className="col-start-2 row-start-1 @[850px]:col-start-4 flex items-center gap-2 justify-end text-xs text-muted-foreground">
                        {relativeTime(incident.last_seen)}<ChevronDown size={16} className={cn("transition-transform", isExpanded && "rotate-180")} />
                      </div>
                    </div>
                  </button>

                  {/* Expanded detail */}
                  {showExpanded && (
                    <div className="rounded-b-lg border border-t-0 border-border bg-card/50 overflow-hidden animate-in slide-in-from-top-1 duration-200">
                      <div className="px-5 py-5 space-y-6">
                        {!detail ? (
                          <p className="text-sm text-muted-foreground">Loading details...</p>
                        ) : (() => {
                          const dev = detail.device as any;
                          const ctx = detail.detection_context;
                          const alerts = detail.alert_messages ?? [];
                          const confColor = (c: number) =>
                            c >= 80 ? "hsl(var(--success))" : c >= 50 ? "hsl(var(--warning))" : "hsl(var(--destructive))";

                          return (
                            <>
                              {/* 1. WHY THIS TRIGGERED */}
                              {ctx && (
                                <div className="space-y-3">
                                  <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                    Why This Triggered
                                  </h3>
                                  {ctx.recommendation && (
                                    <div className="rounded-lg bg-yellow-500/[0.06] border border-yellow-500/20 p-4">
                                      <div className="flex items-start gap-2">
                                        <AlertTriangle size={14} className="text-yellow-500 mt-0.5 shrink-0" />
                                        <p className="text-sm leading-relaxed">
                                          {ctx.recommendation.replace(/^(CRITICAL|HIGH|WARNING|INFO):\s*/i, "")}
                                        </p>
                                      </div>
                                    </div>
                                  )}
                                  <div className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
                                    <span className="text-muted-foreground">Rule:</span>
                                    <span className="font-mono">{ctx.rule}</span>
                                    <span className="text-muted-foreground">Trigger:</span>
                                    <span>{ctx.trigger}</span>
                                    <span className="text-muted-foreground">Method:</span>
                                    <span className="text-muted-foreground">{ctx.method}</span>
                                  </div>
                                </div>
                              )}

                              {/* 2. DEVICE IDENTITY + CLASSIFICATION (side by side) */}
                              {dev && (
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                                  <div className="space-y-3">
                                    <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                      Device Identity
                                    </h3>
                                    <div className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
                                      <span className="text-muted-foreground">MAC:</span>
                                      <span className="font-mono">{dev.mac ?? incident.device_mac}</span>
                                      <span className="text-muted-foreground">Hostname:</span>
                                      <span>{dev.hostname || "—"}</span>
                                      <span className="text-muted-foreground">Vendor:</span>
                                      <span>{dev.manufacturer || incident.manufacturer || "—"}</span>
                                      <span className="text-muted-foreground">IPv4:</span>
                                      <span className="font-mono">{dev.ip_v4 || incident.device_ip || "—"}</span>
                                      <span className="text-muted-foreground">IPv6:</span>
                                      <span className="font-mono break-all">{dev.ip_v6 || "—"}</span>
                                    </div>
                                  </div>
                                  <div className="space-y-3">
                                    <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                      Classification
                                    </h3>
                                    <div className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
                                      <span className="text-muted-foreground">Category:</span>
                                      <span>{dev.device_type || "—"}</span>
                                      <span className="text-muted-foreground">Platform:</span>
                                      <span>{dev.os_family || "—"}</span>
                                      <span className="text-muted-foreground">Version:</span>
                                      <span>{dev.os_version || "—"}</span>
                                      <span className="text-muted-foreground">Certainty:</span>
                                      <div className="flex items-center gap-2">
                                        <span className="font-bold" style={{ color: confColor(dev.confidence ?? 0) }}>
                                          {dev.confidence ?? 0}%
                                        </span>
                                        <div className="flex-1 h-2 bg-muted rounded-full overflow-hidden max-w-[100px]">
                                          <div
                                            className="h-full rounded-full transition-all"
                                            style={{
                                              width: `${dev.confidence ?? 0}%`,
                                              background: confColor(dev.confidence ?? 0),
                                            }}
                                          />
                                        </div>
                                      </div>
                                    </div>
                                  </div>
                                </div>
                              )}

                              {/* 3. FINGERPRINT EVIDENCE */}
                              {detail.fingerprint_history && detail.fingerprint_history.length > 0 && (() => {
                                const seen = new Map<string, any>();
                                for (const fp of detail.fingerprint_history) {
                                  const key = `${fp.source}|${fp.device_type || ""}|${fp.manufacturer || ""}`;
                                  if (!seen.has(key) && (fp.device_type || fp.manufacturer || fp.os_family || fp.hostname))
                                    seen.set(key, fp);
                                }
                                const deduped = Array.from(seen.values());
                                if (deduped.length === 0) return null;
                                return (
                                  <div className="space-y-3">
                                    <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                      Fingerprint Evidence
                                    </h3>
                                    <div className="overflow-x-auto">
                                      <table className="w-full text-sm">
                                        <thead>
                                          <tr className="text-xs text-muted-foreground border-b border-border">
                                            <th className="text-left py-2 pr-4 font-medium">Time</th>
                                            <th className="text-left py-2 pr-4 font-medium">Source</th>
                                            <th className="text-left py-2 pr-4 font-medium">Category</th>
                                            <th className="text-left py-2 pr-4 font-medium">Vendor</th>
                                            <th className="text-left py-2 pr-4 font-medium">OS</th>
                                            <th className="text-left py-2 font-medium">Hostname</th>
                                          </tr>
                                        </thead>
                                        <tbody>
                                          {deduped.map((fp: any, i: number) => (
                                            <tr key={i} className="border-b border-border/50">
                                              <td className="py-2 pr-4 text-muted-foreground text-xs">
                                                {fp.timestamp ? relativeTime(fp.timestamp) : "—"}
                                              </td>
                                              <td className="py-2 pr-4">
                                                <Badge variant="outline" className="text-[10px] font-mono">{fp.source}</Badge>
                                              </td>
                                              <td className="py-2 pr-4">{fp.device_type || "—"}</td>
                                              <td className="py-2 pr-4">{fp.manufacturer || "—"}</td>
                                              <td className="py-2 pr-4">{fp.os_family || "—"}</td>
                                              <td className="py-2 font-mono text-xs">{fp.hostname || "—"}</td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  </div>
                                );
                              })()}

                              {/* 4. ARP BINDINGS */}
                              {detail.arp_history && detail.arp_history.length > 0 && (
                                <div className="space-y-3">
                                  <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                    ARP Bindings
                                  </h3>
                                  <div className="overflow-x-auto">
                                    <table className="w-full text-sm">
                                      <thead>
                                        <tr className="text-xs text-muted-foreground border-b border-border">
                                          <th className="text-left py-2 pr-4 font-medium">IP</th>
                                          <th className="text-left py-2 pr-4 font-medium">Interface</th>
                                          <th className="text-left py-2 pr-4 font-medium">Packets</th>
                                          <th className="text-left py-2 font-medium">Last Seen</th>
                                        </tr>
                                      </thead>
                                      <tbody>
                                        {detail.arp_history.map((h: any, i: number) => (
                                          <tr key={i} className="border-b border-border/50">
                                            <td className="py-2 pr-4 font-mono">{h.ip}</td>
                                            <td className="py-2 pr-4 text-muted-foreground">{h.interface || "—"}</td>
                                            <td className="py-2 pr-4 text-muted-foreground">{h.packets ?? "—"}</td>
                                            <td className="py-2 text-xs text-muted-foreground">
                                              {h.last_seen ? relativeTime(h.last_seen) : "—"}
                                            </td>
                                          </tr>
                                        ))}
                                      </tbody>
                                    </table>
                                  </div>
                                </div>
                              )}

                              {/* 5. RECENT OBSERVATIONS */}
                              {detail.recent_observations && detail.recent_observations.length > 0 && (() => {
                                const obsGrouped = new Map<string, { count: number; maxConf: number; lastTs: string | null }>();
                                for (const obs of detail.recent_observations) {
                                  const existing = obsGrouped.get(obs.source_type);
                                  if (!existing)
                                    obsGrouped.set(obs.source_type, { count: 1, maxConf: obs.confidence, lastTs: obs.timestamp });
                                  else {
                                    existing.count++;
                                    existing.maxConf = Math.max(existing.maxConf, obs.confidence);
                                  }
                                }
                                return (
                                  <div className="space-y-3">
                                    <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                      Recent Observations ({detail.recent_observations.length})
                                    </h3>
                                    <div className="overflow-x-auto">
                                      <table className="w-full text-sm">
                                        <thead>
                                          <tr className="text-xs text-muted-foreground border-b border-border">
                                            <th className="text-left py-2 pr-4 font-medium">Source</th>
                                            <th className="text-left py-2 pr-4 font-medium">Count</th>
                                            <th className="text-left py-2 pr-4 font-medium">Confidence</th>
                                            <th className="text-left py-2 font-medium">Last Seen</th>
                                          </tr>
                                        </thead>
                                        <tbody>
                                          {Array.from(obsGrouped.entries()).map(([source, data]) => (
                                            <tr key={source} className="border-b border-border/50">
                                              <td className="py-2 pr-4">
                                                <Badge variant="outline" className="text-[10px] font-mono">{source}</Badge>
                                              </td>
                                              <td className="py-2 pr-4 text-muted-foreground">
                                                {data.count}
                                              </td>
                                              <td className="py-2 pr-4">
                                                <span className={cn(
                                                  "font-medium",
                                                  data.maxConf >= 80 ? "text-green-400" : data.maxConf >= 50 ? "text-yellow-400" : "text-muted-foreground"
                                                )}>
                                                  {data.maxConf}%
                                                </span>
                                              </td>
                                              <td className="py-2 text-xs text-muted-foreground">
                                                {relativeTime(data.lastTs)}
                                              </td>
                                            </tr>
                                          ))}
                                        </tbody>
                                      </table>
                                    </div>
                                  </div>
                                );
                              })()}

                              {/* 6. ALERT HISTORY */}
                              {alerts.length > 0 && (
                                <div className="space-y-3">
                                  <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground">
                                    Alert History ({alerts.length})
                                  </h3>
                                  <div className="space-y-1.5">
                                    {alerts.slice(0, 10).map((a: any, i: number) => (
                                      <div key={i} className="rounded-lg bg-muted/20 px-4 py-2.5 text-sm flex items-start gap-3">
                                        <div className={cn("w-2 h-2 rounded-full mt-1.5 shrink-0", {
                                          "bg-red-500": a.severity === "critical" || a.severity === "high",
                                          "bg-yellow-500": a.severity === "warning",
                                          "bg-blue-500": a.severity === "info" || a.severity === "low",
                                        })} />
                                        <div className="flex-1 min-w-0">
                                          <p className="text-sm">{a.message}</p>
                                          <p className="text-[10px] text-muted-foreground mt-1">
                                            {new Date(a.timestamp).toLocaleString()}
                                          </p>
                                        </div>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}

                              {/* 7. ACTIONS + NOTES */}
                              <div className="space-y-4 pt-2 border-t border-border">
                                <div className="flex gap-2 flex-wrap items-center">
                                  {incident.status === "resolved" || incident.status === "false_positive" ? (
                                    <>
                                      <Badge variant="outline" className="text-xs capitalize">
                                        {incident.disposition?.replace("_", " ") ?? incident.status?.replace("_", " ")}
                                      </Badge>
                                      <Button
                                        size="sm"
                                        variant="outline"
                                        className="text-xs h-8"
                                        onClick={async (e) => {
                                          e.stopPropagation();
                                          await reopenIncident(incident.id);
                                          toast.success("Finding reopened");
                                          setExpandedIncidentId(null);
                                          queryClient.invalidateQueries({ queryKey: ["incidents"] });
                                          queryClient.invalidateQueries({ queryKey: ["incident-timeline"] });
                                        }}
                                      >
                                        Reopen
                                      </Button>
                                    </>
                                  ) : (
                                    <>
                                      {(["true_positive", "false_positive", "benign"] as const).map((disp) => (
                                        <Button
                                          key={disp}
                                          size="sm"
                                          variant="outline"
                                          className="text-xs h-8 capitalize"
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            resolveWithUndo(incident.id, disp);
                                          }}
                                        >
                                          {disp.replace("_", " ")}
                                        </Button>
                                      ))}
                                      <Select onValueChange={async (v) => {
                                        const { snoozeIncident: si } = await import("@/lib/api");
                                        await si(incident.id, Number(v));
                                        toast.success(`Snoozed for ${v}h`);
                                        setExpandedIncidentId(null);
                                        queryClient.invalidateQueries({ queryKey: ["incidents"] });
                                      }}>
                                        <SelectTrigger className="w-28 h-8 text-xs">
                                          <SelectValue placeholder="Snooze..." />
                                        </SelectTrigger>
                                        <SelectContent>
                                          <SelectItem value="1">1 hour</SelectItem>
                                          <SelectItem value="4">4 hours</SelectItem>
                                          <SelectItem value="24">24 hours</SelectItem>
                                        </SelectContent>
                                      </Select>
                                    </>
                                  )}
                                </div>

                                <div>
                                  <h3 className="text-xs font-semibold uppercase tracking-widest text-muted-foreground mb-2">
                                    Analyst Notes
                                  </h3>
                                  <textarea
                                    className="w-full h-20 rounded-lg border border-border bg-muted/20 px-4 py-3 text-sm resize-none focus:outline-none focus:ring-1 focus:ring-primary"
                                    placeholder="Add investigation notes..."
                                    defaultValue={(detail as any)?.notes ?? ""}
                                    onClick={(e) => e.stopPropagation()}
                                    onBlur={async (e) => {
                                      await saveIncidentNotes(incident.id, e.target.value);
                                    }}
                                  />
                                </div>
                              </div>
                            </>
                          );
                        })()}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
        );
      })()}

      {/* ════════════════════════════════════════
          Exclusions Tab
         ════════════════════════════════════════ */}
      {activeTab === "exclusions" && (
        <div className="space-y-6">
          {/* Add exclusion form */}
          <div className="rounded-xl bg-card border border-border overflow-hidden">
            <div className="px-5 py-3 border-b border-border">
              <h3 className="text-sm font-semibold">Add Exclusion</h3>
              <p className="text-[10px] text-muted-foreground mt-0.5">Add trusted bindings to allow known MAC-IP pairs, or suppression rules to silence specific detections.</p>
            </div>
            <div className="px-5 py-4">
              <div className="flex gap-3 items-end flex-wrap">
                <div>
                  <span className="text-xs text-muted-foreground">Type</span>
                  <Select value={exclusionType} onValueChange={setExclusionType}>
                    <SelectTrigger className="w-48 mt-1">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="trusted_binding">Trusted Binding</SelectItem>
                      <SelectItem value="suppression">Suppression Rule</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {exclusionType === "trusted_binding" ? (
                  <>
                    <div>
                      <span className="text-xs text-muted-foreground">MAC Address</span>
                      <Input placeholder="aa:bb:cc:dd:ee:ff" value={exMac} onChange={(e) => setExMac(e.target.value)} className="w-48 mt-1" />
                    </div>
                    <div>
                      <span className="text-xs text-muted-foreground">IP Address</span>
                      <Input placeholder="192.168.1.1" value={exIp} onChange={(e) => setExIp(e.target.value)} className="w-48 mt-1" />
                    </div>
                  </>
                ) : (
                  <>
                    <div>
                      <span className="text-xs text-muted-foreground">MAC (optional)</span>
                      <Input placeholder="aa:bb:cc:dd:ee:ff" value={exMac} onChange={(e) => setExMac(e.target.value)} className="w-40 mt-1" />
                    </div>
                    <div>
                      <span className="text-xs text-muted-foreground">IP (optional)</span>
                      <Input placeholder="192.168.1.1" value={exIp} onChange={(e) => setExIp(e.target.value)} className="w-40 mt-1" />
                    </div>
                    <div>
                      <span className="text-xs text-muted-foreground">Subtype (optional)</span>
                      <Input placeholder="dhcp_anomaly" value={exSubtype} onChange={(e) => setExSubtype(e.target.value)} className="w-40 mt-1" />
                    </div>
                    <div>
                      <span className="text-xs text-muted-foreground">Reason</span>
                      <Input placeholder="Known device" value={exReason} onChange={(e) => setExReason(e.target.value)} className="w-48 mt-1" />
                    </div>
                  </>
                )}

                <Button size="sm" className="text-xs h-9 gap-1.5" onClick={handleAddExclusion}>
                  <Plus size={14} />
                  Add
                </Button>
              </div>
            </div>
          </div>

          {/* Existing exclusions */}
          <div className="rounded-xl bg-card border border-border overflow-hidden">
            <div className="px-5 py-3 border-b border-border flex items-center gap-2">
              <h3 className="text-sm font-semibold">Active Exclusions</h3>
              <Badge variant="secondary" className="text-[10px]">{bindings.length + rules.length}</Badge>
            </div>
            <div className="divide-y divide-border">
              {bindings.map((b) => (
                <div key={b.mac} className="flex items-center justify-between px-5 py-3">
                  <div className="flex items-center gap-3">
                    <Badge variant="outline" className="text-[10px] uppercase font-semibold bg-green-500/10 text-green-400 border-green-500/30">Trusted</Badge>
                    <span className="font-mono text-sm">{b.mac}</span>
                    <span className="text-xs text-muted-foreground">{b.ip}</span>
                  </div>
                  <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive h-7 w-7 p-0" onClick={() => handleRemoveBinding(b.mac)}>
                    <Trash2 size={14} />
                  </Button>
                </div>
              ))}
              {rules.map((r) => (
                <div key={r.id} className="flex items-center justify-between px-5 py-3">
                  <div className="flex items-center gap-3">
                    <Badge variant="outline" className="text-[10px] uppercase font-semibold bg-yellow-500/10 text-yellow-400 border-yellow-500/30">Suppression</Badge>
                    {r.mac && <span className="font-mono text-sm">{r.mac}</span>}
                    {r.ip && <span className="text-xs">{r.ip}</span>}
                    {r.subtype && <Badge variant="secondary" className="text-[10px]">{SUBTYPE_LABELS[r.subtype] ?? r.subtype}</Badge>}
                    {r.reason && <span className="text-xs text-muted-foreground italic">{r.reason}</span>}
                  </div>
                  <Button variant="ghost" size="sm" className="text-destructive hover:text-destructive h-7 w-7 p-0" onClick={() => handleRemoveRule(r.id)}>
                    <Trash2 size={14} />
                  </Button>
                </div>
              ))}
              {bindings.length === 0 && rules.length === 0 && (
                <div className="px-5 py-12 text-center text-muted-foreground">
                  <Ban size={24} className="mx-auto mb-2 opacity-50" />
                  <p className="text-xs">No exclusions configured. Add trusted bindings or suppression rules above.</p>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
