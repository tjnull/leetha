import { useState, useRef, useCallback } from "react";
import { useQuery } from "@tanstack/react-query";
import { authHeaders, importPcap } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { IconConsole, IconDashboard, IconPatterns, IconSettings } from "@/components/layout/SidebarIcons";
import { LiveStream } from "@/components/stream/LiveStream";
import { StreamOverview } from "@/components/stream/StreamOverview";
import { noFilters } from "@/components/stream/packets";
import { useStream } from "@/components/stream/useStream";
import { cn } from "@/lib/utils";
import { Radio, Copy, Download, Upload } from "lucide-react";
import { toast } from "sonner";

interface CaptureStatus {
  running: boolean;
  interfaces: Array<{ name: string; capture_mode: string; bpf_filter: string; promisc: boolean; probe_mode: string }>;
  default_bpf: string;
  scapy_command: string | null;
}

const BPF_PRESETS: Array<{ name: string; description: string; filter: string }> = [
  { name: "Default (All Protocols)", description: "Capture all supported protocols", filter: "" },
  { name: "Web Traffic Only", description: "HTTP + HTTPS + DNS", filter: "tcp port 80 or tcp port 443 or udp port 53" },
  { name: "ARP Only", description: "ARP requests and replies", filter: "arp" },
  { name: "DHCP Only", description: "DHCPv4 + DHCPv6", filter: "udp port 67 or udp port 68 or udp port 546 or udp port 547" },
  { name: "DNS Only", description: "DNS + mDNS + LLMNR", filter: "udp port 53 or udp port 5353 or udp port 5355" },
  { name: "TLS Handshakes", description: "TLS Client Hello for fingerprinting", filter: "tcp port 443" },
  { name: "Discovery Protocols", description: "mDNS + SSDP + NetBIOS", filter: "udp port 5353 or udp port 1900 or udp port 137" },
  { name: "No ARP", description: "Everything except ARP", filter: "not arp" },
  { name: "Specific Host", description: "Traffic to/from a single IP", filter: "host 192.168.1.1" },
  { name: "Specific Subnet", description: "Traffic within a subnet", filter: "net 192.168.1.0/24" },
];

function FilterBuilderTab({ captureStatus }: { captureStatus: CaptureStatus | undefined }) {
  const currentBpf = captureStatus?.interfaces[0]?.bpf_filter ?? captureStatus?.default_bpf ?? "";
  const [draft, setDraft] = useState(currentBpf);

  const saveBpf = async () => {
    try {
      // Save to settings AND restart capture immediately
      await fetch("/api/settings", { method: "PUT", headers: authHeaders({ "Content-Type": "application/json" }), body: JSON.stringify({ bpf_filter: draft }) });
      const res = await fetch("/api/capture/restart", { method: "POST", headers: authHeaders({ "Content-Type": "application/json" }), body: JSON.stringify({ bpf_filter: draft }) });
      const data = await res.json();
      if (data.status === "restarted") {
        toast.success(`Filter applied: ${data.bpf_filter}`);
      } else {
        toast.success("Filter saved. Restart capture to apply.");
      }
    } catch { toast.error("Failed to apply filter"); }
  };

  return (
    <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4 @[900px]:p-5">
      <div className="bg-card border border-border p-5">
        <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-3">Current Active Filter</h3>
        <div className="flex flex-wrap gap-1.5 mb-3">
          {(currentBpf || "none").split(/ or /i).map((t, i) => (<span key={i} className="text-[11px] font-mono px-2 py-1 bg-yellow-400/10 text-warning border border-yellow-400/20">{t.trim()}</span>))}
        </div>
        <Button variant="outline" size="sm" className="text-xs gap-1" onClick={() => { navigator.clipboard.writeText(currentBpf); toast.success("Copied"); }}><Copy size={12} /> Copy</Button>
      </div>
      <div className="bg-card border border-border p-5">
        <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-3">Edit Filter</h3>
        <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={3} className="w-full border border-border bg-background px-3 py-2 text-sm font-mono text-warning focus:outline-none focus:ring-1 focus:ring-primary resize-vertical mb-3" placeholder="e.g. tcp port 443 or arp" />
        <div className="flex items-center gap-3">
          <Button size="sm" className="text-xs" onClick={saveBpf}>Save &amp; Apply on Restart</Button>
          <Button variant="outline" size="sm" className="text-xs" onClick={() => setDraft(currentBpf)}>Reset</Button>
        </div>
      </div>
      <div className="bg-card border border-border p-5">
        <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-3">Presets</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          {BPF_PRESETS.map((p) => (<button key={p.name} onClick={() => setDraft(p.filter || captureStatus?.default_bpf || "")} className="text-left bg-secondary/30 border border-border hover:border-primary/50 p-3 transition-colors"><div className="text-sm font-medium">{p.name}</div><div className="text-[11px] text-muted-foreground mt-0.5">{p.description}</div><code className="text-[10px] font-mono text-warning/70 mt-1 block truncate">{p.filter || "(default)"}</code></button>))}
        </div>
      </div>
      <div className="bg-card border border-border p-5">
        <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-3">BPF Reference</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-1.5 text-xs">
          {[["host 1.2.3.4", "Traffic to/from IP"], ["net 10.0.0.0/8", "Subnet"], ["port 443", "Port"], ["tcp port 80", "TCP only"], ["udp port 53", "UDP only"], ["src host 1.2.3.4", "Source only"], ["dst port 22", "Dest port"], ["ether host aa:bb:...", "MAC filter"], ["arp", "ARP only"], ["not port 22", "Exclude"], ["icmp or icmp6", "ICMP"], ["tcp[tcpflags] & tcp-syn != 0", "SYN packets"]].map(([e, d]) => (<div key={e} className="flex gap-2"><code className="font-mono text-success shrink-0">{e}</code><span className="text-muted-foreground">{d}</span></div>))}
        </div>
      </div>
    </div>
  );
}

// ═══════════════════════════════════════════
//  Tab: Capture Config
// ═══════════════════════════════════════════

function CaptureConfigTab({ captureStatus }: { captureStatus: CaptureStatus | undefined }) {
  if (!captureStatus) return <p className="text-sm text-muted-foreground p-4">Loading...</p>;
  const iface = captureStatus.interfaces[0];
  const bpf = iface?.bpf_filter ?? captureStatus.default_bpf;
  const names = captureStatus.interfaces.map((i) => i.name);
  const scapyIface = names.length === 1 ? `"${names[0]}"` : `[${names.map((n) => `"${n}"`).join(", ")}]`;
  const copyScapy = () => { navigator.clipboard.writeText(`sniff(iface=${scapyIface}, filter="${bpf}", prn=callback, promisc=${iface?.promisc ? "True" : "False"}, store=0)`); toast.success("Copied"); };

  return (
    <div className="min-h-0 flex-1 overflow-y-auto p-4 space-y-4 @[900px]:p-5">
      <div className="bg-card border border-border p-5">
        <div className="flex items-center gap-3 mb-4">
          <Radio size={16} className={captureStatus.running ? "text-success animate-pulse" : "text-muted-foreground"} />
          <span className="text-sm font-semibold">{captureStatus.running ? "Capture Running" : "Capture Stopped"}</span>
        </div>
        {captureStatus.interfaces.map((i) => (
          <div key={i.name} className="bg-secondary/30 border border-border p-4 mb-2">
            <div className="grid grid-cols-[100px_1fr] gap-2 text-sm">
              <span className="text-xs text-muted-foreground">Interface</span><span className="font-data font-semibold">{i.name}</span>
              <span className="text-xs text-muted-foreground">Mode</span><span className="font-data">{i.capture_mode}</span>
              <span className="text-xs text-muted-foreground">Promiscuous</span><span className={i.promisc ? "text-success" : "text-muted-foreground"}>{i.promisc ? "Yes" : "No"}</span>
              <span className="text-xs text-muted-foreground">Probe</span><span className="font-data">{i.probe_mode}</span>
            </div>
          </div>
        ))}
      </div>
      <div className="bg-card border border-border p-5">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground">Scapy Command</h3>
          <Button variant="outline" size="sm" className="text-xs gap-1" onClick={copyScapy}><Copy size={12} /> Copy</Button>
        </div>
        <pre className="border border-border bg-background p-4 font-mono text-sm leading-loose overflow-x-auto">
          <span className="text-info">sniff</span>{"(\n"}
          {"  iface="}<span className="text-success">{scapyIface}</span>{",\n"}
          {"  filter="}<span className="text-warning">&quot;...&quot;</span>{",\n"}
          {"  prn="}<span className="text-foreground">callback</span>{",\n"}
          {"  promisc="}<span className={iface?.promisc ? "text-success" : "text-red-400"}>{iface?.promisc ? "True" : "False"}</span>{",\n"}
          {"  store="}<span className="text-foreground">0</span>{"\n)"}
        </pre>
      </div>
      <div className="bg-card border border-border p-5">
        <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-3">Active BPF Filter</h3>
        <div className="flex flex-wrap gap-1.5">
          {bpf.split(/ or /i).map((t, i) => (<span key={i} className="text-[11px] font-mono px-2 py-1 bg-yellow-400/10 text-warning border border-yellow-400/20">{t.trim()}</span>))}
        </div>
      </div>

      {/* PCAP Export */}
      <div className="bg-card border border-border p-5">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-xs font-bold uppercase tracking-widest text-muted-foreground mb-1">Packet Export</h3>
            <p className="text-xs text-muted-foreground">Download captured packets as PCAP for analysis in Wireshark or other tools.</p>
          </div>
          <Button variant="outline" size="sm" className="text-xs gap-1.5" asChild>
            <a href="/api/capture/export" download="leetha-capture.pcap">
              <Download size={13} /> Export PCAP
            </a>
          </Button>
        </div>
      </div>
    </div>
  );
}

const tabs = [
  { id: "stream", label: "Live stream", short: "Live", icon: IconConsole },
  { id: "overview", label: "Overview", short: "Overview", icon: IconDashboard },
  { id: "filters", label: "Filter builder", short: "Filters", icon: IconPatterns },
  { id: "capture", label: "Capture config", short: "Capture", icon: IconSettings },
] as const;

export default function Console() {
  const [activeTab, setActiveTab] = useState<(typeof tabs)[number]["id"]>("stream");
  const stream = useStream();
  const [filters, change] = useState(noFilters);
  const [importing, setImporting] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const { data: captureStatus } = useQuery<CaptureStatus>({
    queryKey: ["capture-status"],
    queryFn: () => fetch("/api/capture/status", { headers: authHeaders() }).then((r) => r.json()),
    refetchInterval: 30000,
  });

  const handleFileUpload = async (file: File) => {
    setImporting(true);
    try {
      const result = await importPcap(file);
      toast.success(`Importing ${result.filename}...`);
    } catch (e: any) {
      toast.error(e.message || "Import failed");
    } finally {
      setImporting(false);
    }
  };

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    const file = e.dataTransfer.files?.[0];
    if (file) handleFileUpload(file);
  }, []);

  return (
    <div
      className="@container relative -m-4 flex min-h-0 flex-1 flex-col sm:-m-6"
      onDragOver={e => { e.preventDefault(); setDragOver(true); }}
      onDragLeave={() => setDragOver(false)}
      onDrop={handleDrop}
    >
      <div className="flex shrink-0 items-center gap-2 border-b px-3 @[720px]:px-5">
        <nav className="flex flex-1 items-center gap-3 @[480px]:gap-5 @[900px]:gap-7" aria-label="Packet stream views">
          {tabs.map(({ id, label, short, icon: Icon }) => (
            <button key={id} onClick={() => setActiveTab(id)} aria-pressed={activeTab === id}
              className={cn("-mb-px flex h-12 items-center gap-2 border-b-2 border-transparent text-xs font-medium text-muted-foreground hover:text-foreground @[820px]:text-sm",
                activeTab === id && "border-primary text-primary")}>
              <Icon size={18} className="hidden @[640px]:block" />
              <span className="hidden @[540px]:inline">{label}</span><span className="@[540px]:hidden">{short}</span>
            </button>
          ))}
        </nav>
        <input ref={fileInputRef} type="file" accept=".pcap,.pcapng,.cap" className="hidden"
          onChange={e => {
            const file = e.target.files?.[0];
            if (file) handleFileUpload(file);
            e.target.value = "";
          }} />
        <Button variant="outline" size="sm" className="text-xs" aria-label="Import PCAP" title="Import PCAP or drop a capture file here"
          onClick={() => fileInputRef.current?.click()} disabled={importing}>
          <Upload /><span className="hidden @[720px]:inline">{importing ? "Importing…" : "Import PCAP"}</span>
        </Button>
      </div>
      {dragOver && <div className="pointer-events-none absolute inset-0 z-20 grid place-items-center border-2 border-dashed border-primary bg-background/90 text-sm">
        Drop a .pcap, .pcapng or .cap file here
      </div>}
      {activeTab === "stream" && <LiveStream stream={stream} filters={filters} change={change} />}
      {activeTab === "overview" && <StreamOverview view={stream.view} paused={stream.paused} />}
      {activeTab === "filters" && <FilterBuilderTab captureStatus={captureStatus} />}
      {activeTab === "capture" && <CaptureConfigTab captureStatus={captureStatus} />}
    </div>
  );
}
