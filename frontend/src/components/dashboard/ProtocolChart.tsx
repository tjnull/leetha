import { IconProtocols } from "./IconProtocols";
import { Expand } from "lucide-react";
import { Dialog, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import type { ProtocolCount } from "@/lib/api";

const colors = ["#27d7c4", "#609dff", "#a78bfa", "#ffba5b", "#f77999", "#8193ad"];

function protocolLabel(protocol: string) {
  return protocol.replace(/_/g, " ").toUpperCase();
}

function share(count: number, total: number) {
  if (count && count / total < .001) return "<0.1%";
  return (count / total).toLocaleString(undefined, { style: "percent", maximumFractionDigits: 1 });
}

export function ProtocolChart({ data, error }: { data?: ProtocolCount[]; error: boolean }) {
  const protocols = data ?? [];
  const total = protocols.reduce((sum, p) => sum + p.count, 0);
  const grouped = protocols.length > colors.length;
  const visible = grouped ? protocols.slice(0, colors.length - 1) : protocols;
  const slices = visible.map((p, i) => ({ name: protocolLabel(p.protocol), count: p.count, fill: colors[i] }));
  if (grouped) {
    const rest = protocols.slice(visible.length);
    slices.push({ name: "Other", count: rest.reduce((sum, p) => sum + p.count, 0), fill: colors[colors.length - 1] });
  }

  return (
    <section className="@container flex min-w-0 flex-col border bg-card p-4 sm:p-5">
      <div className="flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-base font-semibold">
          <IconProtocols size={20} /> Protocol distribution
        </h2>
        {total > 0 && (
          <Dialog>
            <DialogTrigger title="View protocol details" className="p-2 text-muted-foreground hover:bg-secondary hover:text-foreground">
              <Expand size={16} />
            </DialogTrigger>
            <DialogContent className="max-h-[85dvh] overflow-auto bg-card">
              <DialogTitle>Protocol distribution</DialogTitle>
              <DialogDescription>Share of {total.toLocaleString()} observations across the top {protocols.length} protocols in the last 24 hours.</DialogDescription>
              {protocols.map(p => (
                <div key={p.protocol} className="text-sm">
                  <div className="mb-1.5 flex items-baseline gap-2 tabular-nums">
                    <span className="mr-auto break-all">{protocolLabel(p.protocol)}</span>
                    <span>{p.count.toLocaleString()}</span>
                    <span className="w-15 text-right text-muted-foreground">{share(p.count, total)}</span>
                  </div>
                  <div className="h-1.5 bg-secondary">
                    <div className="h-full bg-primary" style={{ width: `${100 * p.count / total}%` }} />
                  </div>
                </div>
              ))}
            </DialogContent>
          </Dialog>
        )}
      </div>
      <div className="mt-3 text-xs text-muted-foreground">Last 24 hours{protocols.length === 15 && " · Top 15 protocols"}</div>
      {error || !total ? (
        <div role="status" className="grid min-h-36 flex-1 place-items-center text-sm text-muted-foreground">
          {error ? "Protocol data unavailable" : !data ? "Loading protocols…" : "No protocols observed"}
        </div>
      ) : (
        <div className="flex flex-1 flex-col pt-5">
          <div className="flex h-6 divide-x-2 divide-card" aria-hidden>
            {slices.map(s => (
              <div key={s.name} style={{ flex: s.count, backgroundColor: s.fill }}
                title={`${s.name} · ${share(s.count, total)}`} />
            ))}
          </div>
          <ul className="mt-3 grid flex-1 divide-y">
            {slices.map(s => (
              <li key={s.name} className="flex min-w-0 items-center gap-2.5 py-2 text-[13px] tabular-nums">
                <span className="size-2.5 shrink-0" style={{ background: s.fill }} />
                <span className="mr-auto break-all">{s.name}</span>
                <span className="text-muted-foreground">{s.count.toLocaleString()}</span>
                <span className="w-15 shrink-0 text-right font-medium">{share(s.count, total)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
