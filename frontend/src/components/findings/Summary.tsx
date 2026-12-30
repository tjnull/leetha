import { ChevronRight } from "lucide-react";
import { cn } from "@/lib/utils";
import { useState } from "react";

export function Summary({ metrics }: { metrics: {
  label: string; count: number; color: string; open: () => void;
}[] }) {
  return (
    <div className={cn("grid gap-2 @[650px]:gap-3", metrics.length === 6
      ? "grid-cols-2 @[460px]:grid-cols-3 @[860px]:grid-cols-6" : "grid-cols-2 @[650px]:grid-cols-4")}>
      {metrics.map(({ label, count, color, open }) => (
        <button key={label} type="button" aria-label={`${label} ${count.toLocaleString()}`} onClick={open}
          className="group min-w-0 border bg-card p-3 text-left hover:border-primary focus-visible:outline-primary @[820px]:p-4">
          <span className="flex items-center gap-2 text-xs font-medium @[900px]:text-[13px]">
            <span className="size-2 shrink-0" style={{ background: color }} />{label}
          </span>
          <span className="mt-2 flex items-end justify-between text-2xl font-semibold tabular-nums @[820px]:text-[28px]">
            {count.toLocaleString()}<ChevronRight size={15} className="mb-1 text-muted-foreground group-hover:text-primary" />
          </span>
        </button>
      ))}
    </div>
  );
}

export interface Rank {
  key: string;
  label: string;
  meta?: string;
  count: number;
}

export function Rankings({ title, unit, rows, open, color = "hsl(var(--primary))" }: {
  title: string; unit: string; rows: Rank[]; open: (key: string) => void; color?: string;
}) {
  const [expanded, setExpanded] = useState(false);
  const sorted = [...rows].sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
  const max = sorted[0]?.count || 1;
  return (
    <section className="min-w-0 border bg-card p-4 @[900px]:p-5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-1">
        <h2 className="text-[15px] font-semibold">{title}</h2>
        <span className="text-xs text-muted-foreground">{unit}</span>
      </div>
      <div className={cn("divide-y", expanded && "max-h-96 overflow-y-auto")}>
        {(expanded ? sorted : sorted.slice(0, 5)).map(({ key, label, count, meta }) => {
          return (
            <button key={key} type="button" onClick={() => open(key)} title={[label, meta].filter(Boolean).join(" · ")}
              className="flex w-full items-center gap-3 py-2.5 text-left text-[13px] hover:bg-secondary focus-visible:outline-offset-[-2px]">
              <span className="min-w-0 flex-1">
                <span className="flex gap-2">
                  <span className="truncate">{label}</span>
                  {meta && <span className="truncate text-xs text-muted-foreground">{meta}</span>}
                </span>
                <span className="mt-1.5 block h-1.5 bg-muted">
                  <span className="block h-full" style={{ background: color, width: `${100 * count / max}%` }} />
                </span>
              </span>
              <span className="min-w-6 text-right font-mono">{count.toLocaleString()}</span>
            </button>
          );
        })}
      </div>
      {rows.length > 5 && (
        <button className="mt-1.5 text-xs text-primary" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
          {expanded ? "Show top 5" : `Show all ${rows.length}`}
        </button>
      )}
      {!rows.length && <p className="py-10 text-center text-sm text-muted-foreground">No matching records</p>}
    </section>
  );
}

export function LoadState({ error, retry }: { error: boolean; retry: () => void }) {
  return (
    <div role="status" className="border bg-card p-10 text-center text-sm text-muted-foreground">
      {error ? <>Findings unavailable. <button className="text-primary underline" onClick={retry}>Retry</button></> : "Loading findings…"}
    </div>
  );
}
