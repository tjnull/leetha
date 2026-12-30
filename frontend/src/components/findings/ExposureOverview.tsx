import { useMemo } from "react";
import type { AttackFinding } from "@/lib/api";
import { Summary, Rankings, type Rank } from "./Summary";

const levels = [
  { key: "critical", label: "Critical", color: "hsl(var(--destructive))" },
  { key: "high", label: "High", color: "#f28c50" },
  { key: "medium", label: "Medium", color: "hsl(var(--warning))" },
  { key: "low", label: "Low", color: "hsl(var(--info))" },
  { key: "info", label: "Info", color: "hsl(var(--violet))" },
];

export function hostKey(dev: AttackFinding["affected_devices"][number]) {
  return (dev.mac || dev.ip || dev.hostname || "").toLowerCase();
}

export function groupExposures(findings: AttackFinding[]) {
  const categories = new Map<string, Map<string, number>>();
  const hosts = new Map<string, Rank>();
  for (const f of findings) {
    const counts = categories.get(f.category) ?? new Map<string, number>();
    counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
    categories.set(f.category, counts);
    const seen = new Set<string>();
    for (const dev of f.affected_devices ?? []) {
      const key = hostKey(dev);
      if (!key || seen.has(key)) continue;
      seen.add(key);
      const entry = hosts.get(key) ?? { key, label: dev.hostname || dev.ip || dev.mac,
        meta: dev.hostname ? dev.ip || dev.mac : dev.ip ? dev.mac : "", count: 0 };
      entry.count++;
      hosts.set(key, entry);
    }
  }
  const rows = [...categories].map(([category, counts]) => ({
    category, counts, total: [...counts.values()].reduce((s, n) => s + n, 0),
  })).sort((a, b) => b.total - a.total);
  return { rows, hosts: [...hosts.values()] };
}

export type ExposureFilters = { severity?: string; category?: string; host?: string; rule?: string };

export function ExposureOverview({ findings, labels, chainCount, open, chains }: {
  findings: AttackFinding[]; labels: Record<string, string>; chainCount: number;
  open: (filters: ExposureFilters) => void; chains: () => void;
}) {
  const { rows, hosts } = useMemo(() => groupExposures(findings), [findings]);
  const max = Math.max(1, ...rows.flatMap(row => [...row.counts.values()]));
  const priority = levels.flatMap(l => findings.filter(f => f.severity === l.key)).slice(0, 5);
  return (
    <div className="space-y-4">
      <Summary metrics={[...levels.map(l => ({
        label: l.label, color: l.color, count: findings.filter(f => f.severity === l.key).length,
        open: () => open({ severity: l.key }),
      })), { label: "Chains", color: "hsl(var(--primary))", count: chainCount, open: chains }]} />
      <div className="grid gap-4 @[900px]:grid-cols-[1.4fr_1fr]">
        <section className="@container min-w-0 border bg-card p-4 @[900px]:p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-[15px] font-semibold">Exposure by category</h2>
            <button className="text-xs text-primary" onClick={() => open({})}>{findings.length} findings →</button>
          </div>
          <p className="mt-1 text-xs text-muted-foreground">Select a count to review the matching findings.</p>
          {rows.length ? (
            <table className="mt-3 w-full table-fixed border-separate border-spacing-1 text-center text-xs tabular-nums">
              <thead><tr>
                <th className="w-[34%] text-left font-medium text-muted-foreground">Category</th>
                {levels.map(l => <th className="pb-1 font-medium" key={l.key}>
                  <span className="hidden @[430px]:inline">{l.label}</span>
                  <abbr className="no-underline @[430px]:hidden" title={l.label}>{l.label.slice(0, 1)}</abbr>
                </th>)}
              </tr></thead>
              <tbody>{rows.map(({ category, counts }) => (
                <tr key={category}>
                  <th scope="row" className="text-left font-medium">
                    <button className="w-full break-words py-1 text-left hover:text-primary" onClick={() => open({ category })}>
                      {labels[category] ?? category}
                    </button>
                  </th>
                  {levels.map(({ key, label, color }) => {
                    const count = counts.get(key) ?? 0;
                    return <td key={key} className="h-9 bg-secondary/50">
                      {count ? <button type="button" className="size-full font-semibold hover:outline hover:outline-primary"
                        style={{ background: `color-mix(in srgb, ${color} ${15 + 35 * count / max}%, transparent)` }}
                        aria-label={`${labels[category] ?? category}, ${label}, ${count}`}
                        onClick={() => open({ severity: key, category })}>{count}</button>
                        : <span className="text-muted-foreground">–</span>}
                    </td>;
                  })}
                </tr>
              ))}</tbody>
            </table>
          ) : <p className="py-10 text-center text-sm text-muted-foreground">No exposures reported</p>}
        </section>
        <Rankings title="Affected hosts" unit="Distinct findings" rows={hosts} open={host => open({ host })} />
      </div>
      <section className="border bg-card">
        <div className="flex items-center justify-between border-b p-4">
          <h2 className="text-[15px] font-semibold">Highest severity findings</h2>
          <button className="text-xs text-primary" onClick={() => open({})}>View all →</button>
        </div>
        {priority.map(f => (
          <button key={f.rule_id} onClick={() => open({ rule: f.rule_id })}
            className="flex w-full items-center gap-3 border-b px-4 py-3 text-left text-[13px] last:border-0 hover:bg-secondary">
            <span className="flex w-20 shrink-0 items-center gap-2 capitalize">
              <span className="size-2" style={{ background: levels.find(l => l.key === f.severity)?.color }} />{f.severity}
            </span>
            <span className="min-w-0 flex-1">{f.title || f.name || f.rule_id}</span>
            <span className="hidden text-xs text-muted-foreground @[590px]:inline">{labels[f.category] ?? f.category}</span>
          </button>
        ))}
        {!priority.length && <p className="p-5 text-sm text-muted-foreground">No findings reported</p>}
      </section>
    </div>
  );
}
