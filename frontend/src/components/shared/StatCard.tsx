import type { IconProps } from "./Pictogram";
import { cn } from "@/lib/utils";

interface StatCardProps {
  label: string;
  value?: number;
  sub: string;
  icon: React.ComponentType<IconProps>;
  accent: string;
  series?: number[];
  bars?: boolean;
}

function Sparkline({ values, bars }: { values: number[]; bars?: boolean }) {
  const max = Math.max(1, ...values);
  const step = 100 / values.length;
  const path = values.map((v, i) =>
    `${i ? "V" : "M0,"}${34 - 31 * v / max}H${(i + 1) * step}`
  ).join(" ");
  return (
    <svg viewBox="0 0 100 36" preserveAspectRatio="none" className="h-10 w-[40%] min-w-0" aria-hidden>
      {bars ? values.map((v, i) => (
        <rect key={i} x={i * 100 / values.length} y={34 - 31 * v / max}
          width={Math.min(8, 70 / values.length)} height={31 * v / max} fill="currentColor" />
      )) : (
        <>
          <path d={`${path}V36H0Z`} fill="currentColor" fillOpacity=".12" />
          <path d={path} fill="none" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
        </>
      )}
    </svg>
  );
}

export function StatCard({ label, value, sub, icon: Icon, accent, series, bars }: StatCardProps) {
  return (
    <div className={cn("@container border bg-card p-3.5 sm:p-5", accent)}>
      <div className="mb-3 flex items-center gap-1.5 @[140px]:gap-2.5">
        <span className="hidden size-8 shrink-0 @[135px]:grid place-items-center bg-current/10">
          <Icon size={20} className="[--icon-accent:currentColor]" />
        </span>
        <span className="text-[13px] font-medium text-foreground/85">{label}</span>
      </div>
      <div className="flex items-center justify-between gap-1">
        <span className="text-[22px] @[145px]:text-[26px] font-semibold leading-tight tracking-tight text-foreground tabular-nums @[200px]:text-[30px]"
          title={value?.toLocaleString()}>
          {value == null ? "—" : value >= 100000 ? value.toLocaleString(undefined, { notation: "compact", maximumFractionDigits: 1 }) : value.toLocaleString()}
        </span>
        {series && series.length > 0 && <Sparkline values={series} bars={bars} />}
      </div>
      <div className="mt-1 text-xs text-muted-foreground">{sub}</div>
    </div>
  );
}
