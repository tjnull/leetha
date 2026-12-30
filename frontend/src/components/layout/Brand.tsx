export function BrandMark({ size = 31 }: { size?: number }) {
  return (
    <svg viewBox="0 0 32 32" width={size} height={size} fill="currentColor" className="text-primary" aria-hidden>
      <path d="M1 1h8v22h22v8H1z" />
      <path d="M13 1h7v11h11v7H13z" opacity=".75" />
      <rect x="24" y="1" width="7" height="7" opacity=".5" />
    </svg>
  );
}

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3 text-foreground" aria-label="Leetha">
      <BrandMark />
      {!compact && <span className="text-[19px] font-bold tracking-[.15em]">LEETHA</span>}
    </div>
  );
}
