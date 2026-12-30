interface Category {
  name: string;
  count: number;
  color: string;
}

export function CategoryBars({ data }: { data: Category[] }) {
  const ranked = [...data].sort((a, b) => b.count - a.count);
  const max = ranked[0]?.count || 1;

  return (
    <ul className="@container space-y-4">
      {ranked.map(({ name, count, color }, index) => (
        <li key={index} className="grid grid-cols-[1fr_auto] items-center gap-x-4 gap-y-1.5 text-sm @[480px]:grid-cols-[11rem_1fr_4rem]">
          <span className="break-words">{name}</span>
          <div className="col-span-full row-start-2 h-2 overflow-hidden bg-muted @[480px]:col-auto @[480px]:row-auto">
            <div className="h-full rounded-full" style={{ width: `${100 * count / max}%`, backgroundColor: color }} />
          </div>
          <span className="text-right font-medium tabular-nums">{count.toLocaleString()}</span>
        </li>
      ))}
    </ul>
  );
}
