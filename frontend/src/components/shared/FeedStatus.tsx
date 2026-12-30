import type { SourceInfo } from "@/lib/api";

export const feedLabels = {
  recent: "Recently synced", due: "Refresh due", unknown: "Sync date unknown", missing: "No snapshot",
};

export type FeedState = keyof typeof feedLabels;

export function feedState(source: SourceInfo, now: number): FeedState {
  const f = source.freshness;
  if (!f) return "missing";
  const age = now - Date.parse(f.last_synced_at);
  if (f.date_basis === "file" || f.entry_count == null || !Number.isFinite(age) || age < 0 || !source.refresh_days) return "unknown";
  return age >= source.refresh_days * 86400000 ? "due" : "recent";
}

export const feedTone = {
  recent: "text-success", due: "text-warning", unknown: "text-muted-foreground", missing: "text-destructive",
};

export function FeedStatus({ source, now }: { source: SourceInfo; now: number }) {
  const f = source.freshness;
  const state = feedState(source, now);
  const url = source.source_type === "git_multifile" && source.name === "recog"
    ? "https://github.com/rapid7/recog/tree/main/xml" : source.url;
  return (
    <>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
        <span className={feedTone[state]}>{feedLabels[state]}</span>
        {source.publisher && <span className="text-muted-foreground">{source.publisher} · {source.provenance}</span>}
        {url.startsWith("https://") && <a href={url} title={source.url} target="_blank" rel="noopener noreferrer"
          className="text-primary hover:underline">Upstream ↗</a>}
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">{source.description}</p>
      {f && (
        <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {Number.isFinite(Date.parse(f.last_synced_at)) && <span>
            {f.date_basis === "file" ? "File modified" : state === "unknown" ? "Recorded date" : "Last synced"}{" "}
            <time dateTime={f.last_synced_at}>{new Date(f.last_synced_at).toLocaleString()}</time>
          </span>}
          {f.entry_count != null && <span>{f.entry_count.toLocaleString()} entries</span>}
          {source.refresh_days && <span>Refresh interval · {source.refresh_days} days</span>}
          {f.upstream_etag && <span className="max-w-full truncate font-mono" title={f.upstream_etag}>ETag {f.upstream_etag}</span>}
        </div>
      )}
    </>
  );
}
