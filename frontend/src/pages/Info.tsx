import { useLayoutEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronLeft, ChevronRight, Search } from "lucide-react";
import { IconDocumentation } from "@/components/layout/SidebarIcons";
import { authHeaders } from "@/lib/api";
import { cn } from "@/lib/utils";

type Guide = { slug: string; title: string };
type Article = Guide & { html: string };

// Only these sample screens are part of the dashboard build. The Markdown
// keeps repository-relative URLs so readers can also use it outside Leetha.
const screenshots = import.meta.glob<string>(
  "../../../docs/images/{login,host-inventory,topology-grouped,subnet-map,detections,exposure,stream,feeds}.png",
  { eager: true, query: "?url", import: "default" },
);

async function readWiki<T>(path: string): Promise<T> {
  const response = await fetch(path, { headers: authHeaders() });
  if (!response.ok) throw new Error(response.status === 404 ? "Guide not found" : "Could not load documentation");
  return response.json();
}

function prepareArticle(html: string) {
  const template = document.createElement("template");
  template.innerHTML = html;
  const sections = Array.from(template.content.querySelectorAll("h2[id], h3[id]"), heading => ({
    id: heading.id, title: heading.textContent, nested: heading.tagName === "H3",
  }));
  for (const table of template.content.querySelectorAll("table")) {
    const wrapper = document.createElement("div");
    wrapper.className = "wiki-table";
    table.replaceWith(wrapper);
    wrapper.append(table);
  }
  for (const image of template.content.querySelectorAll("img")) {
    const path = image.getAttribute("src")?.replace(/^\.\.\/images\//, "../../../docs/images/");
    const url = path && screenshots[path];
    if (!url) continue;
    image.src = url;
    image.setAttribute("loading", "lazy");
    const link = document.createElement("a");
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener";
    link.title = "Open full-size screenshot in a new tab";
    image.replaceWith(link);
    link.append(image);
  }
  return { sections, markup: { __html: template.innerHTML } };
}

export default function Info() {
  const { slug = "home" } = useParams();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const [menuOpen, setMenuOpen] = useState(false);
  const [filter, setFilter] = useState("");
  const reader = useRef<HTMLDivElement>(null);

  const index = useQuery({
    queryKey: ["wiki-index"],
    queryFn: () => readWiki<{ pages: Guide[] }>("/api/wiki"),
    staleTime: Infinity,
  });
  const article = useQuery({
    queryKey: ["wiki", slug],
    queryFn: () => readWiki<Article>(`/api/wiki/${encodeURIComponent(slug)}`),
    staleTime: 60000,
    retry: false,
  });

  const pages = index.data?.pages ?? [];
  const position = pages.findIndex(p => p.slug === slug);
  const previous = pages[position - 1];
  const next = position >= 0 ? pages[position + 1] : undefined;
  const matches = pages.filter(p => p.title.toLowerCase().includes(filter.trim().toLowerCase()));
  const content = useMemo(() => prepareArticle(article.data?.html ?? ""), [article.data?.html]);

  useLayoutEffect(() => {
    const pane = reader.current;
    if (!pane || !article.data) return;
    const target = hash && document.getElementById(hash.slice(1));
    pane.scrollTop = target && pane.contains(target)
      ? pane.scrollTop + target.getBoundingClientRect().top - pane.getBoundingClientRect().top - 16
      : 0;
  }, [slug, hash, article.data]);

  function followLink(event: MouseEvent<HTMLElement>) {
    if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    const href = (event.target as Element).closest("a")?.getAttribute("href");
    if (href?.startsWith("/docs/") || href?.startsWith("#")) {
      event.preventDefault();
      navigate(href);
    }
  }

  const navLink = "inline-flex min-h-9 min-w-9 items-center justify-center gap-1 hover:bg-secondary hover:text-foreground";
  return (
    <div className="@container -m-4 flex min-h-0 flex-1 sm:-m-6">
      <div className="flex min-h-0 min-w-0 flex-1 flex-col @[820px]:flex-row">
        <button className="flex items-center gap-2 border-b bg-card px-4 py-3 text-sm @[820px]:hidden"
          aria-expanded={menuOpen} aria-controls="guide-index" onClick={() => setMenuOpen(!menuOpen)}>
          <IconDocumentation size={17} /> Guides
          <span className="ml-auto truncate text-muted-foreground">{article.data?.title}</span>
          <ChevronDown size={16} className={menuOpen ? "rotate-180" : ""} />
        </button>
        <nav id="guide-index" aria-label="Guides"
          className={cn("min-h-0 flex-col border-b bg-card @[820px]:flex @[820px]:w-60 @[820px]:border-r @[820px]:border-b-0",
            menuOpen ? "flex max-h-[55dvh] @[820px]:max-h-none" : "hidden")}>
          <div className="border-b p-3">
            <div className="mb-3 hidden items-center gap-2 text-sm font-semibold @[820px]:flex">
              <IconDocumentation size={18} /> Guides
              <span className="ml-auto font-mono text-xs text-muted-foreground">{pages.length}</span>
            </div>
            <label className="flex items-center gap-2 border bg-background px-2.5 focus-within:border-primary">
              <Search size={15} className="text-muted-foreground" />
              <input type="search" placeholder="Filter guides by title" aria-label="Filter guides by title"
                className="h-9 min-w-0 flex-1 bg-transparent text-sm outline-none"
                value={filter} onChange={e => setFilter(e.target.value)} />
            </label>
          </div>
          <div className="overflow-y-auto py-1.5 text-sm">
            {index.isLoading ? <p className="p-3">Loading guides…</p> : index.isError ? (
              <button className="p-3 text-primary" onClick={() => index.refetch()}>Retry loading guides</button>
            ) : !matches.length && <p className="p-3 text-muted-foreground" role="status">No matching guides</p>}
            {matches.map(page => (
              <Link key={page.slug} to={`/docs/${page.slug}`} aria-current={slug === page.slug ? "page" : undefined}
                onClick={() => { setMenuOpen(false); setFilter(""); }}
                className={cn("block border-l-2 px-3.5 py-2",
                  slug === page.slug ? "border-primary bg-primary/10 font-semibold text-primary"
                    : "border-transparent text-muted-foreground hover:bg-secondary hover:text-foreground")}>
                {page.title}
              </Link>
            ))}
          </div>
        </nav>
        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          <div className="flex items-center gap-2 border-b px-3 py-2 text-xs text-muted-foreground sm:px-5">
            {content.sections.length > 0 && (
              <select aria-label="Jump to section" className="h-9 min-w-0 max-w-64 flex-1 truncate border bg-background px-2 text-sm text-foreground"
                value={hash.slice(1)} onChange={e => navigate({ hash: e.target.value })}>
                <option value="">On this page</option>
                {content.sections.map(s => <option key={s.id} value={s.id}>{s.nested && "— "}{s.title}</option>)}
              </select>
            )}
            <nav className="ml-auto flex shrink-0 items-center gap-1" aria-label="Reading order">
              {previous && <Link to={`/docs/${previous.slug}`} className={navLink} title={previous.title}
                aria-label={`Previous guide, ${previous.title}`}><ChevronLeft size={16} /><span className="hidden pr-2 @[620px]:inline">Previous</span></Link>}
              {position >= 0 && <span className="px-1 font-mono tabular-nums">{position + 1} / {pages.length}</span>}
              {next && <Link to={`/docs/${next.slug}`} className={navLink} title={next.title}
                aria-label={`Next guide, ${next.title}`}><span className="hidden pl-2 @[620px]:inline">Next</span><ChevronRight size={16} /></Link>}
            </nav>
          </div>
          <div ref={reader} className="min-h-0 flex-1 overflow-y-auto">
            {article.isLoading ? <p className="p-6 text-muted-foreground" role="status">Loading guide…</p>
              : article.error ? (
                <div role="alert" className="space-y-3 p-6">
                  <p>{article.error.message}</p>
                  <Link to="/docs/home" className="text-primary underline">Open the guide index</Link>
                  <button className="ml-4 underline" onClick={() => article.refetch()}>Retry</button>
                </div>
              ) : (
                <article className="wiki-content mx-auto max-w-4xl px-4 py-5 sm:px-8 sm:py-7"
                  onClick={followLink} dangerouslySetInnerHTML={content.markup} />
              )}
          </div>
        </div>
      </div>
    </div>
  );
}
