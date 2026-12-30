"""Check that the guides shipped with Leetha stay usable in the web reader."""

import re
from pathlib import Path

from leetha.ui.web import app as web

WIKI = Path(__file__).resolve().parents[2] / "docs" / "wiki"


async def test_guide_index_covers_the_repository():
    pages = (await web.api_wiki_pages())["pages"]
    assert pages[0]["slug"] == "home"
    assert len(pages) == len(web._WIKI_SLUG_MAP)
    assert {web._WIKI_SLUG_MAP[p["slug"]][0] for p in pages} == {
        path.name for path in WIKI.glob("*.md")
    }
    assert (await web.api_wiki_page("unknown-guide")).status_code == 404


async def test_rendered_wiki_links_and_sections():
    pages = {
        f"/docs/{slug}": (await web.api_wiki_page(slug))["html"]
        for slug in web._WIKI_SLUG_MAP
    }
    for path, html in pages.items():
        assert html.count("<h1") == 1, path
        for href in re.findall(r'<a href="([^"]+)"', html):
            if href.startswith(("https://", "http://", "mailto:")):
                continue
            target, _, anchor = href.partition("#")
            assert (target or path) in pages, (path, href)
            if anchor:
                assert f'id="{anchor}"' in pages[target or path], (path, href)
        for src in re.findall(r'<img [^>]*src="([^"]+)"', html):
            assert (WIKI / src).is_file(), (path, src)


def test_dashboard_api_tables_match_registered_routes():
    routes = web.fastapi_app.openapi()["paths"]
    guide = (WIKI / "Web-Dashboard.md").read_text(encoding="utf-8")
    entries = re.findall(r"^\| `?([A-Z]+)`? \| `(/[^`]+)`", guide, re.MULTILINE)
    assert entries
    for verb, path in entries:
        assert verb.lower() in routes.get(path, {}), (verb, path)
