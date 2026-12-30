"""
FastAPI web backend for LEETHA.

Serves the dashboard HTML, provides REST API endpoints for devices/alerts,
and a WebSocket for real-time updates from the capture engine.
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

import uvicorn
from fastapi import (
    FastAPI, WebSocket, WebSocketDisconnect, Request, UploadFile, File,
    HTTPException,
)
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse

from leetha.app import LeethaApp

logger = logging.getLogger(__name__)

web_dir = Path(__file__).parent
app_instance: LeethaApp | None = None
_auth_enabled: bool = False

#: Seconds uvicorn may spend draining connections on shutdown.
#:
#: uvicorn's own default is None, i.e. wait forever. The dashboard keeps a
#: websocket open for live device updates, so there is always at least one
#: connection that will not close on its own -- which left Ctrl+C sitting on
#: "Waiting for connections to close" until the user hammered it into a force
#: quit. Bounding the drain makes shutdown terminate on its own.
WEB_SHUTDOWN_TIMEOUT = 3

#: Signalled when the server is shutting down, so streaming endpoints can stop
#: waiting on an idle queue and close their connection.
_web_shutdown = asyncio.Event()


def get_web_shutdown_event() -> asyncio.Event:
    return _web_shutdown


async def _client_disconnected(websocket):
    while (await websocket.receive())["type"] != "websocket.disconnect":
        pass


async def _next_event_or_shutdown(queue, shutdown: asyncio.Event, disconnect=None):
    """Await the next event, or return None if shutdown is signalled first.

    Streaming endpoints block on ``queue.get()``, which never returns on a
    quiet network. Racing it against the shutdown event lets those connections
    close promptly instead of holding the drain open.
    """
    if shutdown.is_set():
        return None

    get_task = asyncio.ensure_future(queue.get())
    stop_task = asyncio.ensure_future(shutdown.wait())
    try:
        tasks = {get_task, stop_task}
        if disconnect is not None:
            tasks.add(disconnect)
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        if disconnect in done:
            return None
        if get_task in done:
            return get_task.result()
        return None
    finally:
        for task in (get_task, stop_task):
            if not task.done():
                task.cancel()


def request_immediate_shutdown(server) -> None:
    """Stop the server now, skipping the graceful drain.

    Setting force_exit alone is not enough. uvicorn skips its two "waiting
    for..." loops, but then still awaits ``asyncio.Server.wait_closed()``,
    which blocks until every client socket closes -- a browser holding
    keep-alive connections open never does, so shutdown burned the whole
    graceful-shutdown timeout regardless. The timeout is read from config at
    that moment, so shrinking it here makes the wait expire at once.
    """
    server.should_exit = True
    server.force_exit = True
    try:
        server.config.timeout_graceful_shutdown = 0
    except Exception:  # pragma: no cover - config is always present in practice
        pass


def _release_uvicorn_signals(server) -> None:
    """Stop uvicorn taking over SIGINT, so the console's handler survives.

    uvicorn <=0.28 called ``install_signal_handlers()``, and overriding that
    attribute was enough. Modern uvicorn (this project ships 0.52) instead
    wraps serve() in a ``capture_signals()`` context manager, so the old
    override silently did nothing: uvicorn replaced the console's two-stage
    Ctrl+C handler with its own, and the console's force-quit path -- the
    thing that makes the first Ctrl+C exit at once -- became unreachable.
    Neutralise whichever mechanism this version uses.
    """
    @contextmanager
    def _noop():
        yield

    if hasattr(server, "capture_signals"):
        server.capture_signals = _noop
    # Harmless on versions that no longer call it.
    server.install_signal_handlers = lambda: None


async def _watch_server_exit(server, shutdown: asyncio.Event,
                             poll: float = 0.1) -> None:
    """Set *shutdown* as soon as the server starts shutting down.

    Signalling from run_web_async's ``finally`` was too late to be useful:
    ``serve()`` does not return until the connection drain completes, and the
    drain was waiting on the very connections that were waiting on this event.
    Watching ``should_exit`` breaks that circle -- streaming endpoints learn
    about the shutdown while there is still time to close cleanly, instead of
    being cancelled when the timeout expires.
    """
    try:
        while not getattr(server, "should_exit", False):
            await asyncio.sleep(poll)
    except asyncio.CancelledError:
        pass
    finally:
        shutdown.set()


def _build_uvicorn_config(*, app, host: str, port: int,
                          ssl_keyfile, ssl_certfile) -> "uvicorn.Config":
    """Build the uvicorn config, with a bounded shutdown drain."""
    return uvicorn.Config(
        app, host=host, port=port, log_level="info",
        ssl_keyfile=ssl_keyfile, ssl_certfile=ssl_certfile,
        timeout_graceful_shutdown=WEB_SHUTDOWN_TIMEOUT,
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Minimal lifespan — yields immediately. All initialization deferred."""
    yield
    # Shutdown
    if app_instance and app_instance._running:
        try:
            owner = getattr(app_instance, "_app_loop", None)
            if owner and owner.is_running() and owner is not asyncio.get_running_loop():
                await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(app_instance.stop(), owner))
            else:
                await app_instance.stop()
        except Exception:
            pass


fastapi_app = FastAPI(
    title="LEETHA",
    description="Network host identification and threat surface analysis",
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

import re as _re

def _validate_mac(mac: str) -> str | None:
    """Validate and normalize a MAC address. Returns normalized or None."""
    mac = mac.strip().lower()
    if _re.match(r'^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$', mac):
        return mac
    return None

def _sanitize_hostname(name: str | None) -> str | None:
    """Clean mDNS service instance names globally for all API responses."""
    if not name:
        return name
    c = name.rstrip(".")
    if "._tcp." in c or "._udp." in c:
        parts = c.split("._")
        instance = parts[0]
        service = parts[1] if len(parts) > 1 else ""
        instance = _re.sub(r'-[0-9a-f]{12,}$', '', instance, flags=_re.IGNORECASE)
        if len(instance) <= 5 and service and service not in ("tcp", "udp"):
            c = service
        else:
            c = instance
    if c.endswith(".local"):
        c = c[:-6]
    c = c.rstrip(".")
    result = c or name

    # Final safety net: reject hostnames that are UUIDs, hex strings, or domains
    from leetha.evidence.hostname import is_valid_hostname
    if not is_valid_hostname(result):
        return None
    return result


# --- Rate limiting (in-memory token bucket) ---
import time as _time
from collections import defaultdict

class _RateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self._max = max_requests
        self._window = window_seconds
        self._requests: dict[str, list[float]] = defaultdict(list)

    def allow(self, client_ip: str) -> bool:
        now = _time.monotonic()
        reqs = self._requests[client_ip]
        # Remove old entries
        reqs[:] = [t for t in reqs if now - t < self._window]
        # Periodic cleanup of stale IPs
        if len(self._requests) > 1000:
            stale_ips = [ip for ip, times in self._requests.items() if not times]
            for ip in stale_ips:
                del self._requests[ip]
        if len(reqs) >= self._max:
            return False
        reqs.append(now)
        return True

_rate_limiter = _RateLimiter(max_requests=120, window_seconds=60)


def _build_device_dict(verdict, host, override: dict | None = None) -> dict:
    """Map Verdict + Host to the JSON shape the frontend expects."""
    d = {
        "mac": verdict.hw_addr if verdict else (host.hw_addr if host else ""),
        "manufacturer": verdict.vendor if verdict else None,
        "device_type": verdict.category if verdict else None,
        "os_family": verdict.platform if verdict else None,
        "os_version": verdict.platform_version if verdict else None,
        "hostname": verdict.hostname if verdict else None,
        "confidence": verdict.certainty if verdict else 0,
        "model": verdict.model if verdict else None,
        "ip_v4": host.ip_addr if host else None,
        "ip_v6": host.ip_v6 if host else None,
        "first_seen": host.discovered_at.isoformat() if host and host.discovered_at else None,
        "last_seen": host.last_active.isoformat() if host and host.last_active else None,
        "alert_status": host.disposition if host else "new",
        "is_randomized_mac": host.mac_randomized if host else False,
        "correlated_mac": host.real_hw_addr if host else None,
        "identity_id": host.identity_id if host and hasattr(host, 'identity_id') else None,
    }
    if verdict and verdict.evidence_chain:
        d["raw_evidence"] = {
            "chain": [e.to_dict() for e in verdict.evidence_chain[:50]],
            "source_count": len(set(e.source for e in verdict.evidence_chain)),
        }
    else:
        d["raw_evidence"] = {}

    # Apply manual override on top
    if override:
        d["manual_override"] = override
        for ovr_key in ("hostname", "device_type", "manufacturer", "os_family",
                        "os_version", "model", "connection_type"):
            val = override.get(ovr_key)
            if val:
                d[ovr_key] = val
        if override.get("disposition"):
            d["alert_status"] = override["disposition"]
        if override.get("notes"):
            d["notes"] = override["notes"]
    else:
        d["manual_override"] = None

    return d


def _finding_to_alert_dict(finding) -> dict:
    """Map Finding to the alert JSON shape the frontend expects."""
    return {
        "id": finding.id,
        "device_mac": finding.hw_addr,
        "alert_type": finding.rule.value,
        "severity": finding.severity.value,
        "message": finding.message,
        "timestamp": finding.timestamp.isoformat(),
        "acknowledged": finding.resolved,
        "status": finding.status,
        "disposition": finding.disposition,
    }

@fastapi_app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.url.path.startswith("/api/"):
        client_ip = request.client.host if request.client else "unknown"
        if not _rate_limiter.allow(client_ip):
            return JSONResponse(
                status_code=429,
                content={"error": "Rate limit exceeded. Max 120 requests/minute."}
            )
    return await call_next(request)


@fastapi_app.middleware("http")
async def _role_middleware(request: Request, call_next):
    """Enforce admin-only routes after authentication."""
    if not _auth_enabled:
        return await call_next(request)
    from leetha.auth.roles import requires_admin
    role = request.scope.get("auth_role", "anonymous")
    if request.url.path.startswith("/api/") and requires_admin(request.method, request.url.path) and role != "admin":
        return JSONResponse(status_code=403, content={"error": "Admin access required."})
    return await call_next(request)


@fastapi_app.middleware("http")
async def _auth_middleware(request: Request, call_next):
    """Authenticate API requests when auth is enabled."""
    from leetha.auth.middleware import auth_middleware as _run_auth
    db = app_instance.db if app_instance else None
    return await _run_auth(request, call_next, db=db, auth_enabled=_auth_enabled)


# GZip compression for all responses > 500 bytes
from starlette.middleware.gzip import GZipMiddleware
fastapi_app.add_middleware(GZipMiddleware, minimum_size=500)

# CORS — must be the OUTERMOST middleware so OPTIONS preflight requests
# are handled before auth rejects them.  Starlette's add_middleware()
# inserts at position 0 and reverses during build, so we append to the
# END of the list to make it outermost (first to execute).
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware import Middleware
fastapi_app.user_middleware.append(
    Middleware(
        CORSMiddleware,
        allow_origins=[
            "https://localhost",
            "https://localhost:443",
            "https://127.0.0.1",
            "https://127.0.0.1:443",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
)


def _require_app():
    """Return app_instance or raise 503 if still initializing."""
    if not app_instance or not app_instance._running:
        raise Exception("Service initializing")
    return app_instance



# --- HTML Routes removed — React SPA serves all pages via middleware ---


# --- Settings Endpoints (moved to routers/settings.py) ---
from leetha.ui.web.routers.settings import router as _settings_router
fastapi_app.include_router(_settings_router)


# --- Auth Endpoints (moved to routers/auth.py) ---
from leetha.ui.web.routers.auth import router as _auth_router
fastapi_app.include_router(_auth_router)

# --- Notification Endpoints ---
from leetha.ui.web.routers.notifications import router as _notifications_router
fastapi_app.include_router(_notifications_router)

# --- Remote Sensor Endpoints ---
from leetha.ui.web.routers.remote import router as _remote_router
fastapi_app.include_router(_remote_router)


@fastapi_app.get("/health")
async def health():
    """Readiness probe — always accessible, reports initialization state."""
    ready = app_instance is not None and getattr(app_instance, "_running", False)
    return {"status": "ok", "ready": ready}


@fastapi_app.get("/metrics")
async def prometheus_metrics():
    """Prometheus metrics endpoint — exempt from auth."""
    from leetha.metrics import capture_metrics, render_metrics
    from starlette.responses import Response
    metrics = capture_metrics(app_instance) if getattr(app_instance, "capture_stats", None) else render_metrics()
    return Response(content=metrics, media_type="text/plain; charset=utf-8")




# --- Wiki / Information pages ---

def _find_wiki_dir() -> Path:
    """Use the wiki from this source checkout or installed distribution."""
    package = Path(__file__).resolve().parents[2]
    source = package.parent.parent / "docs" / "wiki"
    if package.parent.name == "src" and source.is_dir():
        return source
    return package / "docs" / "wiki"


_WIKI_DIR = _find_wiki_dir()

# Ordered list of wiki pages: (slug, filename, display title)
_WIKI_PAGES = [
    ("home", "Home.md", "Overview"),
    ("getting-started", "Getting-Started.md", "Getting Started"),
    ("authentication", "Authentication.md", "Authentication"),
    ("web-dashboard", "Web-Dashboard.md", "Web Dashboard"),
    ("how-it-works", "How-It-Works.md", "How It Works"),
    ("fingerprint-sources", "Fingerprint-Sources.md", "Fingerprint Sources"),
    ("passive-discovery", "Passive-Network-Discovery.md", "Passive Discovery"),
    ("active-probing", "Active-Probing.md", "Active Probing"),
    ("interface-types", "Interface-Types-VPN-Capture.md", "Interface Types & VPN"),
    ("attack-surface", "Attack-Surface-Analysis.md", "Attack Surface Analysis"),
    ("spoofing-detection", "Spoofing-Detection.md", "Spoofing Detection"),
    ("inventory-sources", "Inventory-Sources.md", "Inventory Sources"),
    ("device-authorization", "Device-Authorization.md", "Device Authorization"),
    ("custom-properties", "Custom-Properties.md", "Custom Properties"),
    ("presence-monitoring", "Presence-Monitoring.md", "Presence Monitoring"),
    ("pcap-import", "PCAP-Import.md", "PCAP Import"),
    ("remote-sensors", "Remote-Sensors.md", "Remote Sensors"),
    ("notifications", "Notifications.md", "Notifications"),
    ("memory-usage", "Memory-Usage.md", "Memory Usage and Swap"),
    ("enterprise-storage", "Enterprise-Storage.md", "Enterprise Storage"),
    ("cli-reference", "CLI-Reference.md", "CLI Reference"),
]

_WIKI_SLUG_MAP = {slug: (fn, title) for slug, fn, title in _WIKI_PAGES}


# Sanitize HTML — allow only safe tags
ALLOWED_TAGS = {'p', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'a', 'b', 'i', 'em', 'strong',
                'code', 'pre', 'blockquote', 'ul', 'ol', 'li', 'table', 'thead', 'tbody',
                'tr', 'th', 'td', 'br', 'hr', 'img', 'span', 'div', 'dl', 'dt', 'dd'}
ALLOWED_ATTRS = {'a': ['href', 'title'], 'img': ['src', 'alt'], 'td': ['align'], 'th': ['align']}

def _sanitize_html(html: str) -> str:
    """Strip dangerous HTML tags, keeping only safe formatting."""
    import re as _re_san
    # Remove script/style/iframe/object/embed tags and their content
    html = _re_san.sub(r'<(script|style|iframe|object|embed|form|input|button)[^>]*>.*?</\1>', '', html, flags=_re_san.DOTALL | _re_san.IGNORECASE)
    html = _re_san.sub(r'<(script|style|iframe|object|embed|form|input|button)[^>]*/>', '', html, flags=_re_san.IGNORECASE)
    # Remove on* event handlers from any tag
    html = _re_san.sub(r'\s+on\w+\s*=\s*["\'][^"\']*["\']', '', html, flags=_re_san.IGNORECASE)
    html = _re_san.sub(r'\s+on\w+\s*=\s*\S+', '', html, flags=_re_san.IGNORECASE)
    # Remove javascript: URLs
    html = _re_san.sub(r'href\s*=\s*["\']javascript:[^"\']*["\']', 'href="#"', html, flags=_re_san.IGNORECASE)
    return html


def _render_wiki_page(slug: str) -> tuple[str, str]:
    """Load and render a wiki markdown file. Returns (html, title)."""
    import markdown

    entry = _WIKI_SLUG_MAP.get(slug)
    if not entry:
        return "<p>Page not found.</p>", "Not Found"

    filename, title = entry
    filepath = _WIKI_DIR / filename
    if not filepath.is_file():
        logger.warning("Missing documentation file: %s", filepath)
        return "<p>Guide unavailable in this installation.</p>", title

    html = markdown.markdown(
        filepath.read_text(encoding="utf-8"),
        extensions=["tables", "fenced_code", "toc"],
    )
    # Rewrite rendered links only. Preserve section fragments and code examples.
    for target, name, _ in _WIKI_PAGES:
        html = _re.sub(
            rf'(<a href=")(?:\./)?{_re.escape(name)}(?=["#])',
            rf'\1/docs/{target}',
            html,
        )
    return _sanitize_html(html), title


@fastapi_app.get("/api/wiki/{slug}")
async def api_wiki_page(slug: str):
    """Return rendered wiki HTML content for the React frontend."""
    if slug not in _WIKI_SLUG_MAP:
        return JSONResponse(status_code=404, content={"error": "Guide not found."})
    content_html, page_title = _render_wiki_page(slug)
    return {"slug": slug, "title": page_title, "html": content_html}


@fastapi_app.get("/api/wiki")
async def api_wiki_pages():
    """Return list of wiki pages."""
    return {"pages": [{"slug": s, "title": t} for s, _, t in _WIKI_PAGES]}


@fastapi_app.get("/info")
async def info_index(request: Request):
    """Redirect /info to the first wiki page."""
    from fastapi.responses import RedirectResponse
    return RedirectResponse(url="/docs/home", status_code=302)


# --- Device Endpoints (moved to routers/devices.py) ---
from leetha.ui.web.routers.devices import router as _devices_router
fastapi_app.include_router(_devices_router)
from leetha.ui.web.routers.subnets import router as _subnet_router
fastapi_app.include_router(_subnet_router)

from leetha.ui.web.routers.inventory import router as _inventory_router
fastapi_app.include_router(_inventory_router)

from leetha.ui.web.routers.authorization_bulk import router as _auth_bulk_router
fastapi_app.include_router(_auth_bulk_router)


@fastapi_app.get("/api/trust")
async def api_trust_list():
    """List all trusted MAC/IP bindings."""
    bindings = await app_instance.db.list_trusted_bindings()
    return {"bindings": bindings}


@fastapi_app.post("/api/trust")
async def api_trust_add(request: Request):
    """Add a trusted MAC/IP binding."""
    data = await request.json()
    mac = data.get("mac", "").lower()
    ip = data.get("ip", "")
    if not mac or not ip:
        return JSONResponse({"error": "mac and ip required"}, status_code=400)
    await app_instance.db.add_trusted_binding(mac, ip, "manual", None)
    if hasattr(app_instance, "spoofing_detector"):
        app_instance.spoofing_detector._addr_associations[ip] = mac
    return {"status": "ok", "mac": mac, "ip": ip}


@fastapi_app.delete("/api/trust/{mac}")
async def api_trust_remove(mac: str):
    """Remove a trusted binding."""
    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    mac = mac.lower()
    await app_instance.db.remove_trusted_binding(mac)
    if hasattr(app_instance, "spoofing_detector"):
        to_remove = [
            ip for ip, m in app_instance.spoofing_detector._addr_associations.items()
            if m == mac
        ]
        for ip in to_remove:
            del app_instance.spoofing_detector._addr_associations[ip]
    return {"status": "ok"}


# devices/{mac}/arp-history moved to routers/devices.py
from leetha.ui.web.routers.devices import _get_arp_history_from_sightings


# --- Suppression Rules API ---

@fastapi_app.get("/api/suppressions")
async def api_suppressions_list():
    """List all suppression rules."""
    rules = await app_instance.db.list_suppression_rules()
    return {"rules": rules}


@fastapi_app.post("/api/suppressions")
async def api_suppressions_add(request: Request):
    """Create a suppression rule."""
    data = await request.json()
    mac = data.get("mac") or None
    ip = data.get("ip") or None
    subtype = data.get("subtype") or None
    reason = data.get("reason", "")
    if not mac and not ip and not subtype:
        return JSONResponse({"error": "At least one of mac, ip, or subtype required"}, status_code=400)
    rule_id = await app_instance.db.add_suppression_rule(mac=mac, ip=ip, subtype=subtype, reason=reason)
    # Reload suppression cache in detector
    if hasattr(app_instance, "spoofing_detector"):
        await app_instance.spoofing_detector.reload_suppressions()
    return {"status": "ok", "id": rule_id}


@fastapi_app.delete("/api/suppressions/{rule_id}")
async def api_suppressions_remove(rule_id: int):
    """Remove a suppression rule."""
    await app_instance.db.remove_suppression_rule(rule_id)
    if hasattr(app_instance, "spoofing_detector"):
        await app_instance.spoofing_detector.reload_suppressions()
    return {"status": "ok"}


# --- ARP History API ---

@fastapi_app.get("/api/arp-history")
async def api_arp_history(mac: str | None = None, ip: str | None = None):
    """Query ARP history by MAC or IP from sightings."""
    if not mac and not ip:
        return JSONResponse({"error": "Provide mac or ip query parameter"}, status_code=400)
    history = await _get_arp_history_from_sightings(
        mac=mac.lower() if mac else None, ip=ip)
    return {"history": history}


@fastapi_app.get("/api/patterns")
async def get_custom_patterns():
    """Get all custom patterns."""
    from leetha.fingerprint.lookup import load_custom_patterns
    patterns = load_custom_patterns(app_instance.config.data_dir)
    return patterns


def _validate_pattern(pattern_type: str, pattern: str, existing_patterns: dict) -> str | None:
    """Validate a pattern. Returns error message or None if valid."""
    if not pattern.strip():
        return "Pattern cannot be empty"

    if pattern_type == "mac_prefix":
        import re
        if not re.match(r'^([0-9a-fA-F]{2}:){0,5}[0-9a-fA-F]{2}$', pattern):
            return "MAC prefix must be colon-separated hex pairs (e.g., aa:bb:cc)"

    if pattern_type == "hostname":
        cleaned = pattern.replace("*", "").replace("?", "")
        if not cleaned:
            return "Hostname pattern must contain at least one non-wildcard character"

    # Duplicate detection
    entries = existing_patterns.get(pattern_type, [])
    if isinstance(entries, list):
        for e in entries:
            if e.get("pattern", "").lower() == pattern.lower():
                return f"Duplicate: a {pattern_type} pattern for '{pattern}' already exists"
    elif isinstance(entries, dict):
        if pattern.lower() in {k.lower() for k in entries}:
            return f"Duplicate: a {pattern_type} pattern for '{pattern}' already exists"

    return None


@fastapi_app.post("/api/patterns/{pattern_type}")
async def add_custom_pattern(pattern_type: str, request: Request):
    """Add a custom pattern of the given type."""
    from leetha.fingerprint.lookup import load_custom_patterns, save_custom_patterns

    allowed_types = {"hostname", "dhcp_opt55", "dhcp_opt60", "mac_prefix"}
    if pattern_type not in allowed_types:
        return JSONResponse(status_code=400, content={"error": f"Invalid type. Use: {', '.join(allowed_types)}"})

    entry = await request.json()
    patterns = load_custom_patterns(app_instance.config.data_dir)

    # Validate before inserting
    pattern_value = entry.get("pattern", "") or entry.get("key", "") or entry.get("prefix", "")
    validation_error = _validate_pattern(pattern_type, pattern_value, patterns)
    if validation_error:
        return JSONResponse(status_code=400, content={"error": validation_error})

    if pattern_type == "dhcp_opt55":
        # opt55 is a dict keyed by option list
        if "key" not in entry:
            return JSONResponse(status_code=400, content={"error": "dhcp_opt55 requires a 'key' field"})
        patterns.setdefault("dhcp_opt55", {})[entry.pop("key")] = entry
    elif pattern_type == "mac_prefix":
        if "prefix" not in entry:
            return JSONResponse(status_code=400, content={"error": "mac_prefix requires a 'prefix' field"})
        patterns.setdefault("mac_prefix", {})[entry.pop("prefix")] = entry
    else:
        # hostname, dhcp_opt60 are lists
        patterns.setdefault(pattern_type, []).append(entry)

    save_custom_patterns(app_instance.config.data_dir, patterns)

    # Reload patterns into fingerprint engine
    app_instance.fingerprint_engine.lookup.load_custom_patterns(app_instance.config.data_dir)

    return {"status": "ok", "type": pattern_type}


@fastapi_app.delete("/api/patterns/{pattern_type}/{index}")
async def delete_custom_pattern(pattern_type: str, index: int):
    """Delete a custom pattern by type and index."""
    from leetha.fingerprint.lookup import load_custom_patterns, save_custom_patterns

    patterns = load_custom_patterns(app_instance.config.data_dir)

    if pattern_type not in patterns:
        return JSONResponse(status_code=404, content={"error": f"No patterns of type '{pattern_type}'"})

    entries = patterns[pattern_type]
    if isinstance(entries, list):
        if index < 0 or index >= len(entries):
            return JSONResponse(status_code=404, content={"error": "Index out of range"})
        entries.pop(index)
    elif isinstance(entries, dict):
        keys = list(entries.keys())
        if index < 0 or index >= len(keys):
            return JSONResponse(status_code=404, content={"error": "Index out of range"})
        del entries[keys[index]]

    save_custom_patterns(app_instance.config.data_dir, patterns)

    # Reload patterns
    app_instance.fingerprint_engine.lookup.load_custom_patterns(app_instance.config.data_dir)

    return {"status": "ok", "type": pattern_type}


@fastapi_app.put("/api/patterns/{pattern_type}/{index}")
async def update_custom_pattern(pattern_type: str, index: int, request: Request):
    """Update a custom pattern by type and index (preserves hits)."""
    from leetha.fingerprint.lookup import load_custom_patterns, save_custom_patterns

    entry = await request.json()
    patterns = load_custom_patterns(app_instance.config.data_dir)

    if pattern_type not in patterns:
        return JSONResponse(status_code=404, content={"error": f"No patterns of type '{pattern_type}'"})

    entries = patterns[pattern_type]
    if isinstance(entries, list):
        if index < 0 or index >= len(entries):
            return JSONResponse(status_code=404, content={"error": "Index out of range"})
        old = entries[index]
        entry["hits"] = old.get("hits", 0)
        entry["created_at"] = old.get("created_at")
        entries[index] = entry
    elif isinstance(entries, dict):
        keys = list(entries.keys())
        if index < 0 or index >= len(keys):
            return JSONResponse(status_code=404, content={"error": "Index out of range"})
        old_key = keys[index]
        old = entries[old_key]
        entry["hits"] = old.get("hits", 0)
        entry["created_at"] = old.get("created_at")
        new_key = entry.pop("pattern", old_key)
        del entries[old_key]
        entries[new_key] = entry

    save_custom_patterns(app_instance.config.data_dir, patterns)
    app_instance.fingerprint_engine.lookup.load_custom_patterns(app_instance.config.data_dir)

    return {"status": "ok", "type": pattern_type}


@fastapi_app.post("/api/patterns/{pattern_type}/reorder")
async def reorder_custom_patterns(pattern_type: str, request: Request):
    """Reorder patterns within a type. Body: {"order": [2, 0, 1]}"""
    from leetha.fingerprint.lookup import load_custom_patterns, save_custom_patterns

    body = await request.json()
    order = body.get("order", [])
    patterns = load_custom_patterns(app_instance.config.data_dir)

    if pattern_type not in patterns:
        return JSONResponse(status_code=404, content={"error": f"No patterns of type '{pattern_type}'"})

    entries = patterns[pattern_type]
    if not isinstance(entries, list):
        return JSONResponse(status_code=400, content={"error": "Cannot reorder dict-type patterns"})

    if sorted(order) != list(range(len(entries))):
        return JSONResponse(status_code=400, content={"error": "Invalid order — must include every index exactly once"})

    patterns[pattern_type] = [entries[i] for i in order]
    save_custom_patterns(app_instance.config.data_dir, patterns)
    app_instance.fingerprint_engine.lookup.load_custom_patterns(app_instance.config.data_dir)

    return {"status": "ok"}


@fastapi_app.post("/api/patterns/{pattern_type}/{index}/reset-hits")
async def reset_pattern_hits(pattern_type: str, index: int):
    """Reset the hit counter for a specific pattern."""
    from leetha.fingerprint.lookup import load_custom_patterns, save_custom_patterns

    patterns = load_custom_patterns(app_instance.config.data_dir)

    if pattern_type not in patterns:
        return JSONResponse(status_code=404, content={"error": f"No patterns of type '{pattern_type}'"})

    entries = patterns[pattern_type]
    if isinstance(entries, list):
        if index < 0 or index >= len(entries):
            return JSONResponse(status_code=404, content={"error": "Index out of range"})
        entries[index]["hits"] = 0
    elif isinstance(entries, dict):
        keys = list(entries.keys())
        if index < 0 or index >= len(keys):
            return JSONResponse(status_code=404, content={"error": "Index out of range"})
        entries[keys[index]]["hits"] = 0

    save_custom_patterns(app_instance.config.data_dir, patterns)
    return {"status": "ok"}


@fastapi_app.get("/api/patterns/export")
async def export_patterns(format: str = "json"):
    """Export all custom patterns as JSON or CSV."""
    from leetha.fingerprint.lookup import load_custom_patterns
    from starlette.responses import Response
    import csv
    import io

    patterns = load_custom_patterns(app_instance.config.data_dir)

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["type", "pattern", "device_type", "manufacturer", "confidence", "hits", "created_at"])
        for ptype, entries in patterns.items():
            if isinstance(entries, list):
                for entry in entries:
                    writer.writerow([
                        ptype, entry.get("pattern", ""),
                        entry.get("device_type", ""), entry.get("manufacturer", ""),
                        entry.get("confidence", 80), entry.get("hits", 0),
                        entry.get("created_at", ""),
                    ])
            elif isinstance(entries, dict):
                for key, entry in entries.items():
                    writer.writerow([
                        ptype, key,
                        entry.get("device_type", ""), entry.get("manufacturer", ""),
                        entry.get("confidence", 80), entry.get("hits", 0),
                        entry.get("created_at", ""),
                    ])
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="leetha-patterns.csv"'},
        )
    else:
        return Response(
            content=json.dumps(patterns, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="leetha-patterns.json"'},
        )


@fastapi_app.post("/api/patterns/import")
async def import_patterns(request: Request):
    """Import patterns from JSON or CSV. Returns preview if dry_run=true."""
    from leetha.fingerprint.lookup import load_custom_patterns, save_custom_patterns
    import csv
    import io

    content_type = request.headers.get("content-type", "")
    body = await request.body()
    text = body.decode("utf-8")

    dry_run = request.query_params.get("dry_run", "false").lower() == "true"

    imported = {}
    try:
        if "csv" in content_type or text.startswith("type,"):
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                ptype = row.get("type", "").strip()
                if not ptype:
                    continue
                pattern = row.get("pattern", "").strip()
                entry = {
                    "pattern": pattern,
                    "device_type": row.get("device_type", "").strip(),
                    "manufacturer": row.get("manufacturer", "").strip(),
                    "confidence": int(row.get("confidence", 80)),
                }
                if ptype in ("mac_prefix", "dhcp_opt55"):
                    imported.setdefault(ptype, {})[pattern] = entry
                else:
                    imported.setdefault(ptype, []).append(entry)
        else:
            imported = json.loads(text)
    except Exception as e:
        return JSONResponse(status_code=400, content={"error": f"Failed to parse import data: {e}"})

    count = 0
    for entries in imported.values():
        count += len(entries) if isinstance(entries, (list, dict)) else 0

    if dry_run:
        return {"status": "preview", "count": count, "patterns": imported}

    existing = load_custom_patterns(app_instance.config.data_dir)
    for ptype, entries in imported.items():
        if isinstance(entries, list):
            existing.setdefault(ptype, []).extend(entries)
        elif isinstance(entries, dict):
            existing.setdefault(ptype, {}).update(entries)

    save_custom_patterns(app_instance.config.data_dir, existing)
    app_instance.fingerprint_engine.lookup.load_custom_patterns(app_instance.config.data_dir)

    return {"status": "ok", "imported": count}


@fastapi_app.post("/api/patterns/test")
async def test_pattern(request: Request):
    """Test a pattern against the current device inventory."""
    entry = await request.json()
    pattern_type = entry.get("type", "hostname")
    pattern_value = entry.get("pattern", "")
    new_device_type = entry.get("device_type", "")
    new_manufacturer = entry.get("manufacturer", "")

    if not pattern_value:
        return JSONResponse(status_code=400, content={"error": "Pattern is required"})

    matches = []

    if not app_instance or not app_instance.store:
        return {"matches": matches, "count": 0}

    hosts = await app_instance.store.hosts.find_all(limit=5000)

    import fnmatch

    for host in hosts:
        matched = False
        match_field = ""

        if pattern_type == "hostname":
            verdict = await app_instance.store.verdicts.find_by_addr(host.hw_addr)
            hostname = ""
            if verdict:
                hostname = getattr(verdict, "hostname", "") or ""
            if hostname and fnmatch.fnmatch(hostname.lower(), pattern_value.lower()):
                matched = True
                match_field = hostname

        elif pattern_type == "mac_prefix":
            if host.hw_addr.lower().startswith(pattern_value.lower()):
                matched = True
                match_field = host.hw_addr

        elif pattern_type == "dhcp_opt60":
            sightings = await app_instance.store.sightings.query(hw_addr=host.hw_addr, source="dhcpv4")
            for s in sightings:
                vendor_class = s.fields.get("vendor_class", "")
                if vendor_class and fnmatch.fnmatch(vendor_class.lower(), pattern_value.lower()):
                    matched = True
                    match_field = vendor_class
                    break

        if matched:
            verdict = await app_instance.store.verdicts.find_by_addr(host.hw_addr)
            current_type = verdict.category if verdict else "Unknown"
            current_vendor = verdict.vendor if verdict else "Unknown"
            matches.append({
                "hw_addr": host.hw_addr,
                "ip_addr": host.ip_addr,
                "matched_on": match_field,
                "current_category": current_type,
                "current_vendor": current_vendor,
                "new_category": new_device_type,
                "new_vendor": new_manufacturer,
            })

    return {"matches": matches, "count": len(matches)}


@fastapi_app.post("/api/patterns/test/live")
async def test_pattern_live(request: Request):
    """Live dry-run: apply a pattern temporarily for 30s, stream matches via SSE."""
    from fastapi.responses import StreamingResponse
    import fnmatch

    entry = await request.json()
    pattern_type = entry.get("type", "hostname")
    pattern_value = entry.get("pattern", "")
    new_device_type = entry.get("device_type", "")
    duration = min(entry.get("duration", 30), 60)

    if not pattern_value:
        return JSONResponse(status_code=400, content={"error": "Pattern is required"})

    async def event_stream():
        import asyncio
        import time

        end_time = time.time() + duration
        seen = set()

        if not app_instance:
            return
        q = app_instance.subscribe()

        try:
            while time.time() < end_time:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue

                if event.get("type") != "device_update":
                    continue

                mac = event.get("mac", "")
                packet = event.get("packet", {})

                matched = False
                match_field = ""

                if pattern_type == "hostname":
                    fields = packet.get("fields", {})
                    hostname = fields.get("hostname", "") or fields.get("device_name", "")
                    if hostname and fnmatch.fnmatch(hostname.lower(), pattern_value.lower()):
                        matched = True
                        match_field = hostname

                elif pattern_type == "mac_prefix":
                    if mac.lower().startswith(pattern_value.lower()):
                        matched = True
                        match_field = mac

                elif pattern_type == "dhcp_opt60":
                    fields = packet.get("fields", {})
                    vendor_class = fields.get("vendor_class", "")
                    if vendor_class and fnmatch.fnmatch(vendor_class.lower(), pattern_value.lower()):
                        matched = True
                        match_field = vendor_class

                if matched and mac not in seen:
                    seen.add(mac)
                    data = json.dumps({
                        "hw_addr": mac,
                        "ip_addr": packet.get("src_ip", ""),
                        "matched_on": match_field,
                        "new_category": new_device_type,
                        "protocol": packet.get("protocol", ""),
                    })
                    yield f"data: {data}\n\n"

            yield f"data: {json.dumps({'type': 'done', 'total': len(seen)})}\n\n"
        finally:
            if q in app_instance.event_subscribers:
                app_instance.event_subscribers.remove(q)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@fastapi_app.post("/api/patterns/validate")
async def validate_pattern_endpoint(request: Request):
    """Validate a pattern without saving it."""
    from leetha.fingerprint.lookup import load_custom_patterns

    entry = await request.json()
    pattern_type = entry.get("type", "hostname")
    pattern = entry.get("pattern", "")
    patterns = load_custom_patterns(app_instance.config.data_dir)

    error = _validate_pattern(pattern_type, pattern, patterns)
    if error:
        return {"valid": False, "error": error}
    return {"valid": True}


@fastapi_app.post("/api/validate")
async def api_run_validation():
    """Trigger a validation run."""
    from leetha.analysis.validator import run_validation
    try:
        report = await run_validation(app_instance.db, app_instance.config.cache_dir)
    except Exception:
        report = {"status": "unavailable", "message": "Validation requires migration to new data model"}
        return report

    # Save report
    report_path = app_instance.config.data_dir / "validation_report.json"
    import json as _json
    with open(report_path, "w") as f:
        _json.dump(report, f, indent=2)

    return report


@fastapi_app.get("/api/validate/report")
async def api_get_validation_report():
    """Get the latest validation report."""
    report_path = app_instance.config.data_dir / "validation_report.json"
    if not report_path.is_file():
        return JSONResponse(status_code=404, content={"error": "No validation report found. Run validation first."})

    import json as _json
    with open(report_path) as f:
        return _json.load(f)


@fastapi_app.get("/api/capture/visibility")
async def get_capture_visibility():
    """Subnet/VLAN visibility report — shows coverage gaps per network segment."""
    import ipaddress

    try:
        # Get all devices with IPs and their sighting source types
        cursor = await app_instance.store.connection.execute(
            "SELECT h.hw_addr, h.ip_addr, v.vendor, v.category, v.certainty, v.hostname, "
            "  GROUP_CONCAT(DISTINCT s.source) as sources, "
            "  COUNT(DISTINCT s.source) as source_count "
            "FROM hosts h "
            "LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr "
            "LEFT JOIN sightings s ON h.hw_addr = s.hw_addr "
            "WHERE h.ip_addr IS NOT NULL "
            "GROUP BY h.hw_addr, h.ip_addr, v.vendor, v.category, v.certainty, v.hostname"
        )
        raw_rows = await cursor.fetchall()

        # Group by /24 subnet
        subnets: dict[str, dict] = {}
        for r in raw_rows:
            mac, ip, mfr, dtype, conf, hostname, sources, src_count = (
                r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]
            )
            try:
                net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
            except (ValueError, TypeError):
                continue

            if net not in subnets:
                subnets[net] = {
                    "subnet": net,
                    "devices": [],
                    "total": 0,
                    "protocols_seen": set(),
                    "rich_evidence": 0,  # 3+ sources
                    "limited_evidence": 0,  # 1-2 sources
                    "no_evidence": 0,  # 0 sources
                }

            sub = subnets[net]
            sub["total"] += 1
            source_list = sources.split(",") if sources else []
            sub["protocols_seen"].update(source_list)

            src_count_int = int(src_count) if src_count else 0
            if src_count_int >= 3:
                sub["rich_evidence"] += 1
            elif src_count_int >= 1:
                sub["limited_evidence"] += 1
            else:
                sub["no_evidence"] += 1

            sub["devices"].append({
                "mac": mac, "ip": ip, "manufacturer": mfr,
                "device_type": dtype, "confidence": conf,
                "hostname": hostname, "sources": source_list,
                "source_count": src_count_int,
            })

        # Build visibility report per subnet
        result = []
        for net, sub in sorted(subnets.items(), key=lambda x: -x[1]["total"]):
            protocols_seen = sub["protocols_seen"] - {""}
            has_l2 = bool(protocols_seen & {"arp", "lldp", "cdp", "stp"})
            has_dhcp = bool(protocols_seen & {"dhcpv4", "dhcpv6"})
            has_mdns = "mdns" in protocols_seen
            has_ssdp = "ssdp" in protocols_seen
            has_tcp = bool(protocols_seen & {"tcp_syn", "tls"})
            has_dns = "dns" in protocols_seen

            # Calculate visibility score
            score_parts = []
            if has_l2: score_parts.append("L2")
            if has_dhcp: score_parts.append("DHCP")
            if has_mdns: score_parts.append("mDNS")
            if has_ssdp: score_parts.append("SSDP")
            if has_tcp: score_parts.append("TCP/TLS")
            if has_dns: score_parts.append("DNS")

            visibility = len(score_parts)
            if visibility >= 5:
                level = "excellent"
            elif visibility >= 3:
                level = "good"
            elif visibility >= 2:
                level = "partial"
            else:
                level = "limited"

            gaps = []
            if not has_mdns:
                gaps.append({"protocol": "mDNS", "impact": "Cannot identify IoT device models, smart speakers, Apple devices", "fix": "Capture on this VLAN or enable mDNS reflection"})
            if not has_ssdp:
                gaps.append({"protocol": "SSDP", "impact": "Cannot discover UPnP devices (TVs, media players, printers)", "fix": "Capture on this VLAN or enable SSDP probing"})
            if not has_dhcp:
                gaps.append({"protocol": "DHCP", "impact": "Missing hostnames, vendor class, OS fingerprints", "fix": "Capture on this VLAN or wait for lease renewals"})
            if not has_tcp:
                gaps.append({"protocol": "TCP/TLS", "impact": "No OS fingerprinting via TCP stack, no JA3/JA4", "fix": "Ensure traffic from this subnet routes through capture point"})
            if not has_l2:
                gaps.append({"protocol": "L2 (ARP/LLDP)", "impact": "No Layer 2 visibility — cannot detect spoofing or infrastructure", "fix": "Capture on this VLAN directly"})

            result.append({
                "subnet": net,
                "total_devices": sub["total"],
                "visibility_level": level,
                "visibility_score": visibility,
                "protocols_seen": sorted(protocols_seen),
                "coverage_summary": score_parts,
                "rich_evidence": sub["rich_evidence"],
                "limited_evidence": sub["limited_evidence"],
                "no_evidence": sub["no_evidence"],
                "gaps": gaps,
                "devices": sorted(sub["devices"], key=lambda d: -d["source_count"])[:20],
            })

        return {"subnets": result}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@fastapi_app.get("/api/capture/health")
async def get_capture_health():
    """Diagnostic: overall capture health and protocol coverage."""
    try:
        conn = app_instance.store.connection

        # Protocol counts in last hour
        cursor = await conn.execute(
            "SELECT source, COUNT(*) as cnt FROM sightings "
            "WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-1 hour') "
            "GROUP BY source ORDER BY cnt DESC"
        )
        proto_rows = await cursor.fetchall()
        recent_protocols = {r[0]: r[1] for r in proto_rows}

        # Total device count
        total_devices = await app_instance.store.hosts.count()

        # Devices with only ARP evidence
        cursor = await conn.execute(
            "SELECT COUNT(DISTINCT hw_addr) FROM sightings "
            "WHERE hw_addr NOT IN ("
            "  SELECT DISTINCT hw_addr FROM sightings WHERE source != 'arp' AND source != 'ip_observed'"
            ")"
        )
        row = await cursor.fetchone()
        arp_only_count = row[0] if row else 0

        # Devices with high evidence (3+ sources)
        cursor = await conn.execute(
            "SELECT COUNT(*) FROM ("
            "  SELECT hw_addr, COUNT(DISTINCT source) as src_count FROM sightings "
            "  GROUP BY hw_addr HAVING COUNT(DISTINCT source) >= 3"
            ") AS rich_hosts"
        )
        row = await cursor.fetchone()
        rich_count = row[0] if row else 0

        # VLAN detection: devices seen on multiple subnets
        cursor = await conn.execute(
            "SELECT hw_addr FROM sightings WHERE network IS NOT NULL AND network != '' "
            "GROUP BY hw_addr HAVING COUNT(DISTINCT network) > 1"
        )
        multi_subnet_rows = await cursor.fetchall()
        multi_subnet_devices = len(multi_subnet_rows)

        issues = []
        if "mdns" not in recent_protocols:
            issues.append({"severity": "warning", "message": "No mDNS traffic captured in the last hour. IoT device identification will be limited."})
        if "ssdp" not in recent_protocols:
            issues.append({"severity": "warning", "message": "No SSDP traffic captured. UPnP device discovery is not available."})
        if "dhcpv4" not in recent_protocols and "dhcpv6" not in recent_protocols:
            issues.append({"severity": "warning", "message": "No DHCP traffic captured. Hostname and vendor identification will be limited."})
        if "lldp" not in recent_protocols and "cdp" not in recent_protocols:
            issues.append({"severity": "info", "message": "No LLDP/CDP traffic captured. Network infrastructure identification relies on OUI only."})
        if arp_only_count > total_devices * 0.5:
            issues.append({"severity": "warning", "message": f"{arp_only_count} of {total_devices} devices have only ARP evidence. Consider capturing on additional VLANs or enabling probing."})

        return {
            "total_devices": total_devices,
            "protocols_last_hour": recent_protocols,
            "arp_only_devices": arp_only_count,
            "rich_evidence_devices": rich_count,
            "multi_subnet_devices": multi_subnet_devices,
            "issues": issues,
        }
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


_attack_surface_cache = None
_attack_surface_cache_ts = 0.0
_ATTACK_SURFACE_TTL = 30.0  # seconds


async def _get_cached_attack_surface():
    global _attack_surface_cache, _attack_surface_cache_ts
    now = _time.monotonic()
    if _attack_surface_cache is None or (now - _attack_surface_cache_ts) > _ATTACK_SURFACE_TTL:
        data_dir = getattr(app_instance.config, "data_dir", None)
        interface = getattr(app_instance.config, "interface", None)

        # Single shared analysis path: analyze_attack_surface() builds its
        # context from the live hosts/verdicts/sightings tables and runs all
        # passive + service rules and chain assembly. (Previously the web UI
        # duplicated this with a separate, divergent builder.)
        try:
            from leetha.analysis.attack_surface import analyze_attack_surface
            _attack_surface_cache = await analyze_attack_surface(
                app_instance.db, data_dir=data_dir, interface=interface)
        except Exception as exc:
            logger.exception("Could not refresh the exposure report")
            raise HTTPException(status_code=503, detail="Exposure report unavailable") from exc
        _attack_surface_cache_ts = now
    return _attack_surface_cache


@fastapi_app.get("/api/attack-surface")
async def api_attack_surface():
    """Run full attack surface analysis and return all findings + chains."""
    return await _get_cached_attack_surface()


@fastapi_app.get("/api/attack-surface/summary")
async def api_attack_surface_summary():
    """Lightweight summary stats (finding/chain counts by severity)."""
    report = await _get_cached_attack_surface()
    return report["summary"]


@fastapi_app.get("/api/attack-surface/chains")
async def api_attack_surface_chains():
    """Return attack chains only."""
    report = await _get_cached_attack_surface()
    return {"chains": report["chains"]}


@fastapi_app.get("/api/attack-surface/exclusions")
async def api_attack_surface_exclusions():
    """List current attack surface exclusions."""
    import json as _json
    data_dir = getattr(app_instance.config, "data_dir", None)
    if not data_dir:
        return {"exclusions": []}
    exc_file = data_dir / "attack_surface_exclusions.json"
    if not exc_file.exists():
        return {"exclusions": []}
    try:
        return _json.loads(exc_file.read_text())
    except (_json.JSONDecodeError, OSError):
        return {"exclusions": []}


@fastapi_app.post("/api/attack-surface/exclude")
async def api_attack_surface_exclude(request: Request):
    """Add an exclusion (type: ip|mac|rule, value: string)."""
    import json as _json
    from datetime import datetime, timezone
    body = await request.json()
    exc_type = body.get("type")
    exc_value = body.get("value")
    if exc_type not in ("ip", "mac", "rule") or not exc_value:
        from fastapi.responses import JSONResponse
        return JSONResponse(
            content={"error": "type must be ip|mac|rule and value is required"},
            status_code=400,
        )
    data_dir = getattr(app_instance.config, "data_dir", None)
    if not data_dir:
        from fastapi.responses import JSONResponse
        return JSONResponse(
            content={"error": "data_dir not configured"},
            status_code=500,
        )
    exc_file = data_dir / "attack_surface_exclusions.json"
    data = {"exclusions": []}
    if exc_file.exists():
        try:
            data = _json.loads(exc_file.read_text())
        except (_json.JSONDecodeError, OSError):
            pass
    # Avoid duplicates
    for e in data["exclusions"]:
        if e["type"] == exc_type and e["value"] == exc_value:
            return {"status": "already_excluded"}
    data["exclusions"].append({
        "type": exc_type, "value": exc_value,
        "added": datetime.now(timezone.utc).isoformat(),
    })
    exc_file.write_text(_json.dumps(data, indent=2))
    return {"status": "excluded"}


@fastapi_app.delete("/api/attack-surface/exclude/{exc_type}/{exc_value:path}")
async def api_attack_surface_unexclude(exc_type: str, exc_value: str):
    """Remove an exclusion."""
    import json as _json
    data_dir = getattr(app_instance.config, "data_dir", None)
    if not data_dir:
        from fastapi.responses import JSONResponse
        return JSONResponse(
            content={"error": "data_dir not configured"},
            status_code=500,
        )
    exc_file = data_dir / "attack_surface_exclusions.json"
    if not exc_file.exists():
        return {"status": "not_found"}
    try:
        data = _json.loads(exc_file.read_text())
    except (_json.JSONDecodeError, OSError):
        return {"status": "not_found"}
    original = len(data.get("exclusions", []))
    data["exclusions"] = [
        e for e in data.get("exclusions", [])
        if not (e["type"] == exc_type and e["value"] == exc_value)
    ]
    if len(data["exclusions"]) == original:
        return {"status": "not_found"}
    exc_file.write_text(_json.dumps(data, indent=2))
    return {"status": "removed"}


@fastapi_app.get("/api/interfaces")
async def api_interfaces():
    """Return detected system interfaces and currently active capture interfaces."""
    from leetha.capture.interfaces import (
        detect_interfaces, get_routes, enrich_interfaces, load_interface_config,
        sort_interfaces,
    )
    detected = sort_interfaces(detect_interfaces(include_down=True))
    routes = get_routes()
    enrich_interfaces(detected, routes)
    saved = load_interface_config(app_instance.config.data_dir)
    saved_names = {s.name for s in saved}
    observed = await app_instance.db.list_observed_interfaces()
    return {
        "detected": [
            {
                "name": d.name, "mac": d.mac, "state": d.state,
                "type": d.type, "mtu": d.mtu,
                "bindings": [b.to_dict() for b in d.bindings],
                "routes": [{"dst": r.destination, "gw": r.gateway, "src": r.source}
                           for r in d.routes],
                "selected": d.name in saved_names,
                "capturing": d.name in app_instance.capture_engine.interfaces,
            }
            for d in detected
        ],
        "active": [
            {"name": c.name, "type": c.type, "label": c.label,
             "probe_mode": getattr(c, "probe_mode", "passive")}
            for c in (app_instance.config.interfaces or [])
        ],
        "observed": observed,
    }


@fastapi_app.post("/api/interfaces/{name}/enable")
async def enable_interface(name: str):
    """Start capture on an interface."""
    from leetha.capture.interfaces import (
        detect_interfaces, InterfaceConfig, save_interface_config,
    )

    # Already capturing?
    if name in app_instance.capture_engine.interfaces:
        return {"status": "already_active"}

    # Find the interface in system interfaces
    detected = detect_interfaces(include_down=True)
    match = next((d for d in detected if d.name == name), None)
    if not match:
        return JSONResponse(status_code=404, content={"error": f"Interface '{name}' not found"})

    if match.state != "up":
        return JSONResponse(status_code=400, content={"error": f"Interface '{name}' is down"})

    config = InterfaceConfig(
        name=name,
        type=match.type,
        bindings=list(match.bindings),
    )

    # Persist to saved config
    current = app_instance.config.interfaces or []
    if not any(c.name == name for c in current):
        current.append(config)
        app_instance.config.interfaces = current
    save_interface_config(app_instance.config.data_dir, current)

    # If capture engine is already active, hot-add the interface.
    # Otherwise do a full start_capture() to activate the engine,
    # processing pipeline, and packet queue consumer.
    try:
        if app_instance.capture_engine.is_running:
            app_instance.capture_engine.add_interface(config)
        else:
            import asyncio
            app_loop = getattr(app_instance, "_app_loop", None)
            if app_loop is not None and app_loop is not asyncio.get_running_loop():
                future = asyncio.run_coroutine_threadsafe(
                    app_instance.start_capture(interfaces=current), app_loop)
                result = await asyncio.get_running_loop().run_in_executor(
                    None, future.result, 10)
            else:
                result = await app_instance.start_capture(interfaces=current)

            if not result:
                return JSONResponse(
                    status_code=500,
                    content={"error": "Capture failed — insufficient privileges (NET_RAW required)"})
    except Exception as exc:
        logger.error("enable_interface failed: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": f"Capture failed: {exc}"})

    # Verify the interface is actually capturing before returning success
    if name not in app_instance.capture_engine.interfaces:
        return JSONResponse(
            status_code=500,
            content={"error": "Capture engine did not register interface"})

    return {"status": "ok", "interface": name, "capturing": True}


@fastapi_app.post("/api/interfaces/{name}/disable")
async def disable_interface(name: str):
    """Stop capture on an interface."""
    from leetha.capture.interfaces import save_interface_config

    if name not in app_instance.capture_engine.interfaces:
        return {"status": "not_active"}

    # Hot-remove from capture engine
    app_instance.capture_engine.remove_interface(name)

    # Remove from config and persist
    current = app_instance.config.interfaces or []
    current = [c for c in current if c.name != name]
    app_instance.config.interfaces = current
    save_interface_config(app_instance.config.data_dir, current)

    return {"status": "ok", "interface": name}


@fastapi_app.put("/api/interfaces/{name}/probe-mode")
async def set_probe_mode(name: str, request: Request):
    """Toggle probe mode for an interface."""
    body = await request.json()
    mode = body.get("mode", "passive")
    if mode not in ("passive", "probe-enabled"):
        return JSONResponse({"error": "Invalid mode"}, status_code=400)

    config = app_instance.capture_engine.interfaces.get(name)
    if not config:
        return JSONResponse({"error": f"Interface {name} not found"}, status_code=404)

    config.probe_mode = mode
    return {"interface": name, "probe_mode": mode}


@fastapi_app.post("/api/interfaces/{name}/probe")
async def run_probes(name: str, request: Request):
    """Run probes on an interface."""
    from leetha.capture.probes import ProbeDispatcher

    body = await request.json()
    probe_names = body.get("probes", [])

    config = app_instance.capture_engine.interfaces.get(name)
    if not config:
        return JSONResponse({"error": f"Interface {name} not found"}, status_code=404)

    if getattr(config, "probe_mode", "passive") != "probe-enabled":
        return JSONResponse(
            {"error": f"Probing not enabled on {name}. Enable first."},
            status_code=400,
        )

    dispatcher = ProbeDispatcher()

    if "all" in probe_names:
        results = await dispatcher.run_all(config)
    else:
        results = []
        for pname in probe_names:
            try:
                result = await dispatcher.run_probe(pname, config)
                results.append({"probe": pname, "status": "sent", **result})
            except ValueError as e:
                results.append({"probe": pname, "status": "error", "error": str(e)})

    return {"interface": name, "results": results}


@fastapi_app.get("/api/interfaces/{name}/probe-status")
async def get_probe_status(name: str):
    """Get probe status for an interface."""
    from leetha.capture.probes import get_available_probes
    from leetha.capture.interfaces import classify_capture_mode

    config = app_instance.capture_engine.interfaces.get(name)
    if not config:
        return JSONResponse({"error": f"Interface {name} not found"}, status_code=404)

    capture_mode = classify_capture_mode(name)
    available = get_available_probes(capture_mode)

    return {
        "interface": name,
        "probe_mode": getattr(config, "probe_mode", "passive"),
        "capture_mode": capture_mode,
        "available_probes": [
            {"name": k, "description": v.description, "requires_l2": v.requires_l2}
            for k, v in available.items()
        ],
    }


# --- Alert Endpoints (moved to routers/alerts.py) ---
from leetha.ui.web.routers.alerts import router as _alerts_router
fastapi_app.include_router(_alerts_router)


@fastapi_app.get("/api/incidents")
async def api_incidents(include_resolved: bool = False):
    """Group alerts into incidents by (device_mac, subtype) within time windows."""
    import re
    from collections import defaultdict

    if include_resolved:
        findings = await app_instance.store.findings.list_all(limit=10000, include_resolved=True)
    else:
        findings = await app_instance.store.findings.list_active(limit=10000)
    alerts = [_finding_to_alert_dict(f) for f in findings]
    # Attach the original Finding objects for access to .rule etc.
    for ad, f in zip(alerts, findings):
        ad["_finding"] = f

    # Extract subtype from finding rule + message
    def extract_subtype(rule: str, msg: str) -> str:
        # Map new FindingRule values to subtypes the frontend expects
        rule_map = {
            "new_host": "new_device",
            "platform_drift": "fingerprint_drift",
            "addr_conflict": "ip_conflict",
            "low_certainty": "unclassified",
            "stale_source": "source_stale",
            "randomized_addr": "mac_randomized",
            "dhcp_anomaly": "dhcp_anomaly",
            "behavioral_drift": "fingerprint_drift",
            "sensor_connect": "sensor_connect",
            "sensor_disconnect": "sensor_disconnect",
        }

        # identity_shift needs message-based disambiguation
        if rule == "identity_shift":
            msg_l = msg.lower()
            if "offline" in msg_l or "not been seen" in msg_l:
                return "infra_offline"
            if "gateway" in msg_l:
                return "gateway_impersonation"
            return "mac_spoofing"

        mapped = rule_map.get(rule, rule)
        # For spoofing-related rules, parse the specific subtype from the
        # message. ``arp_spoofing`` covers both ARP flip-flop and gratuitous-
        # ARP floods, which the message text disambiguates into the distinct
        # threat subtypes the UI knows about.
        if mapped in ("spoofing", "other", "arp_spoofing"):
            msg_l = msg.lower()
            if "gateway" in msg_l or "trusted binding" in msg_l:
                return "gateway_impersonation"
            if "flip" in msg_l and "flop" in msg_l:
                return "flip_flop"
            if "gratuitous" in msg_l and "flood" in msg_l:
                return "grat_flood"
            if "ip conflict" in msg_l or "conflict" in msg_l:
                return "ip_conflict"
        return mapped or "other"

    # Group ALL alerts by (device_mac, subtype)
    groups = defaultdict(list)
    for a in alerts:
        rule = a.get("_finding").rule.value if a.get("_finding") else a.get("alert_type", "")
        sub = extract_subtype(rule, a.get("message") or "")
        groups[(a["device_mac"], sub)].append(a)

    # Check MAC randomization status
    mac_cache = {}
    async def is_mac_randomized(mac: str) -> tuple[bool, str | None]:
        if mac in mac_cache:
            return mac_cache[mac]
        host = await app_instance.store.hosts.find_by_addr(mac)
        if host:
            result = (host.mac_randomized, host.real_hw_addr)
        else:
            # Check locally-administered bit
            try:
                first_octet = int(mac.split(":")[0], 16)
                result = (bool(first_octet & 0x02), None)
            except Exception:
                result = (False, None)
        mac_cache[mac] = result
        return result

    # Classify severity
    THREAT_SUBTYPES = {"gateway_impersonation", "flip_flop", "mac_spoofing"}
    WARNING_SUBTYPES = {"infra_offline", "sensor_disconnect"}
    INFO_SUBTYPES = {"new_device", "mac_randomized", "source_stale", "sensor_connect"}
    INFO_SUBTYPES_IF_RANDOMIZED = {"fingerprint_drift", "oui_mismatch"}

    incidents = []
    threat_count = 0
    suspicious_count = 0
    info_count = 0

    for (mac, subtype), alert_list in groups.items():
        alert_list.sort(key=lambda a: a.get("timestamp") or "")
        randomized, correlated = await is_mac_randomized(mac)

        # Determine severity
        if subtype in THREAT_SUBTYPES:
            severity = "threat"
            threat_count += 1
        elif subtype in WARNING_SUBTYPES:
            severity = "suspicious"
            suspicious_count += 1
        elif subtype in INFO_SUBTYPES:
            severity = "informational"
            info_count += 1
        elif randomized and subtype in INFO_SUBTYPES_IF_RANDOMIZED:
            severity = "informational"
            info_count += 1
        else:
            severity = "suspicious"
            suspicious_count += 1

        # Build summary from first alert message
        first_msg = alert_list[0].get("message") or ""
        summary = first_msg
        if len(summary) > 120:
            summary = summary[:117] + "..."

        # Get device info for context
        verdict = await app_instance.store.verdicts.find_by_addr(mac)
        host = await app_instance.store.hosts.find_by_addr(mac)
        ip = host.ip_addr if host else None
        manufacturer = verdict.vendor if verdict else None

        first_ts = alert_list[0].get("timestamp")
        last_ts = alert_list[-1].get("timestamp")

        incidents.append({
            "id": f"{subtype}_{mac.replace(':', '')}",
            "subtype": subtype,
            "severity": severity,
            "device_mac": mac,
            "device_ip": ip,
            "manufacturer": manufacturer,
            "alert_count": len(alert_list),
            "first_seen": first_ts,
            "last_seen": last_ts,
            "summary": summary,
            "is_randomized_mac": randomized,
            "correlated_mac": correlated,
            "alert_ids": [a.get("id") for a in alert_list],
            "status": alert_list[0].get("status", "new"),
            "disposition": alert_list[0].get("disposition"),
        })

    # Sort: threats first, then suspicious, then info. Within same severity, most alerts first.
    sev_order = {"threat": 0, "suspicious": 1, "informational": 2}
    incidents.sort(key=lambda i: (sev_order.get(i["severity"], 9), -i["alert_count"]))

    return {
        "incidents": incidents,
        "counts": {
            "threat": threat_count,
            "suspicious": suspicious_count,
            "informational": info_count,
            "total": len(incidents),
        },
    }


@fastapi_app.get("/api/incidents/{incident_id}/detail")
async def api_incident_detail(incident_id: str):
    """Full evidence context for an incident."""
    # Parse: everything after the last _ is the MAC hex (12 chars)
    last_underscore = incident_id.rfind("_")
    if last_underscore == -1:
        return JSONResponse(status_code=400, content={"error": "Invalid incident ID"})

    subtype = incident_id[:last_underscore]
    mac_hex = incident_id[last_underscore + 1:]

    # Reconstruct MAC with colons
    if len(mac_hex) == 12:
        mac = ":".join(mac_hex[i:i+2] for i in range(0, 12, 2))
    else:
        mac = mac_hex

    # Fetch all context from new store
    verdict = await app_instance.store.verdicts.find_by_addr(mac)
    host = await app_instance.store.hosts.find_by_addr(mac)
    if not verdict and not host:
        return JSONResponse(status_code=404, content={"error": "Device not found"})

    override = await app_instance.store.overrides.find_by_addr(mac)
    device_dict = _build_device_dict(verdict, host, override)
    # Phase A — merge custom-prop / authorization / presence fields
    from leetha.ui.web.routers.devices import _merge_custom_props
    _merge_custom_props(device_dict, await app_instance.db.get_device(mac))

    # Evidence from verdict
    evidence = device_dict.get("raw_evidence", {})

    # ARP history from sightings
    arp_history = await _get_arp_history_from_sightings(mac=mac)

    # Fingerprint history from verdict evidence chain
    fp_history = []
    if verdict and verdict.evidence_chain:
        for ev in verdict.evidence_chain:
            fp_history.append({
                "timestamp": ev.observed_at.isoformat() if hasattr(ev.observed_at, 'isoformat') else str(ev.observed_at),
                "device_type": ev.category,
                "manufacturer": ev.vendor,
                "os_family": ev.platform,
                "hostname": ev.hostname,
                "source": ev.source,
            })

    # Recent sightings as observations
    try:
        sightings = await app_instance.store.sightings.for_host(mac, limit=15)
    except Exception:
        sightings = []
    obs_list = [
        {
            "id": None,
            "timestamp": s.timestamp.isoformat() if s.timestamp else None,
            "source_type": s.source,
            "raw_data": json.dumps(s.payload) if isinstance(s.payload, dict) else str(s.payload),
            "match_result": json.dumps(s.analysis) if isinstance(s.analysis, dict) else str(s.analysis),
            "confidence": int(s.certainty * 100) if s.certainty <= 1 else int(s.certainty),
        }
        for s in sightings
    ]

    ip_addr = host.ip_addr if host else None
    # Trusted bindings for this device
    bindings = await app_instance.db.list_trusted_bindings()
    device_bindings = [b for b in bindings if b.get("mac") == mac or b.get("ip") == ip_addr]

    # Suppression rules for this device
    rules = await app_instance.db.list_suppression_rules()
    device_rules = [r for r in rules if (r.get("mac") and r.get("mac") == mac) or (r.get("ip") and r.get("ip") == ip_addr) or (r.get("subtype") and r.get("subtype") == subtype)]

    # Detection context
    DETECTION_METHODS = {
        "new_device": {
            "rule": "new_device",
            "trigger": "Previously unseen MAC address appeared on the network",
            "method": "Fires when a MAC address is observed for the first time and has no entry in the devices table.",
            "cooldown_seconds": 0,
        },
        "os_change": {
            "rule": "os_change",
            "trigger": "Known device's OS fingerprint changed from previously stored value",
            "method": "Compares the newly identified OS family against the stored value in the devices table. Fires when they differ.",
            "cooldown_seconds": 300,
        },
        "mac_randomized": {
            "rule": "mac_randomized",
            "trigger": "MAC address randomization detected on first sighting",
            "method": "Checks the locally-administered bit (bit 1 of first octet) and applies correlation heuristics to group randomized MACs to a persistent identity.",
            "cooldown_seconds": 0,
        },
        "unclassified": {
            "rule": "unclassified",
            "trigger": "Device fingerprint confidence is below 50%",
            "method": "After fingerprint analysis, if the highest confidence score across all sources is below 50%, the device is flagged for manual review.",
            "cooldown_seconds": 300,
        },
        "source_stale": {
            "rule": "source_stale",
            "trigger": "Fingerprint database file is older than the configured threshold",
            "method": "Checks modification timestamps of fingerprint source files against a 30-day threshold. Run 'leetha sync' to update.",
            "cooldown_seconds": 0,
        },
        "dhcp_anomaly": {
            "rule": "dhcp_anomaly",
            "trigger": "DHCP option field failed RFC 2132 validation",
            "method": "Validates DHCP option fields against expected types (IPv4 addresses, printable text, numeric values). Detects malformed or suspicious DHCP traffic.",
            "cooldown_seconds": 300,
        },
        "fingerprint_drift": {
            "rule": "fingerprint_drift",
            "trigger": "OS or manufacturer changed from stored fingerprint snapshot",
            "method": "Compares current device fingerprint against fingerprint_history table. Fires when os_family or manufacturer differs from the most recent snapshot.",
            "cooldown_seconds": 300,
        },
        "oui_mismatch": {
            "rule": "oui_mismatch",
            "trigger": "OUI vendor name differs from fingerprint-identified manufacturer",
            "method": "Compares the IEEE OUI lookup for the MAC prefix against the manufacturer identified by DHCP/DNS/mDNS fingerprinting. Requires confidence >= 60% and non-randomized MAC.",
            "cooldown_seconds": 300,
        },
        "gateway_impersonation": {
            "rule": "gateway_impersonation",
            "trigger": "ARP reply for trusted gateway IP from untrusted MAC",
            "method": "Checks ARP source MAC against trusted_bindings table for the claimed IP. Fires when an unknown MAC sends ARP replies for a trusted gateway IP.",
            "cooldown_seconds": 300,
        },
        "ip_conflict": {
            "rule": "ip_conflict",
            "trigger": "Two different MACs claiming the same IP via ARP",
            "method": "Maintains ARP cache mapping IPs to MACs. Fires when a new MAC claims an IP already assigned to a different MAC.",
            "cooldown_seconds": 300,
        },
        "grat_flood": {
            "rule": "grat_flood",
            "trigger": "More than 10 gratuitous ARPs in 60 seconds from same MAC",
            "method": "Tracks gratuitous ARP timestamps per source MAC in a sliding 60-second window. Gratuitous ARPs are ARP replies where sender IP equals target IP.",
            "cooldown_seconds": 300,
        },
        "flip_flop": {
            "rule": "flip_flop",
            "trigger": "IP address bouncing between 3+ MACs within 5 minutes",
            "method": "Maintains history of (MAC, timestamp) pairs per IP over a 300-second sliding window. Fires when 3+ distinct MAC transitions occur.",
            "cooldown_seconds": 300,
        },
        "mac_spoofing": {
            "rule": "mac_spoofing",
            "trigger": "Device identity behind a fixed MAC changed significantly — OUI vendor shift or combined OS + manufacturer change",
            "method": "Compares current OUI vendor and fingerprint identity against the most recent fingerprint snapshot. Fires when the OUI vendor changes (hardware swap) or both OS and manufacturer change simultaneously on a non-randomized MAC.",
            "cooldown_seconds": 300,
        },
        "infra_offline": {
            "rule": "infra_offline",
            "trigger": "Infrastructure device (router, switch, or access point) has not been seen for 5+ minutes",
            "method": "Periodic check (every 30 seconds) compares each infrastructure device's last_seen timestamp against a 5-minute threshold. Only fires for routers, switches, APs, firewalls, and gateways — not client devices.",
            "cooldown_seconds": 0,
        },
        "identity_shift": {
            "rule": "identity_shift",
            "trigger": "Device fingerprint class changed — category, vendor, or platform shifted from stored identity",
            "method": "Compares current fingerprint verdict (category, vendor, platform) against the most recent stored verdict. Fires when the device category changes (e.g., router → switch), vendor changes, or platform changes on a non-randomized MAC.",
            "cooldown_seconds": 300,
        },
        "sensor_connect": {
            "rule": "sensor_connect",
            "trigger": "Remote sensor established a connection to the server",
            "method": "Emitted when a remote capture sensor completes TLS handshake and registers with the sensor listener.",
            "cooldown_seconds": 0,
        },
        "sensor_disconnect": {
            "rule": "sensor_disconnect",
            "trigger": "Remote sensor disconnected or stopped sending heartbeats",
            "method": "Emitted when a sensor WebSocket connection closes or when no heartbeat is received within 90 seconds.",
            "cooldown_seconds": 0,
        },
    }
    detection = DETECTION_METHODS.get(subtype, {
        "rule": subtype,
        "trigger": "Unknown trigger",
        "method": "Detection method not documented",
        "cooldown_seconds": 300,
    })

    # Generate recommendation
    randomized = host.mac_randomized if host else False
    recommendations = {
        # Non-spoofing subtypes (randomized status irrelevant for most)
        ("new_device", True): "New device with a randomized MAC. This is normal for modern phones, laptops, and IoT devices. Acknowledge once reviewed.",
        ("new_device", False): "New device discovered on the network. Review the fingerprint evidence to confirm it belongs here.",
        ("os_change", True): "OS fingerprint changed on a randomized MAC. Could be a different device reusing the address, or an OS update.",
        ("os_change", False): "OS fingerprint changed on a fixed MAC. Could indicate a firmware update, device replacement, or dual-boot system. Verify if expected.",
        ("mac_randomized", True): "MAC randomization detected. This is standard behavior for modern operating systems. The device has been correlated to a persistent identity where possible.",
        ("mac_randomized", False): "MAC randomization flag raised but MAC appears to be fixed. Unusual — review the device.",
        ("unclassified", True): "Low confidence identification on a randomized MAC. Limited fingerprint data available. More observations may improve confidence over time.",
        ("unclassified", False): "Low confidence identification. The device has not produced enough protocol fingerprints to classify reliably. Active probing may help.",
        ("source_stale", True): "Fingerprint database is outdated. Run 'leetha sync' to update fingerprint sources for improved identification accuracy.",
        ("source_stale", False): "Fingerprint database is outdated. Run 'leetha sync' to update fingerprint sources for improved identification accuracy.",
        ("dhcp_anomaly", True): "DHCP option anomaly from a randomized MAC. Could indicate a misconfigured or malicious DHCP client. Review the option details.",
        ("dhcp_anomaly", False): "DHCP option anomaly detected. The device sent DHCP options that violate RFC 2132 formatting. Could indicate misconfiguration or a crafted packet.",
        # MAC spoofing
        ("mac_spoofing", True): "MAC spoofing detected on a randomized MAC. This is unusual — randomized MACs change by design, but the underlying identity shift is suspicious. Investigate the device.",
        ("mac_spoofing", False): "HIGH: Possible MAC spoofing detected. A different physical device appears to be using this MAC address. The OUI vendor or device identity changed significantly. Physically verify the device and check for unauthorized hardware on the network.",
        # Infrastructure offline
        ("infra_offline", True): "Infrastructure device with randomized MAC went offline. This is unusual for network equipment. Verify the device is still operational.",
        ("infra_offline", False): "CRITICAL: Infrastructure device is no longer responding. Check physical connectivity, power status, and device health. If this is a gateway, the network segment behind it may be unreachable.",
        # Spoofing subtypes
        ("fingerprint_drift", True): "Randomized MAC — identity changes are expected behavior. Safe to suppress fingerprint_drift for this MAC.",
        ("fingerprint_drift", False): "Fixed MAC with OS/manufacturer changes. Investigate — could indicate firmware updates, device replacement, or spoofing.",
        ("oui_mismatch", True): "Randomized MAC has no real OUI. This is expected behavior. Safe to suppress.",
        ("oui_mismatch", False): "Hardware MAC vendor doesn't match fingerprint identification. Could indicate MAC address spoofing. Verify the device physically.",
        ("gateway_impersonation", True): "CRITICAL: Device claiming gateway IP. Even with randomized MAC, this is suspicious. Investigate immediately.",
        ("gateway_impersonation", False): "CRITICAL: Untrusted device claiming gateway IP with a real hardware MAC. Likely ARP poisoning. Investigate immediately.",
        ("ip_conflict", True): "IP conflict from randomized MAC. Could be a device that reconnected with a new MAC. Monitor for persistence.",
        ("ip_conflict", False): "Two physical devices sharing an IP. Check for DHCP misconfiguration, rogue device, or MITM.",
        ("grat_flood", True): "Excessive gratuitous ARPs from randomized MAC. Unusual — may indicate ARP cache poisoning attempt.",
        ("grat_flood", False): "Excessive gratuitous ARPs from fixed MAC. May indicate ARP cache poisoning or a misconfigured device.",
        ("flip_flop", True): "IP bouncing between MACs including randomized ones. Likely device reconnections with new MACs.",
        ("flip_flop", False): "IP bouncing between fixed MACs. Could indicate active MITM, HSRP/VRRP failover, or DHCP race condition.",
    }
    recommendation = recommendations.get((subtype, randomized), "Review the evidence below and determine if this activity is expected for this device and network.")

    # Collect the actual alert messages that triggered this incident
    alert_messages = []
    all_findings_for_device = await app_instance.store.findings.list_all(limit=10000)
    for f in all_findings_for_device:
        if f.hw_addr == mac and f.rule.value == subtype:
            alert_messages.append({
                "message": f.message,
                "timestamp": f.timestamp.isoformat(),
                "severity": f.severity.value,
                "status": f.status,
            })
    # Also try matching the raw rule value (identity_shift → mac_spoofing mapping)
    if not alert_messages:
        for f in all_findings_for_device:
            if f.hw_addr == mac:
                alert_messages.append({
                    "message": f.message,
                    "timestamp": f.timestamp.isoformat(),
                    "severity": f.severity.value,
                    "status": f.status,
                })

    return {
        "incident_id": incident_id,
        "subtype": subtype,
        "device": device_dict,
        "evidence": evidence,
        "arp_history": arp_history,
        "fingerprint_history": fp_history,
        "recent_observations": obs_list,
        "trusted_bindings": device_bindings,
        "suppression_rules": device_rules,
        "alert_messages": alert_messages[:20],
        "detection_context": {
            **detection,
            "mac_randomized": randomized,
            "correlated_mac": host.real_hw_addr if host else None,
            "recommendation": recommendation,
        },
    }


@fastapi_app.get("/api/incidents/stats")
async def api_incident_stats():
    """Return severity counts with 24h trend data and category breakdown."""
    from datetime import datetime, timedelta, timezone
    from collections import Counter

    now = datetime.now(timezone.utc)
    cutoff_24h = now - timedelta(hours=24)

    active = await app_instance.store.findings.list_active(limit=10000)
    all_findings = await app_instance.store.findings.list_all(limit=10000)

    severity_counts = Counter()
    for f in active:
        severity_counts[f.severity.value] += 1

    past_counts = Counter()
    for f in all_findings:
        if f.timestamp < cutoff_24h and not f.resolved:
            past_counts[f.severity.value] += 1

    def trend(current, previous):
        if previous == 0:
            return {"change": current, "percentage": 100 if current > 0 else 0, "direction": "up" if current > 0 else "flat"}
        diff = current - previous
        pct = round((diff / previous) * 100)
        direction = "up" if diff > 0 else "down" if diff < 0 else "flat"
        return {"change": abs(diff), "percentage": abs(pct), "direction": direction}

    category_counts = Counter()
    for f in active:
        category_counts[f.rule.value] += 1

    return {
        "severity": {
            "threat": severity_counts.get("critical", 0) + severity_counts.get("high", 0),
            "suspicious": severity_counts.get("warning", 0),
            "informational": severity_counts.get("info", 0) + severity_counts.get("low", 0),
            "total": len(active),
        },
        "trends": {
            "threat": trend(
                severity_counts.get("critical", 0) + severity_counts.get("high", 0),
                past_counts.get("critical", 0) + past_counts.get("high", 0),
            ),
            "suspicious": trend(severity_counts.get("warning", 0), past_counts.get("warning", 0)),
            "informational": trend(
                severity_counts.get("info", 0) + severity_counts.get("low", 0),
                past_counts.get("info", 0) + past_counts.get("low", 0),
            ),
            "total": trend(len(active), sum(past_counts.values())),
        },
        "categories": [
            {"name": rule, "count": count}
            for rule, count in category_counts.most_common()
        ],
    }


@fastapi_app.get("/api/incidents/timeline")
async def api_incident_timeline():
    """Return finding counts grouped by day and severity for the last 7 days."""
    from datetime import datetime, timedelta, timezone
    from collections import defaultdict

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=7)

    all_findings = await app_instance.store.findings.list_all(limit=50000)

    daily: dict[str, dict[str, int]] = defaultdict(lambda: {"threat": 0, "suspicious": 0, "informational": 0})

    severity_map = {
        "critical": "threat", "high": "threat",
        "warning": "suspicious",
        "info": "informational", "low": "informational",
    }

    for f in all_findings:
        if f.timestamp >= cutoff:
            day = f.timestamp.strftime("%Y-%m-%d")
            sev = severity_map.get(f.severity.value, "informational")
            daily[day][sev] += 1

    timeline = []
    for i in range(7):
        day = (now - timedelta(days=6-i)).strftime("%Y-%m-%d")
        counts = daily.get(day, {"threat": 0, "suspicious": 0, "informational": 0})
        timeline.append({"date": day, **counts})

    return {"timeline": timeline}


@fastapi_app.get("/api/incidents/top-devices")
async def api_incident_top_devices():
    """Return devices ranked by finding count."""
    from collections import Counter

    active = await app_instance.store.findings.list_active(limit=10000)

    device_counts = Counter()
    for f in active:
        device_counts[f.hw_addr] += 1

    max_count = max(device_counts.values()) if device_counts else 1

    devices = []
    for mac, count in device_counts.most_common(10):
        verdict = await app_instance.store.verdicts.find_by_addr(mac)
        host = await app_instance.store.hosts.find_by_addr(mac)
        devices.append({
            "hw_addr": mac,
            "ip_addr": host.ip_addr if host else None,
            "vendor": verdict.vendor if verdict else None,
            "category": verdict.category if verdict else None,
            "finding_count": count,
            "bar_width": round((count / max_count) * 100),
        })

    return {"devices": devices}


@fastapi_app.post("/api/incidents/bulk")
async def api_incident_bulk(request: Request):
    """Bulk resolve or suppress incidents."""
    body = await request.json()
    action = body.get("action")
    ids = body.get("ids", [])

    if action == "resolve":
        resolved = 0
        for incident_id in ids:
            last_underscore = incident_id.rfind("_")
            if last_underscore == -1:
                continue
            mac_hex = incident_id[last_underscore + 1:]
            mac = ":".join(mac_hex[i:i+2] for i in range(0, len(mac_hex), 2))

            active = await app_instance.store.findings.list_active(limit=10000)
            finding_ids = [f.id for f in active if f.hw_addr == mac]
            if finding_ids:
                resolved += await app_instance.store.findings.resolve_many(finding_ids)

        return {"status": "ok", "resolved": resolved}

    elif action == "suppress":
        for incident_id in ids:
            last_underscore = incident_id.rfind("_")
            if last_underscore == -1:
                continue
            subtype = incident_id[:last_underscore]
            mac_hex = incident_id[last_underscore + 1:]
            mac = ":".join(mac_hex[i:i+2] for i in range(0, len(mac_hex), 2))

            from leetha.analysis.spoofing import SuppressionStore
            store = SuppressionStore(app_instance.config.data_dir)
            store.add(mac=mac, subtype=subtype)

        return {"status": "ok", "suppressed": len(ids)}

    return JSONResponse(status_code=400, content={"error": "Invalid action. Use 'resolve' or 'suppress'"})


@fastapi_app.get("/api/incidents/grouped")
async def api_incidents_grouped():
    """Return deduplicated finding groups with device counts, sparkline data."""
    from collections import defaultdict
    from datetime import datetime, timedelta, timezone

    # Unsnooze is handled by the periodic background task — don't write here
    all_findings = await app_instance.store.findings.list_all(limit=50000)
    now = datetime.now(timezone.utc)

    # Group by rule type
    rule_groups: dict[str, list] = defaultdict(list)
    for f in all_findings:
        rule_groups[f.rule.value].append(f)

    # Build sparkline data (hourly counts for last 24h)
    def build_sparkline(findings: list) -> list[int]:
        cutoff = now - timedelta(hours=24)
        hours = [0] * 24
        for f in findings:
            if f.timestamp >= cutoff:
                hour_idx = min(23, int((now - f.timestamp).total_seconds() / 3600))
                hours[23 - hour_idx] += 1
        return hours

    SUBTYPE_MAP = {
        "new_host": "new_device", "platform_drift": "fingerprint_drift",
        "addr_conflict": "ip_conflict", "low_certainty": "unclassified",
        "stale_source": "source_stale", "randomized_addr": "mac_randomized",
        "dhcp_anomaly": "dhcp_anomaly", "behavioral_drift": "fingerprint_drift",
        "sensor_connect": "sensor_connect", "sensor_disconnect": "sensor_disconnect",
    }
    THREAT_RULES = {"identity_shift"}
    WARNING_RULES = {"addr_conflict", "dhcp_anomaly", "sensor_disconnect"}
    INFO_RULES = {"new_host", "randomized_addr", "stale_source", "low_certainty", "sensor_connect"}

    groups = []
    for rule, findings in rule_groups.items():
        active = [f for f in findings if f.status not in ("resolved", "false_positive")]
        if not active:
            continue

        devices = {}
        for f in active:
            if f.hw_addr not in devices:
                verdict = await app_instance.store.verdicts.find_by_addr(f.hw_addr)
                host = await app_instance.store.hosts.find_by_addr(f.hw_addr)
                devices[f.hw_addr] = {
                    "hw_addr": f.hw_addr,
                    "ip_addr": host.ip_addr if host else None,
                    "vendor": verdict.vendor if verdict else None,
                    "alert_count": 0,
                    "first_seen": f.timestamp.isoformat(),
                    "last_seen": f.timestamp.isoformat(),
                    "finding_ids": [],
                    "status": f.status,
                    "has_notes": bool(f.notes),
                }
            d = devices[f.hw_addr]
            d["alert_count"] += 1
            d["finding_ids"].append(f.id)
            if f.timestamp.isoformat() < d["first_seen"]:
                d["first_seen"] = f.timestamp.isoformat()
            if f.timestamp.isoformat() > d["last_seen"]:
                d["last_seen"] = f.timestamp.isoformat()

        if rule in THREAT_RULES:
            severity = "threat"
        elif rule in WARNING_RULES:
            severity = "suspicious"
        elif rule in INFO_RULES:
            severity = "informational"
        else:
            severity = "suspicious"

        subtype = SUBTYPE_MAP.get(rule, rule)
        first_seen = min(d["first_seen"] for d in devices.values())
        last_seen = max(d["last_seen"] for d in devices.values())

        groups.append({
            "rule": rule,
            "subtype": subtype,
            "severity": severity,
            "device_count": len(devices),
            "alert_count": sum(d["alert_count"] for d in devices.values()),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "sparkline": build_sparkline(active),
            "devices": list(devices.values()),
            "device_macs": list(devices.keys()),
        })

    sev_order = {"threat": 0, "suspicious": 1, "informational": 2}
    groups.sort(key=lambda g: (sev_order.get(g["severity"], 9), -g["alert_count"]))

    # Add related findings count
    all_macs_by_rule = {g["rule"]: set(g["device_macs"]) for g in groups}
    for g in groups:
        related = sum(1 for r, m in all_macs_by_rule.items() if r != g["rule"] and m & set(g["device_macs"]))
        g["related_groups"] = related

    return {"groups": groups}


@fastapi_app.post("/api/incidents/{incident_id}/snooze")
async def api_snooze_incident(incident_id: str, request: Request):
    """Snooze finding(s) for a duration."""
    from datetime import datetime, timedelta, timezone

    body = await request.json()
    hours = body.get("hours", 1)
    until = datetime.now(timezone.utc) + timedelta(hours=hours)

    last_underscore = incident_id.rfind("_")
    if last_underscore == -1:
        return JSONResponse(status_code=400, content={"error": "Invalid incident ID"})

    mac_hex = incident_id[last_underscore + 1:]
    mac = ":".join(mac_hex[i:i+2] for i in range(0, len(mac_hex), 2)) if len(mac_hex) == 12 else mac_hex
    rule = incident_id[:last_underscore]

    active = await app_instance.store.findings.list_active(limit=10000)
    count = 0
    for f in active:
        if f.hw_addr == mac and f.rule.value == rule:
            await app_instance.store.findings.snooze(f.id, until)
            count += 1

    return {"status": "ok", "snoozed": count, "snoozed_until": until.isoformat()}


@fastapi_app.post("/api/incidents/snooze-rule")
async def api_snooze_rule(request: Request):
    """Snooze all findings of a rule type."""
    from datetime import datetime, timedelta, timezone

    body = await request.json()
    rule = body.get("rule")
    hours = body.get("hours", 1)
    until = datetime.now(timezone.utc) + timedelta(hours=hours)

    active = await app_instance.store.findings.list_active(limit=10000)
    count = 0
    for f in active:
        if f.rule.value == rule:
            await app_instance.store.findings.snooze(f.id, until)
            count += 1

    return {"status": "ok", "snoozed": count, "snoozed_until": until.isoformat()}


@fastapi_app.post("/api/incidents/{incident_id}/notes")
async def api_incident_notes(incident_id: str, request: Request):
    """Save analyst notes for a finding."""
    body = await request.json()
    notes = body.get("notes", "")

    last_underscore = incident_id.rfind("_")
    if last_underscore == -1:
        return JSONResponse(status_code=400, content={"error": "Invalid incident ID"})

    mac_hex = incident_id[last_underscore + 1:]
    mac = ":".join(mac_hex[i:i+2] for i in range(0, len(mac_hex), 2)) if len(mac_hex) == 12 else mac_hex
    rule = incident_id[:last_underscore]

    all_findings = await app_instance.store.findings.list_all(limit=50000)
    count = 0
    for f in all_findings:
        if f.hw_addr == mac and f.rule.value == rule:
            await app_instance.store.findings.update_notes(f.id, notes)
            count += 1

    return {"status": "ok", "updated": count}


@fastapi_app.post("/api/incidents/{incident_id}/resolve")
async def api_resolve_incident(incident_id: str, request: Request):
    """Resolve a finding with a disposition."""
    body = await request.json()
    disposition = body.get("disposition", "true_positive")

    last_underscore = incident_id.rfind("_")
    if last_underscore == -1:
        return JSONResponse(status_code=400, content={"error": "Invalid incident ID"})

    mac_hex = incident_id[last_underscore + 1:]
    mac = ":".join(mac_hex[i:i+2] for i in range(0, len(mac_hex), 2)) if len(mac_hex) == 12 else mac_hex
    rule = incident_id[:last_underscore]

    status = "false_positive" if disposition == "false_positive" else "resolved"

    active = await app_instance.store.findings.list_active(limit=10000)
    count = 0
    for f in active:
        if f.hw_addr == mac and f.rule.value == rule:
            await app_instance.store.findings.update_status(f.id, status, disposition)
            count += 1

    return {"status": "ok", "resolved": count, "disposition": disposition}


@fastapi_app.post("/api/incidents/{incident_id}/reopen")
async def api_reopen_incident(incident_id: str):
    """Reopen a resolved finding, setting it back to 'new'."""
    last_underscore = incident_id.rfind("_")
    if last_underscore == -1:
        return JSONResponse(status_code=400, content={"error": "Invalid incident ID"})

    mac_hex = incident_id[last_underscore + 1:]
    mac = ":".join(mac_hex[i:i+2] for i in range(0, len(mac_hex), 2)) if len(mac_hex) == 12 else mac_hex
    rule = incident_id[:last_underscore]

    all_findings = await app_instance.store.findings.list_all(limit=10000, include_resolved=True)
    count = 0
    for f in all_findings:
        if f.hw_addr == mac and f.rule.value == rule and f.resolved:
            await app_instance.store.findings.update_status(f.id, "new", None)
            count += 1

    return {"status": "ok", "reopened": count}


@fastapi_app.get("/api/incidents/export")
async def api_export_incidents(format: str = "json"):
    """Export findings as JSON or CSV."""
    from starlette.responses import Response
    import csv
    import io

    all_findings = await app_instance.store.findings.list_all(limit=50000)

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "rule", "severity", "status", "disposition", "hw_addr",
                          "message", "timestamp", "notes"])
        for f in all_findings:
            writer.writerow([
                f.id, f.rule.value, f.severity.value, f.status,
                f.disposition or "", f.hw_addr, f.message,
                f.timestamp.isoformat(), f.notes or "",
            ])
        return Response(
            content=output.getvalue(), media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="leetha-findings.csv"'},
        )
    else:
        data = [{
            "id": f.id, "rule": f.rule.value, "severity": f.severity.value,
            "status": f.status, "disposition": f.disposition,
            "hw_addr": f.hw_addr, "message": f.message,
            "timestamp": f.timestamp.isoformat(), "notes": f.notes,
        } for f in all_findings]
        return Response(
            content=json.dumps(data, indent=2), media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="leetha-findings.json"'},
        )


@fastapi_app.post("/api/incidents/auto-resolve")
async def api_auto_resolve_rule(request: Request):
    """Create an auto-resolve rule."""
    body = await request.json()
    rule = body.get("rule")
    mac = body.get("mac")
    disposition = body.get("disposition", "benign")

    if not rule:
        return JSONResponse(status_code=400, content={"error": "Rule is required"})

    from leetha.analysis.spoofing import SuppressionStore
    store = SuppressionStore(app_instance.config.data_dir)
    store.add(mac=mac, subtype=rule, reason=f"auto-resolve:{disposition}")

    return {"status": "ok", "rule": rule, "mac": mac}


@fastapi_app.get("/api/version")
async def api_version():
    """Return the current Leetha version."""
    from leetha import __version__
    import platform
    return {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.system(),
    }


@fastapi_app.get("/api/stats")
async def api_stats():
    if not app_instance or not getattr(app_instance, "_running", False):
        return {"device_count": 0, "alert_count": 0, "capturing_count": 0}
    try:
        device_count = await app_instance.store.hosts.count()
        alert_count = await app_instance.store.findings.count_active()
    except Exception:
        device_count = 0
        alert_count = 0
    capturing_count = len(app_instance.capture_engine.interfaces)
    return {
        "device_count": device_count,
        "alert_count": alert_count,
        "capturing_count": capturing_count,
    }


@fastapi_app.get("/api/stats/device-types")
async def api_device_type_stats():
    """Device count by type for dashboard breakdown."""
    try:
        # LEFT JOIN from hosts so devices without verdicts are counted
        cursor = await app_instance.store.connection.execute(
            "SELECT COALESCE(v.category, 'unknown') as dtype, COUNT(*) as cnt "
            "FROM hosts h LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr "
            "GROUP BY dtype ORDER BY cnt DESC"
        )
        rows = await cursor.fetchall()
        return {"types": [{"type": r[0], "count": r[1]} for r in rows]}
    except Exception:
        return {"types": []}


@fastapi_app.get("/api/stats/activity")
async def api_activity_stats():
    """24-hour packet activity for dashboard timeline."""
    try:
        conn = app_instance.store.connection
        from datetime import datetime
        from leetha.store.maintenance import DAY_ACTIVITY, RAW_ACTIVITY
        offset = datetime.now().astimezone().utcoffset()
        cursor = await conn.execute(RAW_ACTIVITY if offset.total_seconds() % 3600 else DAY_ACTIVITY)
        rows = await cursor.fetchall()
        # Build 24-element array
        counts = [0] * 24
        for r in rows:
            try:
                h = int(r[0])
                if 0 <= h < 24:
                    counts[h] = r[1]
            except (ValueError, IndexError):
                pass
        return {"hourly_counts": counts}
    except Exception:
        return {"hourly_counts": [0] * 24}


@fastapi_app.get("/api/stats/filters")
async def api_filter_options():
    """Available filter values for device dropdowns (cached 30s)."""
    try:
        # LEFT JOIN from hosts so devices without verdicts contribute to filters
        dt_cursor = await app_instance.store.connection.execute(
            "SELECT DISTINCT v.category FROM hosts h "
            "LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr "
            "WHERE v.category IS NOT NULL ORDER BY v.category"
        )
        os_cursor = await app_instance.store.connection.execute(
            "SELECT DISTINCT v.platform FROM hosts h "
            "LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr "
            "WHERE v.platform IS NOT NULL ORDER BY v.platform"
        )
        mfr_cursor = await app_instance.store.connection.execute(
            "SELECT DISTINCT v.vendor FROM hosts h "
            "LEFT JOIN verdicts v ON h.hw_addr = v.hw_addr "
            "WHERE v.vendor IS NOT NULL ORDER BY v.vendor"
        )
        return {
            "device_types": [r[0] for r in await dt_cursor.fetchall()],
            "os_families": [r[0] for r in await os_cursor.fetchall()],
            "manufacturers": [r[0] for r in await mfr_cursor.fetchall()],
        }
    except Exception:
        return {"device_types": [], "os_families": [], "manufacturers": []}


@fastapi_app.get("/api/stats/protocols")
async def api_protocol_stats():
    """Protocol distribution for dashboard pie chart."""
    try:
        conn = app_instance.store.connection
        from leetha.store.maintenance import DAY_PROTOCOLS
        cursor = await conn.execute(DAY_PROTOCOLS)
        rows = await cursor.fetchall()
        return {"protocols": [{"protocol": r[0], "count": r[1]} for r in rows]}
    except Exception:
        return {"protocols": []}


@fastapi_app.get("/api/stats/alert-types")
async def api_alert_type_stats():
    """Alert count by type for dashboard breakdown."""
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT COALESCE(rule, 'unknown') as atype, severity, COUNT(*) as cnt "
            "FROM findings WHERE resolved = 0 "
            "GROUP BY atype, severity ORDER BY cnt DESC"
        )
        rows = await cursor.fetchall()
        return {"types": [{"type": r[0], "severity": r[1], "count": r[2]} for r in rows]}
    except Exception:
        return {"types": []}


@fastapi_app.get("/api/stats/targeted-devices")
async def api_targeted_devices():
    """Most alerted devices for dashboard."""
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT f.hw_addr, COUNT(*) as cnt "
            "FROM findings f WHERE f.resolved = 0 "
            "GROUP BY f.hw_addr ORDER BY cnt DESC LIMIT 10"
        )
        rows = await cursor.fetchall()
        result = []
        for r in rows:
            hw_addr, cnt = r[0], r[1]
            verdict = await app_instance.store.verdicts.find_by_addr(hw_addr)
            host = await app_instance.store.hosts.find_by_addr(hw_addr)
            result.append({
                "mac": hw_addr,
                "count": cnt,
                "ip": host.ip_addr if host else None,
                "manufacturer": verdict.vendor if verdict else None,
                "device_type": verdict.category if verdict else None,
            })
        return {"devices": result}
    except Exception:
        return {"devices": []}


@fastapi_app.get("/api/stats/alert-trend")
async def api_alert_trend():
    """Hourly alert counts over last 24 hours for trend line chart."""
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT strftime('%H', timestamp, 'localtime') as hour, COUNT(*) as cnt "
            "FROM findings WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-24 hours') "
            "GROUP BY hour ORDER BY hour"
        )
        rows = await cursor.fetchall()
        counts = [0] * 24
        for r in rows:
            try:
                h = int(r[0])
                if 0 <= h < 24:
                    counts[h] = r[1]
            except (ValueError, IndexError):
                pass
        return {"hourly_counts": counts}
    except Exception:
        return {"hourly_counts": [0] * 24}


@fastapi_app.get("/api/stats/new-devices")
async def api_new_devices_timeline():
    """New devices discovered per hour over last 24h."""
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT strftime('%H', discovered_at, 'localtime') as hour, COUNT(*) as cnt "
            "FROM hosts WHERE discovered_at > strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-24 hours') "
            "GROUP BY hour ORDER BY hour"
        )
        rows = await cursor.fetchall()
        counts = [0] * 24
        for r in rows:
            try:
                h = int(r[0])
                if 0 <= h < 24:
                    counts[h] = r[1]
            except (ValueError, IndexError):
                pass
        return {"hourly_counts": counts}
    except Exception:
        return {"hourly_counts": [0] * 24}


@fastapi_app.get("/api/stats/top-connections")
async def api_top_connections():
    """Top source→destination IP pairs by observation count."""
    try:
        conn = app_instance.store.connection
        cursor = await conn.execute(
            "SELECT "
            "  src_ip AS src, "
            "  dst_ip AS dst, "
            "  COUNT(*) as cnt "
            "FROM sightings "
            "WHERE timestamp > strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-24 hours') "
            "  AND src_ip IS NOT NULL "
            "  AND dst_ip IS NOT NULL "
            "GROUP BY src, dst "
            "ORDER BY cnt DESC LIMIT 20"
        )
        rows = await cursor.fetchall()
        return {"connections": [{"src": r[0], "dst": r[1], "count": r[2]} for r in rows]}
    except Exception:
        return {"connections": []}


_topology_cache: dict = {"data": None, "ts": 0}


@fastapi_app.get("/api/topology/export.svg")
async def api_topology_export_svg():
    """Render the current topology as a standalone SVG document."""
    from fastapi.responses import Response
    from leetha.ui.web.topology_export import render_topology_svg

    graph = await api_topology()
    svg = render_topology_svg(graph)
    return Response(
        content=svg,
        media_type="image/svg+xml",
        headers={"Content-Disposition": 'attachment; filename="leetha-topology.svg"'},
    )


@fastapi_app.get("/api/topology/share")
async def api_topology_share_status():
    """Report whether a read-only share link is currently active."""
    from leetha.config import get_config
    from leetha.ui.web.topology_export import share_key_exists

    return {"enabled": share_key_exists(get_config().data_dir)}


@fastapi_app.post("/api/topology/share")
async def api_topology_share_create():
    """Mint (or rotate) the read-only share key.

    The raw key is returned exactly once -- only its digest is stored -- so
    rotating immediately invalidates any previously issued link.
    """
    from leetha.config import get_config
    from leetha.ui.web.topology_export import create_share_key

    key = create_share_key(get_config().data_dir)
    return {
        "key": key,
        "url": f"/share/{key}/topology.svg",
        "note": "Shown once. Rotating or revoking invalidates existing links.",
    }


@fastapi_app.delete("/api/topology/share")
async def api_topology_share_revoke():
    """Revoke the share link."""
    from leetha.config import get_config
    from leetha.ui.web.topology_export import revoke_share_key

    return {"revoked": revoke_share_key(get_config().data_dir)}


@fastapi_app.get("/share/{key}/topology.svg")
async def api_shared_topology_svg(key: str):
    """Read-only topology snapshot for holders of a valid share key.

    Exempt from API auth by design, but the key grants nothing except this
    picture -- it is never accepted as an API token.
    """
    from fastapi.responses import Response
    from leetha.config import get_config
    from leetha.ui.web.topology_export import render_topology_svg, verify_share_key

    if not verify_share_key(key, get_config().data_dir):
        raise HTTPException(status_code=404, detail="Not Found")

    graph = await api_topology()
    return Response(
        content=render_topology_svg(graph),
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-store"},
    )


@fastapi_app.get("/api/topology/overrides")
async def api_topology_overrides():
    """List all manual topology connection overrides."""
    overrides = await app_instance.store.topology_overrides.find_all()
    return {"overrides": [{"child_mac": k, "parent_mac": v} for k, v in overrides.items()]}


@fastapi_app.put("/api/topology/override")
async def api_topology_override_upsert(request: Request):
    """Create or update a manual topology connection."""
    body = await request.json()
    child_mac = body.get("child_mac", "").strip().lower()
    parent_mac = body.get("parent_mac", "").strip().lower()
    if not child_mac or not parent_mac:
        return JSONResponse(status_code=400, content={"error": "child_mac and parent_mac required"})
    if child_mac == parent_mac:
        return JSONResponse(status_code=400, content={"error": "Cannot connect device to itself"})
    await app_instance.store.topology_overrides.upsert(child_mac, parent_mac)
    _topology_cache["data"] = None
    _topology_cache["ts"] = 0
    return {"status": "ok", "child_mac": child_mac, "parent_mac": parent_mac}


@fastapi_app.delete("/api/topology/override/{mac}")
async def api_topology_override_delete(mac: str):
    """Remove a manual topology connection override."""
    mac = mac.strip().lower()
    deleted = await app_instance.store.topology_overrides.delete(mac)
    _topology_cache["data"] = None
    _topology_cache["ts"] = 0
    if deleted:
        return {"status": "ok", "deleted": mac}
    return JSONResponse(status_code=404, content={"error": "No override found for this device"})


@fastapi_app.get("/api/topology")
async def api_topology():
    """Build and return the network topology graph."""
    import time as _time
    import json as _json
    from leetha.topology import build_topology_graph

    now = _time.time()
    if _topology_cache["data"] is not None and (now - _topology_cache["ts"]) < 30:
        return _topology_cache["data"]

    try:
        # 1. Devices — from ALL hosts (including those without verdicts)
        topo_host_count = await app_instance.store.hosts.count()
        all_hosts = await app_instance.store.hosts.find_all(limit=max(topo_host_count, 1000))
        # Phase A — topology view needs criticality/authorization/presence to style nodes.
        # Bulk-load verdicts, overrides, and device rows once instead of
        # issuing 3 awaited queries per host (an N+1 that stalls badly under
        # DB lock contention with live capture).
        from leetha.ui.web.routers.devices import _merge_custom_props
        verdicts_by_mac = {
            v.hw_addr: v
            for v in await app_instance.store.verdicts.find_all(limit=max(topo_host_count, 1000))
        }
        overrides_by_mac = {
            o["hw_addr"]: o for o in await app_instance.store.overrides.find_all()
        }
        device_rows_by_mac = await app_instance.db.get_all_devices()
        devices = []
        for h in all_hosts:
            v = verdicts_by_mac.get(h.hw_addr)
            ovr = overrides_by_mac.get(h.hw_addr)
            d = _build_device_dict(v, h, ovr)
            _merge_custom_props(d, device_rows_by_mac.get(h.hw_addr))
            devices.append(d)

        # 1a. Enrich devices with all known IPs from ARP history
        try:
            arp_by_mac: dict[str, list[str]] = {}
            arp_cursor = await app_instance.db._conn.execute(
                "SELECT mac, ip FROM arp_history ORDER BY last_seen DESC"
            )
            async with arp_cursor:
                async for row in arp_cursor:
                    arp_by_mac.setdefault(row[0], []).append(row[1])
            for d in devices:
                extra_ips = arp_by_mac.get(d["mac"], [])
                # Deduplicate: keep primary ip_v4 first, then others
                primary = d.get("ip_v4")
                all_ips = []
                if primary:
                    all_ips.append(primary)
                for ip in extra_ips:
                    if ip not in all_ips:
                        all_ips.append(ip)
                if len(all_ips) > 1:
                    d["all_ips"] = all_ips
        except Exception:
            pass

        # 1b. mDNS services per device (for connection-type inference).
        # The sightings table can hold millions of mDNS rows; the planner
        # otherwise filters by source then temp-sorts ~1M rows (~2s). Force
        # the timestamp index so it walks newest-first and stops at LIMIT —
        # the recent window is plenty to see each active device's services.
        device_mdns_services: dict[str, list[str]] = {}
        try:
            svc_cursor = await app_instance.store.connection.execute(
                "SELECT hw_addr, payload FROM sightings INDEXED BY idx_sightings_ts "
                "WHERE source = 'mdns' ORDER BY timestamp DESC LIMIT 5000"
            )
            svc_rows = await svc_cursor.fetchall()
            for r in svc_rows:
                dev_mac, raw = r[0], r[1]
                if not raw:
                    continue
                try:
                    svc_data = _json.loads(raw) if isinstance(raw, str) else raw
                    svc_name = svc_data.get("service") or svc_data.get("name") or svc_data.get("service_type")
                    if svc_name:
                        device_mdns_services.setdefault(dev_mac, []).append(svc_name)
                except Exception:
                    pass
        except Exception:
            pass

        # 1b2. LLDP/CDP — one complete query (rare source, ~cheap) drives
        # presence flags, neighbor edges, and model enrichment below.
        device_has_lldp: set[str] = set()
        device_has_cdp: set[str] = set()
        lldp_rows = []
        try:
            lldp_cursor = await app_instance.store.connection.execute(
                "SELECT hw_addr, payload, source FROM sightings "
                "WHERE source IN ('lldp', 'cdp')"
            )
            lldp_rows = await lldp_cursor.fetchall()
            for r in lldp_rows:
                if r[2] == "cdp":
                    device_has_cdp.add(r[0])
                else:
                    device_has_lldp.add(r[0])
        except Exception:
            pass

        # 1c. Infer connection type for each device
        from leetha.connection_type import infer_connection_type
        for d in devices:
            d["connection_type"] = infer_connection_type(
                mac=d["mac"],
                device_type=d.get("device_type"),
                is_randomized_mac=d.get("is_randomized_mac", False),
                manufacturer=d.get("manufacturer"),
                observed_services=device_mdns_services.get(d["mac"]),
                has_lldp=d["mac"] in device_has_lldp,
                has_cdp=d["mac"] in device_has_cdp,
            )

        # 2. Gateways — from trusted bindings with gateway source,
        #    or inferred from device_type=router if no explicit gateways found
        gateways = []
        try:
            bindings = await app_instance.db.list_trusted_bindings()
            for b in bindings:
                src = b.get("source", "")
                # Only treat DHCP servers and auto-detected gateways as actual gateways
                if src in ("dhcp_server", "auto_gateway") and b.get("mac") and b.get("ip"):
                    gateways.append({"mac": b["mac"], "ip": b["ip"], "source": src})
        except Exception:
            pass

        # Fallback: if no gateways from trusted_bindings, find router-type devices.
        # Normalize device_type first since the DB may store model names
        # (e.g. "UniFi Dream Machine Pro") instead of generic types.
        if not gateways:
            from leetha.topology import _normalize_device_type
            for d in devices:
                raw_type = d.get("device_type") or ""
                normalized = _normalize_device_type(raw_type)
                if normalized in ("router", "gateway", "firewall") and d.get("ip_v4"):
                    gateways.append({"mac": d["mac"], "ip": d["ip_v4"], "source": "inferred"})

        # Last resort: find gateway-like IPs (.1 or .2) on every subnet
        if not gateways:
            import ipaddress
            seen_subnets: set[str] = set()
            for d in devices:
                ip = d.get("ip_v4")
                if not ip:
                    continue
                try:
                    net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
                    seen_subnets.add(net)
                except Exception:
                    pass

            gateway_macs_found: set[str] = set()
            for subnet in seen_subnets:
                prefix = subnet.replace(".0/24", ".")
                # Look for .1 first, then .2 (common gateway addresses)
                for suffix in ("1", "2"):
                    candidate_ip = prefix + suffix
                    for d in devices:
                        if d.get("ip_v4") == candidate_ip and d["mac"] not in gateway_macs_found:
                            gateways.append({"mac": d["mac"], "ip": candidate_ip, "source": "inferred"})
                            gateway_macs_found.add(d["mac"])
                            break
                    if any(g["ip"].startswith(prefix) for g in gateways):
                        break  # Found a gateway for this subnet

        # 3. ARP entries — per-MAC packet counts for ranking the core switch.
        # build_topology_graph only uses {mac: packet_count}; the per-payload
        # IP is unused. Grouping 400K+ arp rows by the full JSON payload took
        # ~2.3s; instead walk the most-recent arp sightings via the timestamp
        # index and tally counts in-app (a recent sample ranks switches fine).
        arp_entries = []
        try:
            arp_cursor = await app_instance.store.connection.execute(
                "SELECT hw_addr FROM sightings INDEXED BY idx_sightings_ts "
                "WHERE source = 'arp' ORDER BY timestamp DESC LIMIT 5000"
            )
            arp_counts: dict[str, int] = {}
            for r in await arp_cursor.fetchall():
                arp_counts[r[0]] = arp_counts.get(r[0], 0) + 1
            arp_entries = [
                {"mac": m, "ip": "", "packet_count": c} for m, c in arp_counts.items()
            ]
        except Exception:
            pass

        # 4. LLDP/CDP neighbors — reuse the rows fetched in step 1b2.
        lldp_neighbors = []
        try:
            for r in lldp_rows:
                device_mac = r[0]
                try:
                    raw = _json.loads(r[1]) if isinstance(r[1], str) else (r[1] or {})
                    neighbor_mac = raw.get("chassis_id") or raw.get("device_id")
                    if neighbor_mac:
                        lldp_neighbors.append({
                            "device_mac": device_mac,
                            "neighbor_mac": neighbor_mac,
                            "port_id": raw.get("port_id"),
                        })
                except Exception:
                    pass
        except Exception:
            pass

        # 4b. Apply LLDP system_description model info to chassis_id devices
        #     LLDP announces the chassis_id (management MAC) which may differ
        #     from the sending port MAC.  Extract model from system_description
        #     and apply it to the device matching the chassis_id.
        for r in lldp_rows:
            try:
                raw = _json.loads(r[1]) if isinstance(r[1], str) else (r[1] or {})
                chassis_mac = raw.get("chassis_id")
                sys_desc = raw.get("system_description", "")
                sys_name = raw.get("system_name")
                mgmt_ip = raw.get("management_ip")
                if chassis_mac and sys_desc:
                    for d in devices:
                        if d["mac"] == chassis_mac:
                            model_str = sys_desc.split(",")[0].strip()
                            d["model"] = model_str
                            if sys_name and not d.get("hostname"):
                                d["hostname"] = sys_name
                            if mgmt_ip and not d.get("ip_v4"):
                                d["ip_v4"] = mgmt_ip
                            model_lower = model_str.lower()
                            if any(model_lower.startswith(p) for p in (
                                "us-", "usw-", "us8", "us16", "us24", "us48",
                            )):
                                d["device_type"] = "switch"
                            elif any(model_lower.startswith(p) for p in (
                                "uap", "u6", "u7", "nanohd", "flexhd", "beaconhd",
                            )):
                                d["device_type"] = "access_point"
                            elif any(model_lower.startswith(p) for p in (
                                "udm", "ucg", "udr", "usg", "edgerouter",
                            )):
                                d["device_type"] = "router"
                            break
            except Exception:
                pass

        overrides = await app_instance.store.topology_overrides.find_all()
        result = build_topology_graph(
            devices=devices,
            gateways=gateways,
            arp_entries=arp_entries,
            lldp_neighbors=lldp_neighbors,
            device_mdns_services=device_mdns_services,
            overrides=overrides,
        )
        _topology_cache["data"] = result
        _topology_cache["ts"] = now
        return result
    except Exception as e:
        logger.exception("Topology build failed")
        return {"nodes": [], "edges": [], "subnets": [], "error": str(e)}


@fastapi_app.get("/api/capture/export")
async def export_pcap():
    """Export captured packets as PCAP file."""
    from starlette.responses import Response
    import tempfile
    import os

    if not app_instance or not hasattr(app_instance.capture_engine, '_packet_buffer'):
        return JSONResponse(status_code=404, content={"error": "No packet buffer available"})

    packets = list(app_instance.capture_engine._packet_buffer)
    if not packets:
        return JSONResponse(status_code=404, content={"error": "No packets captured"})

    try:
        from scapy.all import Ether, wrpcap
        pkts = []
        for raw in packets:
            try:
                pkts.append(Ether(raw))
            except Exception:
                pass

        if not pkts:
            return JSONResponse(status_code=404, content={"error": "No valid packets"})

        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
            wrpcap(f.name, pkts)
            pcap_path = f.name

        pcap_bytes = open(pcap_path, "rb").read()
        os.unlink(pcap_path)

        return Response(
            content=pcap_bytes,
            media_type="application/vnd.tcpdump.pcap",
            headers={"Content-Disposition": "attachment; filename=leetha-capture.pcap"},
        )
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@fastapi_app.post("/api/import")
async def api_import_pcap(file: UploadFile = File(...)):
    """Upload and process a PCAP file through the fingerprinting pipeline."""
    import os
    from leetha.import_pcap import validate_pcap_file, process_pcap, SUPPORTED_EXTENSIONS

    # Validate extension
    import re
    filename = file.filename or "upload.pcap"
    # Strip path components to prevent traversal
    filename = re.sub(r'[/\\]', '', filename)
    # Extra safety: only keep the basename
    filename = os.path.basename(filename)
    if not filename:
        filename = "upload.pcap"
    ext = os.path.splitext(filename)[1].lower()
    if ext not in SUPPORTED_EXTENSIONS:
        return JSONResponse(status_code=400, content={
            "error": f"Unsupported format: {ext} (expected {', '.join(SUPPORTED_EXTENSIONS)})"
        })

    # Save to temp directory
    import_dir = Path(app_instance.config.data_dir) / "imports"
    import_dir.mkdir(parents=True, exist_ok=True)
    import tempfile
    directory = tempfile.TemporaryDirectory(dir=import_dir)
    dest = Path(directory.name) / filename
    try:
        total = 0
        with dest.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > 500 * 1024 * 1024:
                    break
                await asyncio.to_thread(output.write, chunk)
        err = ("File too large (max 500 MB)" if total > 500 * 1024 * 1024
               else validate_pcap_file(dest))
        if err:
            directory.cleanup()
            return JSONResponse(status_code=400, content={"error": err})
    except Exception as e:
        directory.cleanup()
        return JSONResponse(status_code=500, content={"error": f"Upload failed: {e}"})

    # Process in background task
    async def _background_import():
        try:
            def on_progress(p):
                for sub in app_instance.event_subscribers:
                    try:
                        sub.put_nowait({
                            "type": "import_progress",
                            "filename": p.filename,
                            "processed": p.processed,
                            "total": p.total_packets,
                            "done": p.done,
                        })
                    except Exception:
                        pass

            result = await process_pcap(
                dest,
                app_instance.packet_queue,
                on_progress=on_progress,
            )

            for sub in app_instance.event_subscribers:
                try:
                    sub.put_nowait({
                        "type": "import_complete",
                        "filename": result.filename,
                        "processed": result.processed,
                        "total": result.total_packets,
                        "errors": result.errors,
                    })
                except Exception:
                    pass
        finally:
            directory.cleanup()

    asyncio.create_task(_background_import())

    return {"status": "importing", "filename": filename}


@fastapi_app.get("/api/capture/history")
async def capture_history(hours: int = 24):
    """UTC hourly counts, updated by bounded background aggregation."""
    cursor = await app_instance.store.connection.execute(
        "SELECT hour, SUM(total) FROM sighting_history "
        "WHERE hour >= strftime('%Y-%m-%dT%H','now',?) GROUP BY hour ORDER BY hour",
        (f"-{max(1, min(hours, 2160)) - 1} hours",),
    )
    return [{"hour": row[0] + ":00:00Z", "count": row[1]} for row in await cursor.fetchall()]


@fastapi_app.get("/api/capture/status")
async def api_capture_status():
    """Return detailed capture engine status for the console page."""
    import os
    from leetha.capture.interfaces import classify_capture_mode
    engine = app_instance.capture_engine
    ifaces = []
    for name, config in engine.interfaces.items():
        mode = classify_capture_mode(name)
        if config.bpf_filter:
            bpf = config.bpf_filter
        elif engine.bpf_filter:
            bpf = engine.bpf_filter
        else:
            from leetha.capture.engine import _bpf_for_mode
            bpf = _bpf_for_mode(mode)
        ifaces.append({
            "name": name,
            "capture_mode": mode,
            "bpf_filter": bpf,
            "promisc": mode != "tun",
            "probe_mode": getattr(config, "probe_mode", "passive"),
        })
    from leetha.capture.engine import _bpf_for_mode
    default_bpf = _bpf_for_mode("ethernet")
    active_bpf = ifaces[0]["bpf_filter"] if ifaces else default_bpf
    from leetha.capture.health import runtime_status
    status = runtime_status(app_instance)
    return {
        **status,
        "running": engine.is_running,
        "pcap_buffer_bytes": engine._packet_buffer.bytes_used,
        "pcap_buffer_packets": len(engine._packet_buffer),
        "queue_depth": app_instance.packet_queue.qsize(),
        "queue_capacity": app_instance.packet_queue.maxsize,
        "dropped_packets": status["totals"].get("dropped", 0),
        "processed_packets": app_instance.processed_packets,
        "processing_errors": app_instance.processing_errors,
        "interfaces": ifaces,
        "default_bpf": default_bpf,
        "scapy_command": f"sniff(iface=[{', '.join(repr(i['name']) for i in ifaces)}], filter='{active_bpf}', prn=callback, store=0)" if ifaces else None,
    }


@fastapi_app.post("/api/capture/restart")
async def api_capture_restart(bpf_filter: str = ""):
    """Restart capture engine with a new BPF filter. Applies immediately."""
    if app_instance is None:
        return {"error": "Backend not initialized"}
    engine = app_instance.capture_engine
    # Stop current capture
    engine.shutdown()
    # Update BPF filter
    if bpf_filter:
        engine.bpf_filter = bpf_filter
        engine._global_filter = bpf_filter
    # Restart
    import asyncio
    loop = asyncio.get_event_loop()
    engine.activate(app_instance.packet_queue, loop)
    return {"status": "restarted", "bpf_filter": bpf_filter or "(default)"}


@fastapi_app.get("/api/sync/sources")
async def api_sync_sources():
    """Return the list of available fingerprint data sources."""
    from leetha.config import get_config
    from leetha.sync import CACHE_NAMES
    from leetha.sync.cache import read_feed_freshness
    from leetha.sync.registry import SourceRegistry
    registry = SourceRegistry()
    cache_dir = get_config().cache_dir
    return {
        "sources": [
            {
                "name": s.name,
                "display_name": s.display_name,
                "url": s.url,
                "source_type": s.source_type,
                "description": s.description,
                "publisher": s.publisher,
                "provenance": s.provenance,
                "refresh_days": s.refresh_days,
                "freshness": read_feed_freshness(cache_dir / f"{CACHE_NAMES.get(s.name, s.name)}.json"),
            }
            for s in registry.list_sources()
        ]
    }


@fastapi_app.post("/api/sync/{source_name}")
async def api_sync_source(source_name: str):
    from leetha.sync import run_sync
    try:
        if not await run_sync(source=source_name):
            return JSONResponse(status_code=502, content={"error": f"Could not sync {source_name}"})
        return {"status": "ok", "source": source_name}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@fastapi_app.post("/api/sync")
async def api_sync_all():
    from leetha.sync import run_sync
    try:
        if not await run_sync():
            return JSONResponse(status_code=502, content={"error": "One or more sources could not sync"})
        return {"status": "ok"}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})


@fastapi_app.get("/api/sync/{source_name}/stream")
async def api_sync_source_stream(source_name: str):
    """SSE endpoint for syncing a single source with progress."""
    import json as _json
    from fastapi.responses import StreamingResponse
    from leetha.sync import sync_source_with_progress

    async def event_stream():
        async for event in sync_source_with_progress(source_name):
            yield f"data: {_json.dumps(event)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@fastapi_app.get("/api/sync/stream")
async def api_sync_all_stream():
    """SSE endpoint for syncing all sources with progress."""
    import json as _json
    from fastapi.responses import StreamingResponse
    from leetha.sync import sync_all_with_progress

    async def event_stream():
        async for event in sync_all_with_progress():
            yield f"data: {_json.dumps(event)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


# --- WebSocket ---

def _extract_ws_token(websocket: WebSocket) -> str | None:
    """Extract auth token from WebSocket without exposing it in the URL.

    Checks (in order):
    1. Sec-WebSocket-Protocol header with "auth.<token>" subprotocol
    2. Query param fallback for backward compatibility
    """
    # Prefer subprotocol: client sends ["auth.<token>"] as requested subprotocols
    for proto in (websocket.headers.get("sec-websocket-protocol") or "").split(","):
        proto = proto.strip()
        if proto.startswith("auth."):
            return proto[5:]
    # Fallback to query param (deprecated — will be removed)
    return websocket.query_params.get("token")

@fastapi_app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    if not app_instance or not getattr(app_instance, "_running", False):
        await websocket.close(code=1013, reason="Service initializing")
        return
    # Determine which subprotocol to echo back (required by WebSocket spec)
    accepted_subprotocol = None
    if _auth_enabled:
        token = _extract_ws_token(websocket)
        if not token:
            await websocket.close(code=1008, reason="Token required")
            return
        for proto in (websocket.headers.get("sec-websocket-protocol") or "").split(","):
            proto = proto.strip()
            if proto.startswith("auth."):
                # Extract token but don't echo it back
                accepted_subprotocol = "leetha-v1"
                break
        from leetha.auth.tokens import hash_token
        token_info = await app_instance.db.validate_token(hash_token(token))
        if token_info is None:
            await websocket.close(code=1008, reason="Invalid token")
            return
    await websocket.accept(subprotocol=accepted_subprotocol)
    events = app_instance.subscribe()
    disconnect = asyncio.create_task(_client_disconnected(websocket))
    try:
        while True:
            # Race the queue against shutdown: on a quiet network get() never
            # returns, and uvicorn would wait on this connection forever.
            event = await _next_event_or_shutdown(events, _web_shutdown, disconnect)
            if event is None:
                break
            # Pass through import events directly
            if isinstance(event, dict) and event.get("type") in ("import_progress", "import_complete", "finding_created"):
                await websocket.send_json(event)
                continue

            # New host discovered — send immediately so UI shows new devices
            # before verdict computation completes
            if isinstance(event, dict) and event.get("type") == "device_discovered":
                await websocket.send_json({
                    "type": "device_discovered",
                    "device": event.get("device", {}),
                })
                continue

            # New pipeline events have {"type": "device_update", "mac": ..., "verdict": {...}}
            if isinstance(event, dict) and event.get("type") == "device_update" and "verdict" in event:
                verdict_data = event["verdict"]
                mac = event.get("mac", verdict_data.get("hw_addr", ""))
                # Fetch host for complete data (IP, timestamps, disposition)
                host = None
                try:
                    host = await app_instance.store.hosts.find_by_addr(mac) if app_instance.store else None
                except Exception:
                    pass
                # Build device-shaped dict for frontend compatibility
                device_dict = {
                    "mac": mac,
                    "manufacturer": verdict_data.get("vendor"),
                    "device_type": verdict_data.get("category"),
                    "os_family": verdict_data.get("platform"),
                    "os_version": verdict_data.get("platform_version"),
                    "hostname": verdict_data.get("hostname"),
                    "confidence": verdict_data.get("certainty", 0),
                    "model": verdict_data.get("model"),
                    "ip_v4": host.ip_addr if host else None,
                    "ip_v6": host.ip_v6 if host else None,
                    "first_seen": host.discovered_at.isoformat() if host and host.discovered_at else None,
                    "last_seen": host.last_active.isoformat() if host and host.last_active else None,
                    "alert_status": host.disposition if host else "new",
                    "is_randomized_mac": host.mac_randomized if host else False,
                }
                # Include packet data from the event if available
                packet_info = event.get("packet")
                await websocket.send_json({
                    "type": "device_update",
                    "device": device_dict,
                    "packet": packet_info,
                })
                continue

            # Legacy event format: {"device": Device, "alerts": [...], ...}
            device = event.get("device")
            alerts_data = event.get("alerts", [])
            packet = event.get("packet")
            matches = event.get("matches", [])

            # Build packet summary for console
            packet_info = None
            if packet:
                packet_info = {
                    "protocol": packet.protocol,
                    "src_mac": packet.src_mac,
                    "src_ip": packet.src_ip,
                    "dst_ip": getattr(packet, "dst_ip", None),
                    "interface": packet.interface,
                    "network": packet.network,
                    "timestamp": packet.timestamp.isoformat() if packet.timestamp else None,
                    "data": {k: str(v) for k, v in (packet.data or {}).items()},
                }

            await websocket.send_json({
                "type": event.get("type", "device_update"),
                "device": device.to_dict() if hasattr(device, 'to_dict') else device,
                "alerts": [
                    {"type": a.alert_type, "severity": a.severity, "message": a.message}
                    for a in alerts_data
                ] if alerts_data else [],
                "packet": packet_info,
                "matches": [
                    {
                        "source": m.source,
                        "confidence": m.confidence,
                        "manufacturer": m.manufacturer,
                        "os_family": m.os_family,
                        "device_type": m.device_type,
                    }
                    for m in matches
                ] if matches else [],
            })
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.warning("WebSocket /ws error", exc_info=True)
    finally:
        disconnect.cancel()
        await asyncio.gather(disconnect, return_exceptions=True)
        app_instance.unsubscribe(events)


@fastapi_app.websocket("/ws/console")
async def websocket_console(websocket: WebSocket):
    """WebSocket for live packet stream (console page)."""
    if not app_instance or not getattr(app_instance, "_running", False):
        await websocket.close(code=1013, reason="Service initializing")
        return
    accepted_subprotocol = None
    if _auth_enabled:
        token = _extract_ws_token(websocket)
        if not token:
            await websocket.close(code=1008, reason="Token required")
            return
        for proto in (websocket.headers.get("sec-websocket-protocol") or "").split(","):
            proto = proto.strip()
            if proto.startswith("auth."):
                # Extract token but don't echo it back
                accepted_subprotocol = "leetha-v1"
                break
        from leetha.auth.tokens import hash_token
        token_info = await app_instance.db.validate_token(hash_token(token))
        if token_info is None:
            await websocket.close(code=1008, reason="Invalid token")
            return
    await websocket.accept(subprotocol=accepted_subprotocol)
    events = app_instance.subscribe()
    disconnect = asyncio.create_task(_client_disconnected(websocket))
    try:
        while True:
            # Race the queue against shutdown: on a quiet network get() never
            # returns, and uvicorn would wait on this connection forever.
            event = await _next_event_or_shutdown(events, _web_shutdown, disconnect)
            if event is None:
                break
            # Pass through import events directly
            if isinstance(event, dict) and event.get("type") in ("import_progress", "import_complete", "finding_created"):
                await websocket.send_json(event)
                continue

            # New host discovered — skip for console (no packet data to display)
            if isinstance(event, dict) and event.get("type") == "device_discovered":
                continue

            # New pipeline events: {"type": "device_update", "mac": ..., "verdict": {...}, "packet": {...}}
            # packet is a dict in new format — handle it directly
            if isinstance(event, dict) and event.get("type") == "device_update" and "verdict" in event:
                packet_info = event.get("packet")
                if not packet_info:
                    continue  # No packet data — skip for console
                verdict_data = event.get("verdict", {})
                # Build device dict from verdict
                device_dict = {
                    "manufacturer": verdict_data.get("vendor"),
                    "device_type": verdict_data.get("category"),
                    "os_family": verdict_data.get("platform"),
                    "os_version": verdict_data.get("platform_version"),
                    "hostname": verdict_data.get("hostname"),
                    "confidence": verdict_data.get("certainty", 0),
                }
                # packet_info is already a dict with protocol, src_mac, src_ip, etc.
                fields = packet_info.get("fields") or {}
                await websocket.send_json({
                    "protocol": packet_info.get("protocol"),
                    "timestamp": packet_info.get("timestamp"),
                    "src_mac": packet_info.get("src_mac"),
                    "src_ip": packet_info.get("src_ip"),
                    "dst_mac": None,
                    "dst_ip": packet_info.get("dst_ip"),
                    "interface": packet_info.get("interface"),
                    "network": None,
                    "data": {k: str(v) if not isinstance(v, (str, int, float, bool, type(None))) else v
                             for k, v in fields.items()},
                    "device": device_dict,
                })
                continue

            # Legacy event format with packet objects
            device = event.get("device")
            packet = event.get("packet")
            matches = event.get("matches", [])
            alerts_list = event.get("alerts", [])

            if not packet:
                continue

            # Build device dict — handle both Device objects and Verdict dicts
            if device and hasattr(device, "manufacturer"):
                device_dict = {
                    "manufacturer": device.manufacturer,
                    "device_type": getattr(device, "device_type", None) or getattr(device, "category", None),
                    "os_family": getattr(device, "os_family", None) or getattr(device, "platform", None),
                    "os_version": getattr(device, "os_version", None) or getattr(device, "platform_version", None),
                    "hostname": getattr(device, "hostname", None),
                    "confidence": getattr(device, "confidence", 0) or getattr(device, "certainty", 0),
                    "is_randomized_mac": getattr(device, "is_randomized_mac", False) or getattr(device, "mac_randomized", False),
                    "correlated_mac": getattr(device, "correlated_mac", None) or getattr(device, "real_hw_addr", None),
                }
            elif isinstance(device, dict):
                device_dict = device
            else:
                device_dict = {}

            await websocket.send_json({
                "protocol": packet.protocol,
                "timestamp": packet.timestamp.isoformat() if packet.timestamp else None,
                "src_mac": packet.src_mac,
                "src_ip": packet.src_ip,
                "dst_mac": getattr(packet, "dst_mac", None),
                "dst_ip": getattr(packet, "dst_ip", None),
                "interface": packet.interface,
                "network": packet.network,
                "data": {k: str(v) if not isinstance(v, (str, int, float, bool, type(None))) else v
                         for k, v in (packet.data or {}).items()},
                "device": device_dict,
                "matches": [
                    {
                        "source": m.source,
                        "match_type": m.match_type,
                        "confidence": int(m.confidence * 100),
                        "manufacturer": m.manufacturer,
                        "os_family": m.os_family,
                        "os_version": m.os_version,
                        "device_type": m.device_type,
                        "model": m.model,
                    }
                    for m in matches
                ] if matches else [],
                "alerts": [
                    {
                        "alert_type": str(a.alert_type),
                        "severity": str(a.severity),
                        "message": a.message,
                    }
                    for a in alerts_list
                ] if alerts_list else [],
            })
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.warning("WebSocket /ws/console error", exc_info=True)
    finally:
        disconnect.cancel()
        await asyncio.gather(disconnect, return_exceptions=True)
        app_instance.unsubscribe(events)




@fastapi_app.websocket("/api/v1/capture/remote")
async def ws_remote_sensor(websocket: WebSocket):
    """Accept raw packet stream from a remote sensor over WSS.

    Each binary WebSocket frame uses the remote wire protocol:
    4 bytes packet length + 8 bytes timestamp_ns + 4 bytes iface_index + raw bytes.
    The raw bytes are run through the capture engine's PARSER_CHAIN and enqueued
    into the packet processing pipeline.
    """
    from leetha.capture.remote.server import SensorSession
    from scapy.layers.l2 import Ether

    if not app_instance:
        await websocket.close(code=1011, reason="App not initialized")
        return

    manager = app_instance._remote_sensor_manager
    ca_dir = Path(app_instance.config.data_dir) / "ca"

    # Extract sensor identity.
    # In a full mTLS deployment the client cert CN is used.
    # For non-TLS setups (development), fall back to a query parameter.
    sensor_name: str | None = None
    client_cert = websocket.scope.get("tls_client_cert")
    if client_cert:
        from cryptography.x509.oid import NameOID
        sensor_name = client_cert.subject.get_attributes_for_oid(
            NameOID.COMMON_NAME
        )[0].value
    else:
        sensor_name = websocket.query_params.get("name")

    if not sensor_name:
        await websocket.close(code=1008, reason="Sensor name required")
        return

    if manager.is_revoked(sensor_name, ca_dir):
        await websocket.close(code=1008, reason="Certificate revoked")
        return

    try:
        session = manager.register(sensor_name, websocket.client.host)
    except ValueError:
        await websocket.close(code=1008, reason="Sensor already connected")
        return

    await websocket.accept()
    logger.info("remote sensor connected: %s from %s", sensor_name, websocket.client.host)

    try:
        while True:
            msg = await websocket.receive()

            # Text messages = control/discovery (JSON)
            if "text" in msg:
                try:
                    import json as _json
                    payload = _json.loads(msg["text"])
                    msg_type = payload.get("type")
                    if msg_type == "discovery":
                        ifaces = payload.get("interfaces", [])
                        session.set_discovered_interfaces(ifaces)
                        logger.info(
                            "sensor %s reported %d interfaces",
                            sensor_name, len(ifaces),
                        )
                    elif msg_type == "capture_status":
                        session.set_state(payload.get("state", "idle"), payload.get("interfaces", []))
                    elif msg_type == "heartbeat":
                        session.update_heartbeat(payload.get("stats", {}))
                except Exception:
                    pass
                continue

            # Binary messages = packet frames
            data = msg.get("bytes", b"")
            if not data:
                continue

            try:
                frames = session.feed(data)
            except ValueError:
                logger.warning("sensor %s sent an oversized or malformed frame", sensor_name)
                await websocket.close(code=1009, reason="Invalid packet frame")
                break

            def ingest_frames():
                for frame in frames:
                    try:
                        session.ingest(app_instance.capture_engine, frame)
                    except Exception:
                        logger.debug("failed to parse remote packet", exc_info=True)

            await asyncio.to_thread(ingest_frames)
    except WebSocketDisconnect:
        logger.info("remote sensor disconnected: %s", sensor_name)
    except Exception:
        logger.warning("remote sensor %s error", sensor_name, exc_info=True)
    finally:
        manager.unregister(sensor_name)


# --- Legacy Routes removed — React SPA serves all pages ---


# --- Entry Point ---

def run_web(interfaces: list | None = None, host: str = "0.0.0.0", port: int = 443, app: LeethaApp | None = None, force_auth=None, tls: bool = True, tls_cert: str = "", tls_key: str = ""):
    """Start the web UI server (blocking — creates its own event loop).

    The LeethaApp is constructed in a background thread to avoid blocking
    uvicorn startup. The web UI is available immediately while fingerprint
    databases load in the background.
    """
    global app_instance, _auth_enabled
    from leetha.auth.middleware import check_auth_required
    _auth_enabled = check_auth_required(host, force_auth)
    if app is not None:
        app_instance = app
    else:
        import threading

        def _init_app():
            global app_instance
            try:
                _init_app_inner()
            except BaseException as e:
                import traceback
                import os
                crash_path = os.path.join(os.environ.get("LEETHA_DATA_DIR", os.path.expanduser("~/.leetha")), "crash.log")
                fd = os.open(crash_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                with os.fdopen(fd, "a") as f:
                    f.write(f"\n=== THREAD CRASH ===\n{traceback.format_exc()}\n")

        def _init_app_inner():
            global app_instance
            app_instance = LeethaApp(interfaces=interfaces)
            logger.info("LeethaApp constructed — starting capture engine...")
            # Start the app in a new event loop on this thread.
            # The loop must keep running so that async tasks
            # (_process_loop, _analysis_loop, workers) stay alive.
            import asyncio as _aio
            loop = _aio.new_event_loop()
            _aio.set_event_loop(loop)

            def _handle_task_exception(loop, context):
                """Log unhandled task exceptions instead of letting them
                crash the event loop silently."""
                exc = context.get("exception")
                msg = context.get("message", "")
                task = context.get("task")
                logger.error("Unhandled asyncio exception: %s (task=%s, msg=%s)",
                             exc, task, msg, exc_info=exc)

            loop.set_exception_handler(_handle_task_exception)

            try:
                loop.run_until_complete(app_instance.start())
                logger.info("Backend fully initialized — all services ready")
                # Show admin token on startup so user can log in
                if _auth_enabled:
                    from leetha.auth.tokens import load_admin_token
                    from rich.console import Console as RichConsole
                    raw = load_admin_token()
                    if raw:
                        rc = RichConsole()
                        rc.print("\n[bold green]Admin token is active.[/bold green]")
                        rc.print("[dim]To view token use: leetha auth show-token[/dim]\n")
                # Keep the event loop running so background tasks continue
                loop.run_forever()
                # If we get here, something called loop.stop()
                import sys
                print("CRITICAL: Background event loop exited run_forever()!", file=sys.stderr, flush=True)
                logger.error("Backend event loop stopped unexpectedly")
            except BaseException as e:
                import sys
                print(f"CRITICAL: Backend event loop exception: {e}", file=sys.stderr, flush=True)
                logger.error("Backend event loop exited: %s", e, exc_info=True)
            finally:
                loop.close()

        init_thread = threading.Thread(target=_init_app, daemon=True)
        init_thread.start()

    ssl_certfile = None
    ssl_keyfile = None
    if tls:
        if tls_cert and tls_key:
            ssl_certfile = tls_cert
            ssl_keyfile = tls_key
        else:
            from leetha.capture.remote.ca import ensure_web_cert
            from leetha.config import get_config
            ca_dir = get_config().data_dir / "ca"
            cert_path, key_path = ensure_web_cert(ca_dir)
            ssl_certfile = str(cert_path)
            ssl_keyfile = str(key_path)
        scheme = "https"
    else:
        scheme = "http"

    logger.info("Leetha web UI: %s://%s:%d", scheme, host, port)
    uvicorn.run(_wrapped_app, host=host, port=port, log_level="info",
                ssl_keyfile=ssl_keyfile, ssl_certfile=ssl_certfile,
                timeout_graceful_shutdown=WEB_SHUTDOWN_TIMEOUT)


async def run_web_async(interfaces: list | None = None, host: str = "0.0.0.0", port: int = 443, app: LeethaApp | None = None, force_auth=None, tls: bool = True, tls_cert: str = "", tls_key: str = ""):
    """Start the web UI server within an existing event loop."""
    global app_instance, _auth_enabled
    from leetha.auth.middleware import check_auth_required
    _auth_enabled = check_auth_required(host, force_auth)
    if app is not None:
        app_instance = app
    else:
        app_instance = LeethaApp(interfaces=interfaces)

    # Show admin token so user can log in
    if _auth_enabled:
        from leetha.auth.tokens import load_admin_token
        from rich.console import Console as RichConsole
        raw = load_admin_token()
        if raw:
            rc = RichConsole()
            rc.print("\n[bold green]Admin token is active.[/bold green]")
            rc.print("[dim]To view token use: leetha auth show-token[/dim]\n")

    ssl_certfile = None
    ssl_keyfile = None
    if tls:
        if tls_cert and tls_key:
            ssl_certfile = tls_cert
            ssl_keyfile = tls_key
        else:
            from leetha.capture.remote.ca import ensure_web_cert
            from leetha.config import get_config
            ca_dir = get_config().data_dir / "ca"
            cert_path, key_path = ensure_web_cert(ca_dir)
            ssl_certfile = str(cert_path)
            ssl_keyfile = str(key_path)

    config = _build_uvicorn_config(
        app=_wrapped_app, host=host, port=port,
        ssl_keyfile=ssl_keyfile, ssl_certfile=ssl_certfile,
    )
    server = uvicorn.Server(config)
    # Fresh run: clear any shutdown flag left by a previous `web` invocation
    # from the console, otherwise streaming endpoints exit immediately.
    _web_shutdown.clear()
    _release_uvicorn_signals(server)
    global _last_server
    _last_server = server
    # Watch for shutdown *while* serving: the finally block below runs only
    # after serve() returns, which is after the drain -- far too late to let
    # streaming endpoints close in time to shorten it.
    watcher = asyncio.ensure_future(_watch_server_exit(server, _web_shutdown))
    try:
        await server.serve()
    except (KeyboardInterrupt, asyncio.CancelledError):
        server.should_exit = True
        server.force_exit = True
    finally:
        _web_shutdown.set()
        if not watcher.done():
            watcher.cancel()
        _last_server = None

_last_server: uvicorn.Server | None = None

def _get_last_server() -> uvicorn.Server | None:
    """Return the running uvicorn server instance (used by console for clean shutdown)."""
    return _last_server


# --- React SPA ---

_dist_dir = web_dir / "dist"

if _dist_dir.exists():
    # Serve built React assets (JS, CSS, etc.)
    _dist_assets = _dist_dir / "assets"
    if _dist_assets.exists():
        fastapi_app.mount("/assets", StaticFiles(directory=str(_dist_assets)), name="react-assets")

    # SPA middleware: intercept client-side routes and serve React's index.html.
    # This runs BEFORE FastAPI's router, so /api/* routes still work normally.
    _spa_html_bytes = (_dist_dir / "index.html").read_bytes() if (_dist_dir / "index.html").exists() else None

    _SPA_PATHS = {
        "/", "/login", "/inventory", "/alerts", "/threats", "/detections", "/exposure",
        "/stream", "/feeds", "/rules", "/adapters", "/capture-health", "/settings", "/docs",
        # Legacy routes redirect to new paths via React Router
        "/devices", "/threat-detection", "/attack-surface",
        "/console", "/sync", "/patterns", "/interfaces",
        "/topology", "/subnets",
    }
    _SPA_PREFIXES = ("/docs/", "/info/",)

    from starlette.types import ASGIApp, Receive, Scope, Send
    from starlette.responses import Response as StarletteResponse

    class _SPAFallback:
        """ASGI middleware that serves React SPA for non-API paths.

        Unlike route-based approaches, this intercepts at the ASGI level
        BEFORE FastAPI routing, guaranteeing all client-side routes resolve.
        """

        def __init__(self, app: ASGIApp):
            self.app = app

        async def __call__(self, scope: Scope, receive: Receive, send: Send):
            if scope["type"] == "http" and _spa_html_bytes:
                path: str = scope.get("path", "")
                # Let API, asset, and WebSocket requests pass through
                if path.startswith(("/api/", "/assets/", "/ws")):
                    await self.app(scope, receive, send)
                    return
                # Serve SPA for known client-side routes
                if path in _SPA_PATHS or any(path.startswith(p) for p in _SPA_PREFIXES):
                    resp = StarletteResponse(
                        content=_spa_html_bytes,
                        media_type="text/html",
                    )
                    await resp(scope, receive, send)
                    return
            await self.app(scope, receive, send)

    # Wrap the entire ASGI app — this ensures the middleware runs FIRST
    _wrapped_app = _SPAFallback(fastapi_app)
else:
    # No dist/ directory — serve API only
    _wrapped_app = fastapi_app
