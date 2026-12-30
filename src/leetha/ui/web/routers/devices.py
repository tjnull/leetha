"""Device-related API routes."""

from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

router = APIRouter()


class DevicePatch(BaseModel):
    """Partial update of device custom-property fields (Phase A.1 + A.4)."""

    owner: str | None = Field(default=None, max_length=200)
    location: str | None = Field(default=None, max_length=200)
    criticality: Literal["low", "medium", "high", "critical"] | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    notes: str | None = Field(default=None, max_length=2000)
    presence_threshold_seconds: int | None = Field(default=None, ge=30, le=86400)

    @field_validator("tags")
    @classmethod
    def _tags_are_non_empty_strings(cls, v):
        if v is None:
            return v
        for t in v:
            if not isinstance(t, str) or not t.strip():
                raise ValueError("all tags must be non-empty strings")
        return [t.strip() for t in v]


def _get_app():
    from leetha.ui.web.app import app_instance
    return app_instance


def _get_helpers():
    from leetha.ui.web.app import (
        _validate_mac, _sanitize_hostname, _build_device_dict,
    )
    return _validate_mac, _sanitize_hostname, _build_device_dict



async def _get_arp_history_from_sightings(mac: str | None = None, ip: str | None = None) -> list:
    """Derive ARP history from sightings table."""
    app_instance = _get_app()
    history = []
    try:
        if mac:
            cursor = await app_instance.store.connection.execute(
                "SELECT hw_addr, payload, timestamp FROM sightings "
                "WHERE hw_addr = ? AND source = 'arp' ORDER BY timestamp DESC LIMIT 100",
                (mac,),
            )
        elif ip:
            cursor = await app_instance.store.connection.execute(
                "SELECT hw_addr, payload, timestamp FROM sightings "
                "WHERE source = 'arp' ORDER BY timestamp DESC LIMIT 500",
            )
        else:
            return []
        rows = await cursor.fetchall()
        for r in rows:
            payload = json.loads(r[1]) if isinstance(r[1], str) else (r[1] or {})
            src_ip = payload.get("src_ip") or payload.get("sender_ip") or ""
            if ip and src_ip != ip:
                continue
            history.append({
                "mac": r[0],
                "ip": src_ip,
                "first_seen": r[2],
                "last_seen": r[2],
            })
    except Exception:
        pass
    # Deduplicate by mac+ip, keeping earliest first_seen and latest last_seen
    merged: dict[tuple, dict] = {}
    for h in history:
        key = (h["mac"], h["ip"])
        if key in merged:
            merged[key]["last_seen"] = max(merged[key]["last_seen"], h["last_seen"])
            merged[key]["first_seen"] = min(merged[key]["first_seen"], h["first_seen"])
        else:
            merged[key] = h
    return list(merged.values())


@router.get("/api/devices")
async def api_devices(
    page: int = 1,
    per_page: int = 50,
    sort: str = "last_seen",
    order: str = "desc",
    q: str | None = None,
    manufacturer: str | None = None,
    device_type: str | None = None,
    os_family: str | None = None,
    alert_status: str | None = None,
    interface: str | None = None,
    confidence_min: int | None = None,
    criticality: str | None = None,
    owner: str | None = None,
    location: str | None = None,
    tag: str | None = None,
    authorization: str | None = None,
    discovery_context: str | None = None,
    is_online: bool | None = None,
    raw: bool = False,
):
    """Paginated, filtered, sorted device list."""
    per_page = min(max(per_page, 1), 500)
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    devices, total = await app_instance.store.verdicts.list_devices(
        page=page, per_page=per_page, sort=sort, order=order,
        q=q, manufacturer=manufacturer, device_type=device_type,
        os_family=os_family, alert_status=alert_status,
        interface=interface, confidence_min=confidence_min,
        criticality=criticality, owner=owner, location=location, tag=tag,
        authorization=authorization, discovery_context=discovery_context,
        is_online=is_online,
    )

    # Sanitize hostnames and reject vendor-mismatched forwarded mDNS names
    from leetha.evidence.hostname import hostname_matches_vendor
    for d in devices:
        d["hostname"] = _sanitize_hostname(d.get("hostname"))
        if d.get("hostname") and not hostname_matches_vendor(d["hostname"], d.get("manufacturer")):
            d["hostname"] = None

    return {
        "devices": devices,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page,
    }


@router.get("/api/devices/export")
async def export_devices(
    format: str = "csv",
    q: str | None = None,
    manufacturer: str | None = None,
    device_type: str | None = None,
    os_family: str | None = None,
    alert_status: str | None = None,
):
    """Export devices as CSV or JSON, respecting current filters."""
    from fastapi import HTTPException
    from fastapi.responses import Response, JSONResponse
    import csv
    import io

    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    # Build device dicts from ALL hosts (including those without verdicts)
    host_count = await app_instance.store.hosts.count()
    hosts = await app_instance.store.hosts.find_all(limit=max(host_count, 10000))
    all_devices = []
    for h in hosts:
        v = await app_instance.store.verdicts.find_by_addr(h.hw_addr)
        ovr = await app_instance.store.overrides.find_by_addr(h.hw_addr)
        d = _build_device_dict(v, h, ovr)
        # Merge Phase A custom-prop / authorization / presence columns.
        dev_row = await app_instance.db.get_device(h.hw_addr)
        _merge_custom_props(d, dev_row)
        all_devices.append(d)

    # Apply filters
    if q:
        q_lower = q.lower()
        all_devices = [
            d for d in all_devices
            if q_lower in (d.get("mac") or "").lower()
            or q_lower in (d.get("ip_v4") or "").lower()
            or q_lower in (d.get("hostname") or "").lower()
            or q_lower in (d.get("manufacturer") or "").lower()
        ]
    if manufacturer:
        all_devices = [d for d in all_devices if d.get("manufacturer") == manufacturer]
    if device_type:
        all_devices = [d for d in all_devices if d.get("device_type") == device_type]
    if os_family:
        all_devices = [d for d in all_devices if d.get("os_family") == os_family]
    if alert_status:
        all_devices = [d for d in all_devices if d.get("alert_status") == alert_status]

    csv_fields = [
        "mac", "ip_v4", "ip_v6", "manufacturer", "device_type",
        "os_family", "os_version", "hostname", "confidence",
        "first_seen", "last_seen", "alert_status",
        # Phase A custom properties
        "owner", "location", "criticality", "tags", "notes",
        # Phase A authorization
        "authorization", "authorized_at", "authorized_by",
        # Phase A presence
        "is_online", "offline_since", "presence_threshold_seconds",
    ]

    if format == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=csv_fields)
        writer.writeheader()
        for d in all_devices:
            row = {k: d.get(k) for k in csv_fields}
            # Tags are a list; CSV needs a string representation
            if isinstance(row.get("tags"), list):
                row["tags"] = ",".join(row["tags"])
            writer.writerow(row)

        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=devices.csv"},
        )

    elif format == "json":
        export_data = []
        for d in all_devices:
            dd = dict(d)
            dd.pop("raw_evidence", None)
            export_data.append(dd)
        return JSONResponse(
            content=export_data,
            headers={"Content-Disposition": "attachment; filename=devices.json"},
        )

    else:
        raise HTTPException(400, "Invalid format. Use csv or json.")


@router.post("/api/devices/bulk")
async def bulk_device_action(request: Request):
    """Bulk update device status."""
    from fastapi import HTTPException

    app_instance = _get_app()

    data = await request.json()
    macs = data.get("macs", [])
    action = data.get("action")  # "mark_known" | "mark_suspicious"

    if action == "mark_known":
        status = "known"
    elif action == "mark_suspicious":
        status = "suspicious"
    else:
        raise HTTPException(400, "Invalid action. Use mark_known or mark_suspicious.")

    updated = 0
    for mac in macs:
        host = await app_instance.store.hosts.find_by_addr(mac)
        if host:
            host.disposition = status
            await app_instance.store.hosts.upsert(host)
            updated += 1

    return {"status": "ok", "updated": updated}


async def _ensure_device_row(app_instance, mac: str) -> bool:
    """Guarantee that a devices-table row exists for ``mac`` before mutating it.

    Live capture only populates ``hosts`` (and ``verdicts``). Phase A columns
    live on ``devices``, so if someone tries to edit a host that has never been
    upserted into ``devices`` yet, we lazily create the row from whatever we
    know via ``hosts``. Returns False only if the MAC is unknown in both
    tables — the caller should then raise 404.
    """
    from datetime import datetime, timezone
    from leetha.store.models import Device

    existing = await app_instance.db.get_device(mac)
    if existing is not None:
        return True
    store = getattr(app_instance, "store", None)
    hosts_repo = getattr(store, "hosts", None) if store is not None else None
    find_by_addr = getattr(hosts_repo, "find_by_addr", None)
    if find_by_addr is None:
        return False
    try:
        host = await find_by_addr(mac)
    except TypeError:
        # Unit tests occasionally hand us a plain MagicMock for store.hosts;
        # treat an unawaitable return as "no host known".
        return False
    if host is None:
        return False
    await app_instance.db.upsert_device(Device(
        mac=mac,
        ip_v4=host.ip_addr,
        ip_v6=host.ip_v6,
        first_seen=host.discovered_at or datetime.now(timezone.utc),
        last_seen=host.last_active or datetime.now(timezone.utc),
        is_randomized_mac=bool(host.mac_randomized),
        correlated_mac=host.real_hw_addr,
        identity_id=host.identity_id,
    ))
    return True


def _merge_custom_props(device_dict: dict, row) -> dict:
    """Merge Phase A.1 custom-property + A.2 auth + A.4 presence fields into the API dict."""
    if row is None:
        device_dict.setdefault("owner", None)
        device_dict.setdefault("location", None)
        device_dict.setdefault("criticality", None)
        device_dict.setdefault("tags", [])
        device_dict.setdefault("notes", None)
        device_dict.setdefault("authorization", "unapproved")
        device_dict.setdefault("authorized_at", None)
        device_dict.setdefault("authorized_by", None)
        device_dict.setdefault("is_online", True)
        device_dict.setdefault("offline_since", None)
        device_dict.setdefault("presence_threshold_seconds", 300)
        return device_dict
    device_dict["owner"] = row.owner
    device_dict["location"] = row.location
    device_dict["criticality"] = row.criticality
    device_dict["tags"] = list(row.tags) if row.tags else []
    if row.notes is not None:
        device_dict["notes"] = row.notes
    else:
        device_dict.setdefault("notes", None)
    device_dict["authorization"] = row.authorization or "unapproved"
    device_dict["authorized_at"] = row.authorized_at.isoformat() if row.authorized_at else None
    device_dict["authorized_by"] = row.authorized_by
    device_dict["is_online"] = bool(row.is_online)
    device_dict["offline_since"] = row.offline_since.isoformat() if row.offline_since else None
    device_dict["presence_threshold_seconds"] = int(row.presence_threshold_seconds)
    return device_dict


@router.patch("/api/devices/{mac}")
async def patch_device(mac: str, patch: DevicePatch):
    """Apply a partial update to a device's custom-property fields."""
    app_instance = _get_app()
    updates = patch.model_dump(exclude_unset=True)
    if not await _ensure_device_row(app_instance, mac):
        raise HTTPException(status_code=404, detail="Device not found")
    updated = await app_instance.db.update_device_props(mac, **updates)
    assert updated is not None
    return updated.to_dict()


class AuthorizationBody(BaseModel):
    """Phase A.2 — body for approve/reject/revoke endpoints."""
    reason: str | None = Field(default=None, max_length=500)


def _actor_from_request(request: Request) -> str:
    """Pull the actor identity from the auth middleware.

    ``leetha.auth.middleware`` publishes the authenticated token id to
    ``request.scope["auth_token_id"]`` (Starlette scope, not the derived
    ``request.state``). We prefer the scope value, fall back to any direct
    ``request.state.token_id`` a future caller might set, and finally
    ``"anonymous"`` when the request wasn't authenticated at all.
    """
    token_id = request.scope.get("auth_token_id") if hasattr(request, "scope") else None
    if token_id is None:
        token_id = getattr(request.state, "token_id", None)
    return str(token_id) if token_id else "anonymous"


@router.post("/api/devices/{mac}/approve")
async def approve_device_endpoint(mac: str, body: AuthorizationBody, request: Request):
    app_instance = _get_app()
    if not await _ensure_device_row(app_instance, mac):
        raise HTTPException(status_code=404, detail="Device not found")
    updated = await app_instance.db.approve_device(
        mac, actor=_actor_from_request(request), reason=body.reason,
    )
    return updated.to_dict() if updated else (await app_instance.db.get_device(mac)).to_dict()


@router.post("/api/devices/{mac}/reject")
async def reject_device_endpoint(mac: str, body: AuthorizationBody, request: Request):
    app_instance = _get_app()
    if not await _ensure_device_row(app_instance, mac):
        raise HTTPException(status_code=404, detail="Device not found")
    updated = await app_instance.db.reject_device(
        mac, actor=_actor_from_request(request), reason=body.reason,
    )
    return updated.to_dict() if updated else (await app_instance.db.get_device(mac)).to_dict()


@router.post("/api/devices/{mac}/revoke")
async def revoke_device_endpoint(mac: str, body: AuthorizationBody, request: Request):
    app_instance = _get_app()
    if not await _ensure_device_row(app_instance, mac):
        raise HTTPException(status_code=404, detail="Device not found")
    updated = await app_instance.db.revoke_device(
        mac, actor=_actor_from_request(request), reason=body.reason,
    )
    return updated.to_dict() if updated else (await app_instance.db.get_device(mac)).to_dict()


@router.get("/api/devices/{mac}/authorization/history")
async def get_device_authorization_history(mac: str, limit: int = 100):
    """Return the authorization audit trail for a single device, newest first."""
    app_instance = _get_app()
    history = await app_instance.db.get_authorization_history(mac, limit=limit)
    # 404 only if the MAC is unknown in BOTH hosts AND devices AND has no history.
    if not history and not await _ensure_device_row(app_instance, mac):
        raise HTTPException(status_code=404, detail="Device not found")
    return {"mac": mac, "history": history}


@router.post("/api/baseline/reset")
async def baseline_reset_endpoint(body: AuthorizationBody, request: Request):
    """Return every device to 'unapproved' (audit-logged)."""
    app_instance = _get_app()
    touched = await app_instance.db.baseline_reset(actor="baseline-reset")
    return {"touched": touched}


@router.get("/api/baseline/status")
async def baseline_status_endpoint():
    """Learning-window state plus the authorization counts.

    `learning` is what drives alert severity now; the authorization counts are
    retained because they still describe how much of the inventory a human has
    actually vouched for.
    """
    from datetime import datetime, timezone

    app_instance = _get_app()
    status = await app_instance.db.baseline_status()
    state = await app_instance.db.get_sensor_state()

    def _parse(raw):
        try:
            return datetime.fromisoformat(raw) if raw else None
        except (TypeError, ValueError):
            return None

    now = datetime.now(timezone.utc)
    last_discovery = _parse(state["last_discovery_at"])
    async with app_instance.db.db.execute(
        "SELECT COUNT(*) FROM devices"
    ) as cur:
        devices_found = (await cur.fetchone())[0]

    status.update({
        "learning": state["window_closed_at"] is None,
        "first_capture_at": state["first_capture_at"],
        "window_closed_at": state["window_closed_at"],
        "devices_found": devices_found,
        "quiet_for_seconds": (
            int((now - last_discovery).total_seconds()) if last_discovery else None
        ),
        "learning_mode": getattr(
            app_instance.config, "baseline_learning_mode", "automatic"),
    })
    return status


@router.post("/api/baseline/finish")
async def baseline_finish_endpoint(request: Request):
    """Close the learning window now: "I am done inventorying".

    This is the honest replacement for the old bulk-approve button. It is a
    policy action and touches no device rows -- it does not claim a human
    verified anything.
    """
    app_instance = _get_app()
    await app_instance.db.close_learning_window()
    state = await app_instance.db.get_sensor_state()
    return {"learning": False, "window_closed_at": state["window_closed_at"]}


@router.post("/api/baseline/restart-learning")
async def baseline_restart_learning_endpoint(request: Request):
    """Re-enter learning, e.g. after moving the sensor to another network."""
    app_instance = _get_app()
    await app_instance.db.reopen_learning_window()
    return {"learning": True}


@router.post("/api/baseline/clear-attestations")
async def baseline_clear_attestations_endpoint(request: Request):
    """Revert approvals that came from the old bulk `baseline set`.

    Those rows claim a human verified a device when nobody looked. Approval no
    longer affects alerting, so clearing them costs nothing and leaves the
    audit trail honest. Hand-approvals are left alone.
    """
    app_instance = _get_app()
    reverted = await app_instance.db.clear_baseline_attestations()
    return {"reverted": reverted}


@router.get("/api/devices/{mac}")
async def api_device(mac: str):
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    verdict = await app_instance.store.verdicts.find_by_addr(mac)
    host = await app_instance.store.hosts.find_by_addr(mac)
    if not verdict and not host:
        return JSONResponse(status_code=404, content={"error": "Device not found"})
    override = await app_instance.store.overrides.find_by_addr(mac)
    device = _build_device_dict(verdict, host, override)
    device["hostname"] = _sanitize_hostname(device.get("hostname"))
    # Reject forwarded mDNS hostnames that belong to a different vendor
    from leetha.evidence.hostname import hostname_matches_vendor
    if device.get("hostname") and not hostname_matches_vendor(device["hostname"], device.get("manufacturer")):
        device["hostname"] = None
    # Merge Phase A.1 custom properties from the devices row
    dev_row = await app_instance.db.get_device(mac)
    _merge_custom_props(device, dev_row)
    # Include sightings as observations for compatibility
    try:
        sightings = await app_instance.store.sightings.for_host(mac)
    except Exception:
        sightings = []
    # Fetch all known IPs from ARP history (multiple VLANs/interfaces)
    known_ips = []
    try:
        arp_history = await app_instance.db.get_arp_history_for_mac(mac)
        known_ips = [
            {"ip": e["ip"], "interface": e["interface"],
             "last_seen": e["last_seen"], "packet_count": e["packet_count"]}
            for e in arp_history
        ]
    except Exception:
        pass

    if known_ips:
        device["known_ips"] = known_ips

    return {
        "device": device,
        "observations": [
            {
                "source_type": s.source,
                "raw_data": json.dumps(s.payload) if isinstance(s.payload, dict) else str(s.payload),
                "match_result": json.dumps(s.analysis) if isinstance(s.analysis, dict) else str(s.analysis),
                "confidence": int(s.certainty * 100) if s.certainty <= 1 else int(s.certainty),
                "timestamp": s.timestamp.isoformat() if s.timestamp else None,
            }
            for s in sightings
        ],
    }


@router.get("/api/devices/{mac}/override")
async def get_device_override(mac: str):
    """Get the manual override for a device."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    override = await app_instance.store.overrides.find_by_addr(mac)
    return {"mac": mac, "override": override}


@router.put("/api/devices/{mac}/override")
async def set_device_override(mac: str, request: Request):
    """Set or update the manual override for a device."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})

    verdict = await app_instance.store.verdicts.find_by_addr(mac)
    host = await app_instance.store.hosts.find_by_addr(mac)
    if not verdict and not host:
        return JSONResponse(status_code=404, content={"error": "Device not found"})

    override_data = await request.json()
    from leetha.store.overrides import ALLOWED_FIELDS
    filtered = {k: v for k, v in override_data.items() if k in ALLOWED_FIELDS}

    if not filtered:
        return JSONResponse(status_code=400, content={"error": "No valid override fields provided"})

    result = await app_instance.store.overrides.upsert(mac, filtered)

    # Sync disposition to Host if overridden
    if "disposition" in filtered and filtered["disposition"] and host:
        host.disposition = filtered["disposition"]
        await app_instance.store.hosts.upsert(host)

    return {"status": "ok", "mac": mac, "override": result}


@router.delete("/api/devices/{mac}/override")
async def delete_device_override(mac: str):
    """Clear the manual override for a device."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})

    override = await app_instance.store.overrides.find_by_addr(mac)
    if override and override.get("disposition"):
        host = await app_instance.store.hosts.find_by_addr(mac)
        if host and host.disposition != "self":
            host.disposition = "new"
            await app_instance.store.hosts.upsert(host)

    await app_instance.store.overrides.delete(mac)
    return {"status": "ok", "mac": mac}


@router.get("/api/devices/{mac}/arp-history")
async def api_device_arp_history(mac: str):
    """Get ARP history for a device from sightings."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    history = await _get_arp_history_from_sightings(mac=mac.lower())
    return {"history": history}


@router.get("/api/devices/{mac}/detail")
async def get_device_detail(mac: str):
    """Full device info + evidence breakdown."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    from fastapi import HTTPException

    verdict = await app_instance.store.verdicts.find_by_addr(mac)
    host = await app_instance.store.hosts.find_by_addr(mac)
    if not verdict and not host:
        raise HTTPException(404, "Device not found")

    override = await app_instance.store.overrides.find_by_addr(mac)
    device = _build_device_dict(verdict, host, override)
    device["hostname"] = _sanitize_hostname(device.get("hostname"))
    # Phase A — merge custom-prop / authorization / presence from devices row.
    dev_row = await app_instance.db.get_device(mac)
    _merge_custom_props(device, dev_row)
    evidence = device.get("raw_evidence", {})
    from leetha.evidence.engine import VerdictEngine
    history = await app_instance.store.snapshots.get_latest(mac, 50)
    for change in history:
        change["sources"] = json.loads(change.get("sources") or "[]")
    cursor = await app_instance.store.connection.execute(
        "SELECT interface, MAX(timestamp) AS last_seen, COUNT(*) AS sightings "
        "FROM sightings WHERE hw_addr = ? GROUP BY interface ORDER BY last_seen DESC LIMIT 32",
        (mac,),
    )
    return {
        "interfaces": [dict(row) for row in await cursor.fetchall()],
        "changes": history,
        "explanation": VerdictEngine().explain(verdict) if verdict else {},
        "device": device,
        "evidence": evidence,
    }


@router.get("/api/devices/{mac}/coverage")
async def get_device_coverage(mac: str):
    """Diagnostic: what evidence sources have been observed for this device."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    verdict = await app_instance.store.verdicts.find_by_addr(mac)
    host = await app_instance.store.hosts.find_by_addr(mac)
    if not verdict and not host:
        return JSONResponse(status_code=404, content={"error": "Device not found"})

    override = await app_instance.store.overrides.find_by_addr(mac)
    device = _build_device_dict(verdict, host, override)

    # Get observation source types from sightings
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT source, COUNT(*) as cnt, MAX(timestamp) as last "
            "FROM sightings WHERE hw_addr = ? GROUP BY source ORDER BY cnt DESC",
            (mac,),
        )
        rows = await cursor.fetchall()
        observed_sources = {r[0]: {"count": r[1], "last_seen": r[2]} for r in rows}
    except Exception:
        observed_sources = {}

    # Define all possible sources and what they provide
    ALL_SOURCES = {
        "arp": {"provides": ["MAC-IP binding"], "passive": True, "layer": "L2"},
        "tcp_syn": {"provides": ["OS family (TTL)", "TCP stack fingerprint"], "passive": True, "layer": "L3"},
        "dhcpv4": {"provides": ["Hostname", "Vendor class", "OS fingerprint", "Device type"], "passive": True, "layer": "L3"},
        "dhcpv6": {"provides": ["IPv6 fingerprint", "Enterprise ID", "Vendor class"], "passive": True, "layer": "L3"},
        "mdns": {"provides": ["Device model", "Friendly name", "Services", "Manufacturer"], "passive": True, "layer": "L3 multicast"},
        "ssdp": {"provides": ["Manufacturer", "Model", "Firmware", "Device description"], "passive": True, "layer": "L3 multicast"},
        "dns": {"provides": ["Hostname patterns", "Cloud services used"], "passive": True, "layer": "L3"},
        "tls": {"provides": ["JA3/JA4 fingerprint", "SNI (services used)"], "passive": True, "layer": "L4"},
        "http_useragent": {"provides": ["OS", "Browser", "Device type", "App identification"], "passive": True, "layer": "L7"},
        "netbios": {"provides": ["NetBIOS name", "Workgroup", "OS hints"], "passive": True, "layer": "L3"},
        "icmpv6": {"provides": ["IPv6 RA info", "Router identification"], "passive": True, "layer": "L3"},
        "lldp": {"provides": ["Switch/router model", "Port", "System name", "Capabilities"], "passive": True, "layer": "L2"},
        "cdp": {"provides": ["Cisco device ID", "Platform", "Software version", "VLAN"], "passive": True, "layer": "L2"},
        "snmp": {"provides": ["Community string", "Device version", "Management info"], "passive": True, "layer": "L3"},
        "banner": {"provides": ["Service version", "Protocol identification"], "passive": False, "layer": "L7"},
        "ip_observed": {"provides": ["IP-MAC mapping", "TTL-based OS hint"], "passive": True, "layer": "L3"},
    }

    # Build coverage report
    observed = []
    missing = []
    for source, info in ALL_SOURCES.items():
        entry = {
            "source": source,
            "provides": info["provides"],
            "passive": info["passive"],
            "layer": info["layer"],
        }
        if source in observed_sources:
            entry["status"] = "observed"
            entry["count"] = observed_sources[source]["count"]
            entry["last_seen"] = observed_sources[source]["last_seen"]
            observed.append(entry)
        else:
            entry["status"] = "not_observed"
            entry["count"] = 0
            missing.append(entry)

    # Generate recommendations
    recommendations = []
    missing_names = {m["source"] for m in missing}

    if "mdns" in missing_names:
        recommendations.append({
            "priority": "high",
            "message": "No mDNS data observed. mDNS reveals device model, friendly name, and services.",
            "action": "Ensure capture interface is on the same VLAN as this device, or enable mDNS reflection on your gateway. Alternatively, enable active probing to send mDNS queries.",
        })
    if "ssdp" in missing_names:
        recommendations.append({
            "priority": "high",
            "message": "No SSDP/UPnP data observed. SSDP reveals manufacturer, model, and firmware.",
            "action": "SSDP is multicast — capture must be on the same subnet. Enable SSDP probing for cross-VLAN discovery.",
        })
    if "dhcpv4" in missing_names and "dhcpv6" in missing_names:
        recommendations.append({
            "priority": "medium",
            "message": "No DHCP data observed. DHCP reveals hostname, vendor class, and OS fingerprint.",
            "action": "DHCP broadcasts are VLAN-local. Wait for the device to renew its lease, or capture on the device's VLAN.",
        })
    if "tcp_syn" in missing_names:
        recommendations.append({
            "priority": "medium",
            "message": "No TCP SYN observed. TCP fingerprinting reveals OS family via TTL and window size.",
            "action": "This device may not initiate TCP connections through the capture point. Consider capturing closer to the device.",
        })
    if "tls" in missing_names and "http_useragent" in missing_names:
        recommendations.append({
            "priority": "low",
            "message": "No HTTP/TLS traffic observed. These reveal OS, browser, and cloud services.",
            "action": "This device may not use web services, or traffic is routed through a different path.",
        })
    if "lldp" in missing_names and device.get("device_type") in ("switch", "router", "access_point"):
        recommendations.append({
            "priority": "high",
            "message": "No LLDP data observed for a network device. LLDP reveals exact model and firmware.",
            "action": "Ensure LLDP is enabled on this device. Capture must be on a directly connected port.",
        })

    # Evidence quality score
    raw_ev = device.get("raw_evidence", {})
    evidence_count = len(raw_ev.get("chain", [])) if isinstance(raw_ev, dict) else 0
    source_count = len(observed)
    quality = "excellent" if source_count >= 5 else "good" if source_count >= 3 else "limited" if source_count >= 2 else "minimal"

    return {
        "mac": mac,
        "confidence": device.get("confidence", 0),
        "evidence_count": evidence_count,
        "source_count": source_count,
        "quality": quality,
        "observed": observed,
        "missing": missing,
        "recommendations": recommendations,
    }


@router.get("/api/devices/{mac}/observations")
async def get_device_observations(mac: str, limit: int = 50, offset: int = 0):
    """Paginated observation history."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    try:
        sightings = await app_instance.store.sightings.for_host(mac, limit=limit)
        # Get total count
        conn = app_instance.store.connection
        cursor = await conn.execute(
            "SELECT COUNT(*) FROM sightings WHERE hw_addr = ?", (mac,)
        )
        row = await cursor.fetchone()
        total = row[0] if row else 0
    except Exception:
        sightings = []
        total = 0

    observations = [
        {
            "source_type": s.source,
            "timestamp": s.timestamp.isoformat() if hasattr(s.timestamp, 'isoformat') else str(s.timestamp),
            "raw_data": s.payload,
            "certainty": s.certainty,
        }
        for s in sightings
    ]

    return {
        "observations": observations,
        "total": total,
        "has_more": (offset + limit) < total,
    }


@router.get("/api/devices/{mac}/activity")
async def get_device_activity(mac: str):
    """24-hour packet activity (hourly buckets)."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    try:
        conn = app_instance.store.connection
        cursor = await conn.execute(
            "SELECT strftime('%H', timestamp) as hour, COUNT(*) as cnt "
            "FROM sightings WHERE hw_addr = ? AND timestamp > strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now', '-24 hours') "
            "GROUP BY hour ORDER BY hour",
            (mac,))
        rows = await cursor.fetchall()
        # Build 24-element array indexed by hour (0-23)
        counts = [0] * 24
        for row in rows:
            try:
                h = int(row[0])
                if 0 <= h < 24:
                    counts[h] = row[1]
            except (ValueError, IndexError):
                pass
    except Exception:
        counts = [0] * 24
    return {"hourly_counts": counts}


@router.get("/api/devices/{mac}/timeline")
async def get_device_timeline(mac: str, limit: int = 100):
    """Chronological event timeline for a device."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})

    from leetha.timeline import build_timeline

    verdict = await app_instance.store.verdicts.find_by_addr(mac)
    host = await app_instance.store.hosts.find_by_addr(mac)
    override = await app_instance.store.overrides.find_by_addr(mac) if (verdict or host) else None
    device_dict = _build_device_dict(verdict, host, override) if (verdict or host) else None

    # Get sightings as observations
    try:
        sightings = await app_instance.store.sightings.for_host(mac, limit=200)
    except Exception:
        sightings = []
    observations = [{"timestamp": s.timestamp.isoformat() if hasattr(s.timestamp, 'isoformat') else str(s.timestamp),
                      "source_type": s.source, "raw_data": json.dumps(s.payload) if isinstance(s.payload, dict) else str(s.payload),
                      "confidence": int(s.certainty * 100) if s.certainty <= 1 else int(s.certainty)} for s in sightings]

    # Derive fingerprint history from verdict evidence chain
    fp_history = []
    if verdict and verdict.evidence_chain:
        for ev in verdict.evidence_chain:
            fp_history.append({
                "timestamp": ev.observed_at.isoformat() if hasattr(ev.observed_at, 'isoformat') else str(ev.observed_at),
                "device_type": ev.category,
                "manufacturer": ev.vendor,
                "os_family": ev.platform,
                "hostname": ev.hostname,
                "oui_vendor": ev.vendor if ev.source == "oui" else None,
            })

    # Derive ARP history from sightings
    arp_history = await _get_arp_history_from_sightings(mac=mac)

    # Get findings for this device as alert-compatible dicts
    findings = []
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT rule, severity, message, timestamp FROM findings WHERE hw_addr = ? ORDER BY timestamp DESC LIMIT 50",
            (mac,),
        )
        for row in await cursor.fetchall():
            findings.append({"alert_type": row[0], "severity": row[1], "message": row[2], "timestamp": row[3]})
    except Exception:
        pass

    events = build_timeline(
        mac=mac, device=device_dict, observations=observations,
        fingerprint_history=fp_history, arp_history=arp_history,
        findings=findings, limit=limit,
    )

    return {"events": events, "total": len(events)}


@router.get("/api/devices/{mac}/services")
async def get_device_services(mac: str):
    """Return discovered services for a device from sightings."""
    _validate_mac, _sanitize_hostname, _build_device_dict = _get_helpers()
    app_instance = _get_app()

    mac = _validate_mac(mac)
    if not mac:
        return JSONResponse(status_code=400, content={"error": "Invalid MAC address format"})
    services = []
    try:
        cursor = await app_instance.store.connection.execute(
            "SELECT source, payload, timestamp FROM sightings "
            "WHERE hw_addr = ? AND source IN ('service_banner', 'tls', 'mdns', 'ssdp', 'http_useragent') "
            "ORDER BY timestamp DESC LIMIT 100",
            (mac,),
        )
        rows = await cursor.fetchall()
        seen = set()
        for r in rows:
            payload = json.loads(r[1]) if isinstance(r[1], str) else (r[1] or {})
            key = (r[0], payload.get("service") or payload.get("service_type") or payload.get("sni") or "")
            if key in seen:
                continue
            seen.add(key)
            services.append({
                "protocol": r[0],
                "service": payload.get("service") or payload.get("service_type") or r[0],
                "port": payload.get("port") or payload.get("dst_port"),
                "banner": payload.get("raw_banner") or payload.get("server"),
                "sni": payload.get("sni"),
                "timestamp": r[2],
                "details": payload,
            })
    except Exception:
        pass
    # Also include old probe results if available
    try:
        old_services = await app_instance.db.get_device_services(mac)
        if isinstance(old_services, dict) and old_services.get("services"):
            services.extend(old_services["services"])
        elif isinstance(old_services, list):
            services.extend(old_services)
    except Exception:
        pass
    return {"services": services}
