from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException


@pytest.mark.asyncio
async def test_exposure_failure_is_not_cached_as_zero_findings(monkeypatch):
    import leetha.analysis.attack_surface as analysis
    import leetha.ui.web.app as web

    monkeypatch.setattr(web, "app_instance", SimpleNamespace(config=SimpleNamespace(), db=None))
    monkeypatch.setattr(web, "_attack_surface_cache", None)
    monkeypatch.setattr(web, "_attack_surface_cache_ts", 0)
    report = {"findings": [], "chains": [], "summary": {"total": 0}}
    analyze = AsyncMock(side_effect=[RuntimeError("unavailable"), report])
    monkeypatch.setattr(analysis, "analyze_attack_surface", analyze)
    with pytest.raises(HTTPException) as error:
        await web.api_attack_surface()
    assert error.value.status_code == 503
    assert web._attack_surface_cache is None
    assert await web.api_attack_surface() == report


@pytest.mark.asyncio
async def test_feed_catalog_distinguishes_file_dates_from_sync_metadata(tmp_path, monkeypatch):
    import leetha.config
    from leetha.ui.web.app import api_sync_sources

    monkeypatch.setattr(leetha.config, "get_config", lambda: SimpleNamespace(cache_dir=tmp_path))
    (tmp_path / "ieee_oui.json").write_text('{"entries":{}}')
    feeds = {s["name"]: s for s in (await api_sync_sources())["sources"]}
    assert all(s["publisher"] and s["provenance"] and s["refresh_days"] > 0 for s in feeds.values())
    assert feeds["ieee_oui"]["provenance"] == "Merged dataset"
    assert feeds["ieee_oui"]["freshness"]["date_basis"] == "file"
    assert feeds["iana_enterprise"]["source_type"] == "text"
    assert feeds["iana_enterprise"]["freshness"] is None
    assert feeds["p0f"]["provenance"] == "Unofficial mirror"
