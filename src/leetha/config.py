from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import os
def _real_home() -> Path:
    """Return the invoking user's home directory, even under sudo."""
    from leetha.platform import get_home_dir
    return get_home_dir()

from leetha.capture.interfaces import InterfaceConfig


@dataclass
class LeethaConfig:
    """Application configuration."""

    # Data directories — everything lives under ~/.leetha by default
    data_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("LEETHA_DATA_DIR", _real_home() / ".leetha")
    ))
    cache_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("LEETHA_CACHE_DIR", _real_home() / ".leetha" / "cache")
    ))

    # Database
    db_path: Path = field(init=False)

    # Network — multi-interface
    interfaces: list[InterfaceConfig] = field(default_factory=list)
    bpf_filter: str = ""

    # Performance
    worker_count: int = 1
    adaptive_workers: bool = False
    capture_queue_size: int = 8192
    capture_queue_mb: int = 64
    retention_enabled: bool = False
    retention_days: int = 7
    summary_days: int = 90
    evidence_ttl_hours: int = 168
    database_limit_mb: int = 0
    min_disk_free_mb: int = 512
    db_batch_size: int = 50
    db_flush_interval: float = 0.1

    # Web UI
    web_host: str = "0.0.0.0"
    web_port: int = 443
    web_tls: bool = True
    web_tls_cert: str = ""
    web_tls_key: str = ""

    # Sync
    sync_interval_days: int = 7

    # Unix socket
    socket_path: str | None = None  # e.g. /tmp/leetha.sock

    # Active probing
    probe_enabled: bool = False
    probe_max_concurrent: int = 10
    probe_cooldown_seconds: int = 3600

    # Notifications
    notification_urls: list[str] = field(default_factory=list)
    notification_min_severity: str = "warning"

    # Automatic baseline — learning-window policy.
    # The window closes on discovery saturation rather than a timer, so the
    # same settings serve a one-hour assessment run and a multi-week deployment.
    baseline_learning_mode: str = "automatic"  # automatic | always_learning | manual
    baseline_quiet_period_minutes: int = 30
    baseline_max_window_days: int = 7

    @property
    def interface(self) -> str | None:
        """Deprecated: returns first interface name for backward compat."""
        return self.interfaces[0].name if self.interfaces else None

    def __post_init__(self):
        self.db_path = self.data_dir / "leetha.db"
        # Migrate from legacy paths if new location is empty
        self._migrate_legacy_paths()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        # When running under sudo, fix ownership so the real user
        # owns these directories and the DB file.
        from leetha.platform import fix_ownership
        fix_ownership(self.data_dir)
        fix_ownership(self.cache_dir)

    def _migrate_legacy_paths(self) -> None:
        """Move data from pre-consolidation paths into ~/.leetha."""
        import shutil
        home = _real_home()
        old_data = home / ".local" / "share" / "leetha"
        old_cache = home / ".cache" / "leetha"

        # Only migrate if user hasn't overridden paths via env vars
        if os.environ.get("LEETHA_DATA_DIR") or os.environ.get("LEETHA_CACHE_DIR"):
            return

        # Migrate data files (DB, settings, patterns, etc.)
        # A migrated installation normally has no leetha.db. Do not pull a
        # stale database or credentials back into its active data directory.
        if old_data.is_dir() and not self.db_path.exists() and not (self.data_dir / "postgres.dsn").exists():
            self.data_dir.mkdir(parents=True, exist_ok=True)
            for item in old_data.iterdir():
                dest = self.data_dir / item.name
                if not dest.exists():
                    shutil.move(str(item), str(dest))
            # Clean up empty old directory
            try:
                old_data.rmdir()
            except OSError:
                pass  # Not empty — some files may remain

        # Migrate cache (fingerprint databases)
        if old_cache.is_dir() and not self.cache_dir.exists():
            shutil.move(str(old_cache), str(self.cache_dir))


# Global config instance
_config: LeethaConfig | None = None


def get_config() -> LeethaConfig:
    global _config
    if _config is None:
        _config = load_config()
    return _config


def set_config(config: LeethaConfig) -> None:
    global _config
    _config = config


_SETTINGS_FILE = "settings.json"

_PERSISTABLE_FIELDS = [
    "web_host", "web_port", "web_tls", "web_tls_cert", "web_tls_key",
    "adaptive_workers", "capture_queue_size", "capture_queue_mb",
    "worker_count", "retention_enabled", "retention_days", "summary_days", "evidence_ttl_hours",
    "database_limit_mb", "min_disk_free_mb",
    "db_batch_size", "db_flush_interval", "sync_interval_days",
    "bpf_filter", "probe_enabled", "probe_max_concurrent",
    "probe_cooldown_seconds",
    "notification_urls", "notification_min_severity",
    "baseline_learning_mode", "baseline_quiet_period_minutes",
    "baseline_max_window_days",
]


CAPTURE_LIMITS = {
    "capture_queue_size": (256, 65536), "capture_queue_mb": (4, 512),
    "worker_count": (1, 16), "db_batch_size": (1, 256),
    "db_flush_interval": (0.01, 30), "retention_days": (1, 3650),
    "summary_days": (1, 3650), "evidence_ttl_hours": (1, 87600),
    "database_limit_mb": (0, 10000000), "min_disk_free_mb": (0, 1000000),
}


def validate_capture_settings(data):
    if not isinstance(data, dict):
        raise ValueError("Settings must be an object")
    for name in ("retention_enabled", "adaptive_workers"):
        if name in data and type(data[name]) is not bool:
            raise ValueError(f"{name} must be a boolean")
    for name, (low, high) in CAPTURE_LIMITS.items():
        if name not in data:
            continue
        value = data[name]
        kind = (int, float) if name == "db_flush_interval" else (int,)
        if type(value) not in kind or not low <= value <= high:
            raise ValueError(f"{name} must be between {low} and {high}")


def save_config(config: LeethaConfig) -> None:
    """Persist user-configurable settings to settings.json in data_dir.

    Ownership is restored because this runs at runtime, not startup: saving a
    setting from the dashboard during a ``sudo leetha`` session would otherwise
    leave settings.json root-owned, and every later unprivileged run would fail
    to save. LeethaApp's recursive fix only covers files present at startup.
    """
    import json
    data = {k: getattr(config, k) for k in _PERSISTABLE_FIELDS}
    settings_path = config.data_dir / _SETTINGS_FILE
    settings_path.write_text(json.dumps(data, indent=2))

    from leetha.platform import fix_ownership
    fix_ownership(settings_path)


def load_config(
    data_dir: Path | None = None,
    cache_dir: Path | None = None,
) -> LeethaConfig:
    """Load config, overlaying any saved settings.json values."""
    import json
    kwargs = {}
    if data_dir:
        kwargs["data_dir"] = data_dir
    if cache_dir:
        kwargs["cache_dir"] = cache_dir
    config = LeethaConfig(**kwargs)
    settings_path = config.data_dir / _SETTINGS_FILE
    if settings_path.exists():
        import logging
        try:
            saved = json.loads(settings_path.read_text())
            if not isinstance(saved, dict):
                raise ValueError("Expected a settings object")
        except (OSError, ValueError) as exc:
            logging.getLogger(__name__).warning("Cannot read settings, using defaults: %s", exc)
            return config
        for key, value in saved.items():
            if key in _PERSISTABLE_FIELDS and hasattr(config, key):
                try:
                    validate_capture_settings({key: value})
                except ValueError as exc:
                    logging.getLogger(__name__).warning("Using default for %s", exc)
                    continue
                setattr(config, key, float(value) if key == "db_flush_interval" else value)
    return config
