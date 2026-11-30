"""Runtime settings, read from environment variables prefixed with ``TUISKU_``.

The database URL is a secret: it is held as ``SecretStr`` so it never appears in
``repr()``, logs or validation errors.
"""

from __future__ import annotations

import json
import re
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_ALLOWED_SCHEMES = frozenset({"postgresql", "postgres"})
# A plain, unquoted Postgres role name: it is interpolated into GRANT statements.
_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
# An entity key's kind: the part before its first ':' (ADR 0008).
_ENTITY_KIND = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
# HTTP header names (RFC 9110 tokens) and values without control characters.
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}")
_HEADER_VALUE = re.compile(r"[\x20-\x7e]{0,4096}")

# Prometheus/Alertmanager label names.
_LABEL_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
# Labels the Alertmanager notifier sets on every alert (tuisku.worker.alertmanager). Static
# labels may not override them; `source` may only repeat its fixed value.
ALERTMANAGER_OWN_LABELS = frozenset(
    {"alertname", "source", "tuisku_kind", "severity", "notification_uid", "meta"}
)
ALERTMANAGER_SOURCE = "tuisku"
MAX_STATIC_LABELS = 32


def check_alertmanager_url(raw: str) -> None:
    """Raise ValueError unless ``raw`` is a usable Alertmanager base URL: http or https, a host,
    a port in 1-65535 if given, printable ASCII only (no whitespace, control characters or
    non-ASCII), no query or fragment, and credentials only over https. The messages never
    echo the value: it may carry a password."""
    if not raw or any(not ("!" <= c <= "~") for c in raw):
        raise ValueError("must be a printable-ASCII http:// or https:// base URL")
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("must be an http:// or https:// base URL") from None
    if parts.scheme not in ("http", "https") or not host or port == 0:
        raise ValueError("must be an http:// or https:// base URL")
    if parts.query or parts.fragment:
        raise ValueError("must be a base URL without a query or fragment")
    if (parts.username is not None or parts.password is not None) and parts.scheme != "https":
        raise ValueError("may carry credentials only with https://")


_CASES_PRODUCER = re.compile(r"[a-z][a-z0-9-]{0,62}")


def check_cases_url(raw: str) -> None:
    """Raise ValueError unless ``raw`` is a usable case-management or token URL: http or https,
    a host, printable ASCII, no credentials, query or fragment. Plain http is for a private
    network only. The messages never echo the value."""
    if not raw or any(not ("!" <= c <= "~") for c in raw):
        raise ValueError("must be a printable-ASCII http:// or https:// URL")
    try:
        parts = urlsplit(raw)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ValueError("must be an http:// or https:// URL") from None
    if parts.scheme not in ("http", "https") or not host or port == 0:
        raise ValueError("must be an http:// or https:// URL")
    if parts.query or parts.fragment:
        raise ValueError("must be a URL without a query or fragment")
    if parts.username is not None or parts.password is not None:
        raise ValueError("must not carry credentials")


class ConfigError(RuntimeError):
    """A setting required by the requested command is missing or invalid."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="TUISKU_",
        extra="ignore",
        hide_input_in_errors=True,
    )

    # Required by `tuisku api` and `tuisku migrate`; see require_database_url().
    database_url: SecretStr | None = None
    build_revision: str = "unknown"
    pool_min_size: int = Field(default=1, ge=0)
    pool_max_size: int = Field(default=10, ge=1)
    # Upper bound on how long /v1/ready waits for a pooled connection.
    ready_timeout_seconds: float = Field(default=2.0, gt=0)
    # Path to alembic.ini; relative paths resolve against the working directory.
    alembic_config: str = "alembic.ini"
    # How long `tuisku migrate` waits for another migrator's advisory lock.
    migration_lock_timeout_seconds: float = Field(default=300.0, gt=0)
    # Postgres lock_timeout for migration DDL, so a blocked ALTER fails fast
    # instead of queueing every other query on the table behind it.
    migration_ddl_lock_timeout_seconds: float = Field(default=30.0, gt=0)
    # Role the API and worker connect as (ADR 0004). When set, `tuisku migrate` grants it
    # SELECT, INSERT on evidence tables and full DML on working tables. Unset: no grants
    # (single-role development setups).
    app_role: str | None = None
    # Role the worker connects as (ADR 0011). With app_role set, `tuisku migrate` grants it what
    # the worker writes (rule output, firing keys, links, findings, incidents) and the app role
    # loses those writes. Ignored in single-role setups (app_role unset).
    worker_role: str = "tuisku_worker"
    # Availability limits `tuisku migrate` sets on the app role (ADR 0011): a connection limit,
    # and defaults (a session can override them) for statement and idle-in-transaction timeouts.
    app_role_connection_limit: int = Field(default=20, ge=1)
    app_role_statement_timeout_seconds: float = Field(default=30.0, gt=0)
    app_role_idle_in_transaction_seconds: float = Field(default=60.0, gt=0)

    # Ingest limits (ADR 0005), enforced at the HTTP boundary.
    ingest_max_body_bytes: int = Field(default=5 * 1024 * 1024, ge=1)
    ingest_max_lines: int = Field(default=5000, ge=1)
    ingest_max_line_bytes: int = Field(default=256 * 1024, ge=1)
    ingest_max_collector_bytes: int = Field(default=4096, ge=2)
    # Per-source token bucket, in records per second. In-process: each API replica keeps
    # its own buckets, so the effective limit is replicas x rate.
    ingest_rate_per_second: float = Field(default=1000.0, gt=0)
    ingest_rate_burst: float = Field(default=10000.0, ge=1)
    # 429s are counted in process and written at most this often per source (and at shutdown).
    ingest_rate_breach_flush_seconds: float = Field(default=10.0, gt=0)
    # Wall-clock budget for one ingest request. Once spent, the remaining lines are not
    # processed and the answer is 503 with Retry-After (already processed lines are kept).
    ingest_request_budget_seconds: float = Field(default=10.0, gt=0)
    # Worker threads that run adapters, off the event loop.
    ingest_parse_threads: int = Field(default=4, ge=1)
    # Wall-clock deadline for one record's parse. An overrunning parse is abandoned (its thread
    # cannot be killed) and the record is kept with a failed `time_budget` parse attempt.
    ingest_parse_timeout_seconds: float = Field(default=2.0, gt=0)
    # An event_time further than this in the future of received_at is flagged clock_skew
    # and evaluated at received_at (ADR 0004 section 6).
    clock_skew_tolerance_seconds: float = Field(default=300.0, ge=0)

    # Rule packs (ADR 0006). The built-in directory resolves against the working directory, like
    # alembic_config. Extra pack directories are separated by os.pathsep (":" on Linux).
    builtin_packs_dir: str = "packs"
    rule_pack_paths: str = ""
    rule_params_file: str | None = None

    # Worker (ADR 0006). The caps are the ADR's hard limits and can only be lowered.
    worker_batch_size: int = Field(default=100, ge=1, le=10_000)
    worker_lease_seconds: float = Field(default=120.0, gt=0)
    worker_poll_seconds: float = Field(default=1.0, gt=0)
    worker_statement_timeout_seconds: float = Field(default=10.0, gt=0)
    worker_max_open_findings: int = Field(default=1000, ge=1, le=1000)
    worker_max_live_incidents: int = Field(default=100, ge=1, le=100)
    # A counter's first sample counts in full when its start_time is within one export
    # interval of the source's first receipt (ADR 0006 "Metric samples").
    worker_export_interval_seconds: float = Field(default=60.0, gt=0)
    worker_allowed_lateness_seconds: float = Field(default=86400.0, ge=0)
    # Queued rows or undelivered notifications older than this page as tuisku.meta.backlog.
    worker_backlog_seconds: float = Field(default=300.0, gt=0)
    # The worker's health listener answers 503 when its last healthy pass is older than this;
    # the API's advisory view (read role) uses it for the heartbeat table too.
    worker_heartbeat_stale_seconds: float = Field(default=120.0, gt=0)
    # `tuisku worker --health-port` (ADR 0011 "Availability limits"): status only, no auth.
    worker_health_port: int | None = Field(default=None, ge=1, le=65535)
    worker_health_host: str = "0.0.0.0"
    # Optional dead-man's-switch URL, fetched after each healthy pass. May carry a secret.
    worker_deadman_url: SecretStr | None = None

    # Export of finding and incident events (ADR 0012): OTLP/HTTP JSON logs to this full URL
    # (e.g. http://collector:4318/v1/logs). Unset: this worker does not export. Held as a
    # secret; userinfo is refused (send credentials as headers).
    export_otlp_logs_url: SecretStr | None = None
    # What `tuisku migrate` does with the database's enqueue flag (ADR 0012): turn it on, turn it
    # off, or leave it as it is (the default, so a missing setting never turns export off).
    export_enqueue: Literal["on", "off", "unchanged"] = "unchanged"
    # Extra request headers, a JSON object of strings (e.g. an Authorization header). Only
    # with an https:// URL: a secret is never sent in clear text.
    export_otlp_headers_json: SecretStr | None = None
    # HMAC-SHA-256 key for pseudonyms (ADR 0008): required to export. At least 32 characters,
    # 8 of them distinct: a guard against a placeholder or a typo, not a strength check.
    export_pseudonym_key: SecretStr | None = None
    export_batch_size: int = Field(default=100, ge=1, le=10_000)
    export_timeout_seconds: float = Field(default=10.0, gt=0, le=300)
    # Entity keys of these kinds are exported as <kind>:hmac:<hex> (ADR 0008).
    export_pseudonymize_entity_kinds: str = "ip,caller,identity"

    @field_validator("export_otlp_logs_url")
    @classmethod
    def _check_export_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value().strip():
            return None
        parts = urlsplit(value.get_secret_value())
        # Never echo the value.
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("must be an http:// or https:// URL")
        if parts.username is not None or parts.password is not None:
            raise ValueError("must not carry credentials; use TUISKU_EXPORT_OTLP_HEADERS_JSON")
        return value

    @field_validator("export_otlp_headers_json")
    @classmethod
    def _check_export_headers(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value().strip():
            return None
        try:
            headers = json.loads(value.get_secret_value())
        except ValueError:
            raise ValueError("must be a JSON object of strings") from None
        if not isinstance(headers, dict) or not all(
            isinstance(k, str)
            and _HEADER_NAME.fullmatch(k)
            and isinstance(v, str)
            and _HEADER_VALUE.fullmatch(v)
            for k, v in headers.items()
        ):
            raise ValueError("must be a JSON object of header names to printable strings")
        return value

    @field_validator("export_pseudonym_key")
    @classmethod
    def _check_pseudonym_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value():
            return None
        key = value.get_secret_value()
        if len(key) < 32 or len(set(key)) < 8:
            raise ValueError("must be at least 32 characters, at least 8 of them distinct")
        return value

    @field_validator("export_pseudonymize_entity_kinds")
    @classmethod
    def _check_pseudonymize_kinds(cls, value: str) -> str:
        kinds = [k.strip() for k in value.split(",") if k.strip()]
        if not all(_ENTITY_KIND.fullmatch(k) for k in kinds):
            raise ValueError("must be comma-separated entity key kinds ([a-z0-9-]+)")
        return ",".join(kinds)

    @model_validator(mode="after")
    def _check_export_headers_need_https(self) -> Self:
        if self.export_otlp_headers_json is not None and self.export_otlp_logs_url is not None:
            if urlsplit(self.export_otlp_logs_url.get_secret_value()).scheme != "https":
                raise ValueError("TUISKU_EXPORT_OTLP_HEADERS_JSON needs an https:// export URL")
        return self

    @property
    def export_pseudonymized_kinds(self) -> frozenset[str]:
        return frozenset(k for k in self.export_pseudonymize_entity_kinds.split(",") if k)

    @property
    def export_headers(self) -> dict[str, str]:
        if self.export_otlp_headers_json is None:
            return {}
        return json.loads(self.export_otlp_headers_json.get_secret_value())

    # Notifications (ADR 0007 "Notifications"). The structured log is always written. With an
    # Alertmanager base URL (http or https, may carry user:password), the worker also POSTs each
    # notification to <url>/api/v2/alerts. The URL is a secret: it is never logged.
    notify_alertmanager_url: SecretStr | None = None
    # Extra static labels, a JSON object of strings, e.g. {"team": "security"}.
    notify_alertmanager_labels_json: Annotated[dict[str, str], NoDecode] = Field(
        default_factory=dict
    )
    # Off: no entity keys in alerts, whose receiver may be an external service.
    notify_alertmanager_include_entities: bool = False
    # Total time one POST may take, connection included; a timeout is a failed delivery,
    # retried with backoff.
    notify_alertmanager_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    # Wall-clock budget of one notification drain: once spent, the drain stops and the rest
    # stay due for the next pass, so a slow channel delays evaluation by about this much at most
    # (plus one delivery's timeout).
    notify_drain_budget_seconds: float = Field(default=10.0, gt=0, le=600)

    # Case management (ADR 0015): incidents open cases in a case-management (ticketing) system,
    # get notes as they move, and close on resolve. TUISKU_CASES_URL is the system's case
    # collection URL (e.g. https://desk.example/v1/system/cases); unset, this worker opens no
    # cases. Held as a secret; userinfo, a query and a fragment are refused.
    cases_url: SecretStr | None = None
    # OAuth 2.0 client credentials for the case-management system. The secret is read from
    # the file on every token fetch, so a rotated secret needs no restart.
    cases_token_url: SecretStr | None = None
    cases_client_id: str | None = None
    cases_client_secret_file: str | None = None
    # The producer name the case-management system registered for Tuisku.
    cases_producer: str = "tuisku"
    # Incidents of at least this OCSF severity_id open a case (4 = high).
    cases_min_severity: int = Field(default=4, ge=0, le=6)
    # Off: no entity keys in cases. On, they are sent as context marked untrusted telemetry.
    cases_include_entities: bool = False
    cases_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    # What `tuisku migrate` does with the database's case enqueue flag (ADR 0015): on, off, or
    # leave it as it is (the default).
    cases_enqueue: Literal["on", "off", "unchanged"] = "unchanged"

    @field_validator("database_url")
    @classmethod
    def _check_scheme(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value()
        scheme = urlsplit(raw).scheme
        if scheme not in _ALLOWED_SCHEMES:
            # Never echo the value: it may carry a password.
            raise ValueError("must be a postgresql:// URL")
        return value

    @field_validator("worker_role")
    @classmethod
    def _check_worker_role(cls, value: str) -> str:
        if not _ROLE_NAME.fullmatch(value):
            raise ValueError("must be a lowercase Postgres role name ([a-z_][a-z0-9_]*)")
        return value

    @field_validator("app_role")
    @classmethod
    def _check_app_role(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if not _ROLE_NAME.fullmatch(value):
            raise ValueError("must be a lowercase Postgres role name ([a-z_][a-z0-9_]*)")
        return value

    @field_validator("notify_alertmanager_url")
    @classmethod
    def _check_alertmanager_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or value.get_secret_value() == "":
            return None
        check_alertmanager_url(value.get_secret_value())
        return value

    @field_validator("notify_alertmanager_labels_json", mode="before")
    @classmethod
    def _parse_alertmanager_labels(cls, value: Any) -> Any:
        if isinstance(value, str):
            try:
                return json.loads(value) if value.strip() else {}
            except ValueError:
                raise ValueError("must be a JSON object of strings") from None
        return value

    @field_validator("notify_alertmanager_labels_json")
    @classmethod
    def _check_alertmanager_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_STATIC_LABELS:
            raise ValueError(f"at most {MAX_STATIC_LABELS} labels")
        for name, label in value.items():
            if not _LABEL_NAME.fullmatch(name) or name.startswith("__"):
                raise ValueError(
                    f"label name {name!r} must match [A-Za-z_][A-Za-z0-9_]* without a leading __"
                )
            if not label.strip() or len(label) > 1024:
                raise ValueError(f"label {name!r} must be a non-blank string of 1024 chars max")
            if name == "source" and label != ALERTMANAGER_SOURCE:
                raise ValueError(f"label 'source' is always {ALERTMANAGER_SOURCE!r}")
            if name in ALERTMANAGER_OWN_LABELS - {"source"}:
                raise ValueError(f"label {name!r} is set by Tuisku and cannot be overridden")
        return value

    @field_validator("cases_url", "cases_token_url")
    @classmethod
    def _check_cases_url(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None or not value.get_secret_value().strip():
            return None
        check_cases_url(value.get_secret_value())
        return value

    @field_validator("cases_producer")
    @classmethod
    def _check_cases_producer(cls, value: str) -> str:
        if not _CASES_PRODUCER.fullmatch(value):
            raise ValueError("must match [a-z][a-z0-9-]{0,62}")
        return value

    @field_validator("cases_client_id", "cases_client_secret_file")
    @classmethod
    def _blank_is_unset(cls, value: str | None) -> str | None:
        return value if value and value.strip() else None

    @model_validator(mode="after")
    def _check_cases_credentials(self) -> Self:
        if self.cases_url is not None and None in (
            self.cases_token_url,
            self.cases_client_id,
            self.cases_client_secret_file,
        ):
            raise ValueError(
                "TUISKU_CASES_URL needs TUISKU_CASES_TOKEN_URL, TUISKU_CASES_CLIENT_ID and "
                "TUISKU_CASES_CLIENT_SECRET_FILE"
            )
        return self

    @model_validator(mode="after")
    def _check_pool_bounds(self) -> Self:
        if self.pool_min_size > self.pool_max_size:
            raise ValueError("pool_min_size must not exceed pool_max_size")
        return self

    def require_database_url(self) -> str:
        """Return the database URL, or raise ConfigError when it is not configured."""
        if self.database_url is None:
            raise ConfigError("TUISKU_DATABASE_URL is required")
        return self.database_url.get_secret_value()
