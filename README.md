# Tuisku

Tuisku is an open-source intrusion-detection and agentic blue-team framework.
Deterministic sensors detect suspicious activity and preserve the evidence;
agents then investigate that evidence through controlled, audited tools, without
ever rewriting what the sensors observed. Released under the MIT license.

## Development quickstart

Requires [uv](https://docs.astral.sh/uv/) and Docker (or any Postgres 16).

```sh
docker compose up -d                       # dev-only Postgres on 127.0.0.1:55432
uv sync
export TUISKU_DATABASE_URL=postgresql://tuisku:tuisku-dev@127.0.0.1:55432/tuisku
uv run tuisku migrate                      # apply migrations (never done on API boot)
uv run tuisku api --port 8080              # GET /v1/health, GET /v1/ready

# tests create and drop their own database using this URL
TUISKU_TEST_DATABASE_URL=$TUISKU_DATABASE_URL uv run pytest -q -ra
```

See [AGENTS.md](AGENTS.md) for repository rules and `docs/adr/` for architecture
decisions.

## Sources, tokens and ingest

```sh
uv run tuisku source add edge-suricata --adapter suricata   # prints a tsk_src_ token once
# Declarative, for deploy Jobs: create if absent, register the token held in $EDGE_TOKEN
uv run tuisku source ensure edge-suricata --adapter suricata --token-env EDGE_TOKEN
uv run tuisku source token add edge-suricata --label rotation-2027
uv run tuisku source token list edge-suricata              # uids and dates, never secrets
uv run tuisku source token revoke edge-suricata <token-uid>
uv run tuisku source disable edge-suricata
uv run tuisku operator-token add --name oncall --role read  # prints a tsk_op_ token once
uv run tuisku operator-token list                          # uids, names, roles, never secrets
uv run tuisku operator-token revoke <token-uid>
# Out of band, connected as the database owner only (ADR 0005):
uv run tuisku approver add --person "A. Person"
uv run tuisku approver revoke <token-uid>
uv run tuisku operator-token add --name lead --role triage --person "A. Person"
```

Tokens are revoked, never deleted, so past actors stay resolvable; the API role has no `DELETE`
or `UPDATE` on `operator_tokens`. It revokes by inserting into the append-only
`operator_token_revocations`, which an owner trigger applies, so a revocation cannot be undone.
Revoking an approve token or a person-bound token, like issuing one, needs
the database owner.

Approve tokens and person-bound operator tokens can be issued only by the database owner; a
trigger refuses them for any other role, so the app role the API uses can never create them.

Only the SHA-256 of a token is stored; copy it when it is printed. Adapter options are
`--option key=value` (string) or `--option-json key=<json>`.

`tuisku source ensure NAME --adapter ADAPTER [--option ...] [--option-json ...] --token-env VAR
[--token-label LABEL]` lets a deployment generate a source's token itself (`tsk_src_` followed
by 43 URL-safe base64 characters, e.g. `"tsk_src_" + secrets.token_urlsafe(32)`) and keep it in
its own secret store. It is idempotent and safe to run on every deploy: it creates the source if
it is absent and registers the token in `VAR` if its SHA-256 is not registered yet, never prints
the token, and exits 0 when there is nothing to do. It never changes what exists: a source with
another adapter or other options (compared as JSON), a disabled source, and a token that is
revoked, expired or registered to another source are errors (exit 1), and a missing or malformed
token is a usage error (exit 2). Like `source add`, it needs `SELECT, INSERT` on `sources` and
`source_tokens`, which the app role has; it does not need the database owner.

Shippers post NDJSON envelopes (`{"raw": "<line>", "collector": {...}}`) to
`POST /v1/sources/{source}/records`, OTLP/HTTP JSON logs to
`POST /v1/sources/{source}/otlp/v1/logs`, or OTLP/HTTP JSON metrics to
`POST /v1/sources/{source}/otlp/v1/metrics`, with `Authorization: Bearer tsk_src_...`, plain or
`Content-Encoding: gzip`. Limits (ADR 0005) are settings: `TUISKU_INGEST_MAX_BODY_BYTES`
(5 MiB, on the wire and after decompression), `TUISKU_INGEST_MAX_LINES` (5000),
`TUISKU_INGEST_MAX_LINE_BYTES` (256 KiB), `TUISKU_INGEST_MAX_COLLECTOR_BYTES` (4 KiB). Only a
malformed envelope is `rejected`: an over-long record is stored truncated, flagged, unparsed
(`parse: skipped`), and an oversized `collector` is replaced by a marker. Every breach raises
one `tuisku.meta.*` detection per source, kind, subject (the limit) and 5-minute bucket;
repeats are counted in `meta_counters`. Buckets are slices of the database clock, and the
database accepts the API's meta-detections only for its own ingest kinds and the current bucket,
so a bucket cannot be claimed in advance.

On the OTLP logs endpoint each `logRecord` is one record, handled as one NDJSON line: its raw
record is `body.stringValue`, byte for byte, parsed by the source's adapter, and the line limits
apply per record (`TUISKU_INGEST_MAX_LINES` counts log records). A body of any other kind (say,
a `kvlistValue` made by a collector-side JSON parser) is `rejected` as `body_not_string`: ship
raw lines and let Tuisku parse them. The record's `collector` keeps the resource attributes and
the record's own attributes apart, `{"resource": {...}, "attributes": {...}}`, under their
OpenTelemetry names (`k8s.node.name`, `log.file.path`, ...), plus `observed_time_unix_nano` and
`time_unix_nano` when set, so an attribute derived from log content cannot pose as the
resource. Like any `collector` it is receipt metadata that no adapter reads, and the 4 KiB cap
applies. Bad metadata never costs the record: malformed attributes, or attributes nested deeper
than 32 values or with more than 4,092 keys, replace the collector with a
`tuisku_collector_dropped` marker and raise a meta-detection, and the record is stored and
parsed. A body that is not an OTLP/JSON logs request is 400. The answer is an
`ExportLogsServiceResponse` (`partialSuccess.rejectedLogRecords` counts rejected records) plus a
`tuisku` summary of counts and at most 100 rejected record numbers, small whatever the batch
size, because an OTLP exporter reads at most 64 KiB of it. For the OpenTelemetry Collector, a
`filelog` receiver and an `otlphttp` exporter with `encoding: json`, `logs_endpoint` set to the
URL above and `headers: {Authorization: "Bearer ${env:TOKEN}"}` is enough. Keep its batches
(`sending_queue` batch or `batch` processor `send_batch_max_size`) at or below
`TUISKU_INGEST_MAX_LINES` records and under the body limit, because the Collector does not retry
a 413, and keep its sending queue and retries on: 429 and 503 are retried after `Retry-After`.

Adapters run in a bounded pool of worker threads (`TUISKU_INGEST_PARSE_THREADS`). A request that
runs past `TUISKU_INGEST_REQUEST_BUDGET_SECONDS` (10 s) stops before its next line, commits
what it processed and answers 503 with `Retry-After`, marking the rest `not_processed`; the
shipper retries the batch, and the processed lines come back as duplicates. Each record's parse
also has its own deadline (`TUISKU_INGEST_PARSE_TIMEOUT_SECONDS`, 2 s). A parse that overruns
it is abandoned, because a Python thread cannot be killed: its thread runs on, but its slot is
released. The record stays accepted with a failed `time_budget` parse attempt and a
`parse_time` limit breach.

The per-source rate limit (`TUISKU_INGEST_RATE_PER_SECOND`, `TUISKU_INGEST_RATE_BURST`) is a
token bucket held **in each API replica's memory**: with N replicas a source can send up to
N times the configured rate. An exhausted bucket answers 429 with `Retry-After`. Refusals are
counted in process. The first refusal per source is recorded at once; the rest are written at
most every `TUISKU_INGEST_RATE_BREACH_FLUSH_SECONDS` (10 s) and at shutdown, never once per
refused request. Requests refused whole for a body over the limit (413), too many lines or
records (413) or a body that is not OTLP/JSON logs (400) are counted the same way, per source
and limit. The OTLP logs endpoint also refuses a source whose bucket is empty before it decodes
the body.

Operator tokens with the `read` role (or `triage`/`admin`) can read evidence:
`GET /v1/observations`, `GET /v1/detections` (filters `kind`, `source`, `entity_key`, `since`,
`until`; newest first, `limit` up to 500, next page with `before=<next_before>`; only rows of
each raw record's newest successful parse attempt unless `all_attempts=true`) and
`GET /v1/raw/{uid}` (metadata and the body as base64).

### Egress gateway sources (`egress-guard`)

The built-in `egress-guard` adapter and pack read an agent egress safety proxy: an outbound fetch
gateway that agents call to fetch URLs, and that refuses unsafe outbound requests (URLs carrying
personal or secret data) and unsafe destinations. The adapter reads refusal log lines and OTLP
JSON metrics; the line format and the messages it recognises are in
`src/tuisku/adapters/egress_guard.py`. The defaults are neutral placeholders
(`egress_guard.api`, `egress_guard.mcp`, `egress_guard.destination.refused`, ...): set the
adapter options to your gateway's logger and metric namespaces, and the pack params to its
counter names and its agent callers, in your own configuration repository:

```sh
# Adapter options: refusals are read from <logger_prefix>.api and <logger_prefix>.mcp, and the
# label values of <metric_prefix>.outbound.refused (and the other security counters) are checked.
uv run tuisku source ensure edge-gateway --adapter egress-guard \
  --option logger_prefix=acme_gw --option metric_prefix=acme.gateway --token-env GATEWAY_TOKEN
```

```yaml
# TUISKU_RULE_PARAMS_FILE: the pack matches the same counter names.
egress-guard:
  restricted_callers: [acme-agent]
  destination_refused_metric: acme.gateway.destination.refused
  content_signals_metric: acme.gateway.content.signals
```

The two must agree: the params are `<metric_prefix>.destination.refused` and
`<metric_prefix>.content.signals`, for the same `metric_prefix` as the source. Nothing checks
this, because options belong to a source and params to the pack, and a mismatch is silent:

- If the params name counters the gateway does not send, its samples are still stored as
  `metric.sample` (names verbatim), but the destination-refused trend and content-signals rules
  never select them and never fire.
- If `metric_prefix` is not the gateway's namespace, the samples are stored and the rules match
  whatever the params name, but the label values of the security counters are not checked, so a
  forged sample is not flagged `unknown_label_value`.

Likewise, a `logger_prefix` that is not the gateway's logger namespace turns every refusal into a
generic `egress-guard.log` line, and the refusal rules never fire.

`tuisku source add` and `tuisku source ensure` ask the adapter to check the options, so an
unknown option key (a misspelt `metric_prefx`) or a prefix that is not a dotted name is refused
when the source is registered, and nothing is stored. A source whose options reached the database
some other way and fail that check fails every record (each raw record keeps a failed parse
attempt) instead of turning refusals into generic log lines.

## Rules, findings and incidents

`tuisku worker` evaluates every new observation and detection against the rule packs (ADR 0006)
and folds firings into findings and incidents (ADR 0007). Run it as its own process, connected
as the worker role (ADR 0011); `--once` drains the queue and exits, `--check-packs` only
validates the packs.

```sh
uv run tuisku worker --check-packs          # load and validate packs/ plus configured paths
uv run tuisku worker                        # poll the evaluation queue
```

Packs are directories with a `pack.yaml` and `rules/*.yaml` (see `packs/` and ADR 0006). The
built-in packs (`egress-guard`, `sensors-default`, `tuisku-meta`) ship generic defaults only, and only
they may declare `authorship: tuisku`. A deployment mounts
its own packs and params from its configuration repository:
`TUISKU_RULE_PACK_PATHS=/etc/tuisku/packs` (separated by `:`) and
`TUISKU_RULE_PARAMS_FILE=/etc/tuisku/params.yaml`, which maps pack ids to param overrides, e.g.
`egress-guard: {restricted_callers: [example-agent, example-agent-2]}`. Every pack's SHA-256 is recorded in
`pack_loads` and in each detection's explanation. Each rule ships positive and negative fixtures
in its pack's `fixtures/`, run through the real adapters by `tests/test_packs.py`.

Notifications go to an append-only outbox and are delivered after each evaluation commits;
each delivery or notifier failure appends to the append-only `notification_deliveries` log, so
one failing notification never blocks the others and none can be deleted unnoticed. A failed
delivery is retried after an exponential backoff from its last failure (5 s doubling, capped
at 5 minutes) and never dropped; after 10 failures a `tuisku.meta.notification_undeliverable`
meta-detection pages through `tuisku-meta` (route it to another channel). Every notification
is written as one JSON line to the `tuisku.notify` logger; which receivers page whom is a
deployment decision. A rule that fails 5 times on a row is dead-lettered and
pages (`evaluation_dead_lettered`), and `tuisku-meta` turns the resulting
`tuisku.meta.evaluation_failed` meta-detections into a finding that pages on every occurrence.

Operator tokens with `read` list `GET /v1/findings` and `GET /v1/incidents` (filters `status`,
`entity_key`, `rule_id` for findings; `before`/`limit` paging) and read
`GET /v1/incidents/{uid}` (timeline, findings, evidence summary). Tokens with `triage` post
`POST /v1/incidents/{uid}/status` (`{"status": "closed", "disposition": "false_positive"}`;
closing or resolving resolves the incident's open findings, so detection re-arms) and
`POST /v1/findings/{uid}/status` (`acknowledged`, `resolved`, `open`, or `suppressed` with
`suppressed_until` within 30 days and a `reason`). Every change is an event attributed to
`operator:<token uid>`.

Worker settings: `TUISKU_WORKER_BATCH_SIZE`, `TUISKU_WORKER_LEASE_SECONDS` (120),
`TUISKU_WORKER_POLL_SECONDS`, `TUISKU_WORKER_STATEMENT_TIMEOUT_SECONDS` (10),
`TUISKU_WORKER_MAX_OPEN_FINDINGS` (1000) and `TUISKU_WORKER_MAX_LIVE_INCIDENTS` (100), which
can only be lowered, `TUISKU_WORKER_EXPORT_INTERVAL_SECONDS` (60) and
`TUISKU_WORKER_ALLOWED_LATENESS_SECONDS` (86400). A queued row or undelivered notification older
than `TUISKU_WORKER_BACKLOG_SECONDS` (300) raises a `tuisku.meta.backlog` that pages at once.

### Notifications to Alertmanager

Set `TUISKU_NOTIFY_ALERTMANAGER_URL` to an Alertmanager base URL (`http://alertmanager:9093`)
and the worker also POSTs each notification, as one alert per request, to
`<url>/api/v2/alerts`, still logging it. Credentials in the URL (`https://user:password@...`,
sent as basic auth) are accepted only with https. The URL must be printable ASCII; it is a
secret and is never logged. Environment proxies (`HTTP_PROXY` and the like) are not used.
Unset (the default), only the log is written.

- **Labels:** `alertname="TuiskuNotification"`, `source="tuisku"`, `tuisku_kind` (e.g.
  `finding_opened`, `incident_escalated`, `tuisku_backlog`), `severity`, `notification_uid`,
  `meta` (`"true"` for pages about Tuisku itself), plus the static labels in
  `TUISKU_NOTIFY_ALERTMANAGER_LABELS_JSON` (a JSON object of strings, e.g.
  `{"team":"security"}`; checked at startup: names may not start with `__`, values may not be
  blank, and it cannot override these labels).
- **`severity`** is the OCSF `severity_id` caption, lowercased: 0 `unknown`, 1 `informational`,
  2 `low`, 3 `medium`, 4 `high`, 5 `critical`, 6 `fatal`, 99 `other`.
- **Annotations:** `summary` is the rule or meta-detection title; `description` lists ids only
  (`kind`, `notification_uid`, `severity_id`, `finding_uid`, `incident_uid`, `detection_uid`,
  `rule`, ...), with no links. `startsAt` is when the notification was created; `endsAt` and
  `generatorURL` are not sent, so Alertmanager resolves the alert after its `resolve_timeout`.
- **No entity keys or telemetry values** are sent, because the receiver may be an outside
  service. `TUISKU_NOTIFY_ALERTMANAGER_INCLUDE_ENTITIES=true` adds them as an `entity_keys`
  annotation (never as labels): a JSON array of at most 32 keys, each cut to 256 characters
  with control characters removed. The keys come from telemetry, so receiver templates must
  treat them as untrusted text (escape them; never render them as links or markup).
- **Delivery:** a 2xx is delivered; anything else, or a timeout
  (`TUISKU_NOTIFY_ALERTMANAGER_TIMEOUT_SECONDS`, default 5, the total for one request), is a
  failed delivery with the usual backoff and `notification_undeliverable` page. Redirects are
  not followed. Only 400 and 422 refuse a single alert. A timeout, a connection error, a 3xx,
  401, 403, 404, 405, 408, 413, 429 or a 5xx means Alertmanager is down for every alert: the
  pass stops there and the other due notifications wait for the next pass, so an outage costs
  one timeout per pass. A drain also starts no new delivery once
  `TUISKU_NOTIFY_DRAIN_BUDGET_SECONDS` (default 10) are spent. The drain holds up evaluation
  while it runs, so these bound that delay to about the budget plus one timeout. The call
  runs off the event loop. If Alertmanager is the only route
  for pages, the `notification_undeliverable` page goes the same way: watch the worker's health
  listener or dead-man's switch from outside, since both report unhealthy once undelivered
  notifications pass `TUISKU_WORKER_BACKLOG_SECONDS`.

## Export to an append-only sink

`tuisku worker` can export every finding and incident event (ADR 0012) at least once to an
append-only store, over OTLP/HTTP JSON logs, typically through an OpenTelemetry Collector:

- `TUISKU_EXPORT_ENQUEUE` (`unchanged`), for `tuisku migrate`: `on` makes the database enqueue
  every event for export, `off` stops it, and `unchanged` leaves it as it is, so a migrate run
  without the setting never turns export off. Export is off until a run with `on`.
- `TUISKU_EXPORT_OTLP_LOGS_URL`, for `tuisku worker`: the full URL, e.g.
  `http://collector:4318/v1/logs`, without credentials. Unset, the worker does not export.
- `TUISKU_EXPORT_PSEUDONYM_KEY`: required with the URL; the HMAC-SHA-256 key for pseudonyms
  (ADR 0008), generated randomly (e.g. `openssl rand -hex 32`). At least 32 characters, 8 of
  them distinct, which guards against placeholders, not weak keys. Keep it away from the sink.
- `TUISKU_EXPORT_PSEUDONYMIZE_ENTITY_KINDS` (`ip,caller,identity`): entity keys of these kinds
  are exported as `<kind>:hmac:<hex>`. Add `host`, `k8s` and the like if the estate's names
  identify people.
- `TUISKU_EXPORT_OTLP_HEADERS_JSON`: optional extra request headers, a JSON object of strings
  (e.g. `{"Authorization": "Bearer ..."}`), held as a secret; only with an `https://` URL.
- `TUISKU_EXPORT_BATCH_SIZE` (100): records per request.
- `TUISKU_EXPORT_TIMEOUT_SECONDS` (10): the bound on one request.

Each event is one log record (`service.name=tuisku`, `service.version` the build revision,
attributes `tuisku.stream` and `tuisku.record_uid`) whose body is a compact JSON
`tuisku.export.v1` record: the event and the finding or incident as the event's transaction
committed it. A triage reason or any other typed text is exported only as an HMAC and a length.
The exporter runs beside evaluation on its own connection. A non-2xx or a timeout leaves the
events queued and retries with backoff (5 s doubling to 5 minutes, per process); a 400 or 413
halves the batch, and a record the sink refuses twice on its own, each time right after it
accepted another record, is replaced by a stub; a sink that refuses everything keeps the queue
and backs off. An event still queued after
`TUISKU_WORKER_BACKLOG_SECONDS` raises a `tuisku.meta.backlog` (subject `export`). Records the
sink refuses for good, and a worker that exports while the database does not enqueue, raise a
`tuisku.meta.export_failed`; both page. Consumers deduplicate on `record_uid`. Before rolling
back to an image without export, run `TUISKU_EXPORT_ENQUEUE=off tuisku migrate` (ADR 0012,
"Rollback").

## Cases in a case-management system

`tuisku worker` can open a case for each incident in a case-management (ticketing) system,
add notes as the incident moves, and close the case when the incident is resolved or closed
(ADR 0015). The system's API is the one ADR 0015 describes: open a case by an `external_ref`,
look one up by it, add a note, close it, all with an `Idempotency-Key`.

- `TUISKU_CASES_ENQUEUE` (`unchanged`), for `tuisku migrate`: `on` makes the database enqueue
  incident events for case management, `off` stops it, `unchanged` leaves it.
- `TUISKU_CASES_URL`, for `tuisku worker`: the system's case collection URL, e.g.
  `https://cases.example/api/cases`, without credentials. Unset, no cases are opened.
- `TUISKU_CASES_TOKEN_URL`, `TUISKU_CASES_CLIENT_ID`, `TUISKU_CASES_CLIENT_SECRET_FILE`:
  required with the URL. OAuth 2.0 client credentials; the secret is read from the file on
  every token fetch, so a rotated secret needs no restart.
- `TUISKU_CASES_PRODUCER` (`tuisku`): the producer name the system registered for Tuisku.
- `TUISKU_CASES_MIN_SEVERITY` (4, high): incidents of at least this OCSF `severity_id` get a
  case. An incident whose severity rises to it later gets one then.
- `TUISKU_CASES_INCLUDE_ENTITIES` (false): send entity keys as a case context value labelled
  untrusted telemetry, at most 32 keys and 2000 characters. Keys of the kinds in
  `TUISKU_EXPORT_PSEUDONYMIZE_ENTITY_KINDS` identify people, and a case system's erasure cannot
  find them in a context value: they are sent as HMAC pseudonyms under
  `TUISKU_EXPORT_PSEUDONYM_KEY`, and left out when that key is not set.
- `TUISKU_CASES_TIMEOUT_SECONDS` (10): the bound on one request.

The case's `external_ref` is the incident uid. Cases are opened without actions: decisions are
made in the case-management system and recorded in Tuisku by an operator. Subjects, bodies and
notes carry ids, states, counts and the pack-authored rule title, never telemetry values or text
an operator typed. Delivery runs on a task of its own beside evaluation, outside the notification
outbox, so an outage of the system never delays evaluation or repeats a page. A failed call
keeps the event queued and retries the same request (5 s doubling to 5 minutes, at least the
`Retry-After`); an event still queued after `TUISKU_WORKER_BACKLOG_SECONDS` raises a
`tuisku.meta.backlog` (subject `cases`).

## Database roles

Evidence tables are append-only (ADR 0004). Run `tuisku migrate` as the owning role, the API as
a non-owning app role (`TUISKU_APP_ROLE`), and `tuisku worker` as a separate worker role
(`TUISKU_WORKER_ROLE`, default `tuisku_worker`, ADR 0011), named when migrating:

```sh
# as a superuser, once:
#   CREATE ROLE tuisku_app LOGIN PASSWORD '...';
#   CREATE ROLE tuisku_worker LOGIN PASSWORD '...';
TUISKU_APP_ROLE=tuisku_app TUISKU_WORKER_ROLE=tuisku_worker \
  TUISKU_DATABASE_URL=<owner url> uv run tuisku migrate
TUISKU_DATABASE_URL=<tuisku_app url> uv run tuisku api
TUISKU_DATABASE_URL=<tuisku_worker url> uv run tuisku worker
```

With `TUISKU_APP_ROLE` set, migrations grant the app role `SELECT` on evidence tables and
`INSERT` on those that ingest writes (`raw_records`, `raw_duplicates`, `parse_attempts`,
`observations`, `detections`, `detection_observations`). Triggers accept the API role's parse
attempts only for a raw record inserted in the same transaction, and its observations, sensor
detections and their links only for an attempt from that transaction. The API role therefore
cannot make a stored record's rows stale or attach rows to it. The migrations also grant it
`SELECT, INSERT` on `sources` and `source_tokens`, with no `UPDATE`: the API role can take no
row lock (which needs `UPDATE`) on anything the worker references. It disables a source or
revokes a token by inserting into the append-only `source_admin_requests` or
`token_revocations`, which an owner trigger applies at once. It records token use in its own
`source_token_usage` table. Renames go through the owner CLI, and each raw record keeps the
source name it arrived with in `source_name`. For `operator_tokens`, `sources` and
`source_tokens` the API role creates, a trigger sets `created_at` (and any `revoked_at` or
`disabled_at` given) to the database's `now()`. They grant `SELECT, INSERT` on
`operator_tokens`, `SELECT, INSERT` and column-level `UPDATE` on `meta_counters (count)`, the
API's own counters, and `INSERT (observation_id, detection_id, enqueued_at)` on `evaluation_queue` (a trigger accepts
only observations and detections inserted in the same transaction), plus `USAGE` on
sequences. A trigger sets each raw record's `source_name` from `sources`, whatever the writer
supplied. Only the worker role claims, updates or deletes queue rows, or touches
`evaluation_dead_letter`. The export queue (`export_queue`, ADR 0012) is filled only by an owner
trigger (`SECURITY DEFINER`) at the commit of each finding or incident event, while the
owner-only `export_state` flag is on; the worker role has `SELECT` and `DELETE` on the queue and
`SELECT` on the flag, and the API role has no privilege on either. No `tuisku_*` database function is executable by PUBLIC. Only the
read-only helpers `tuisku_is_worker()`, `tuisku_xmin_is_current()` and
`tuisku_current_bucket()` are granted to the runtime roles. Every trigger function refuses to
run on any table but its own, and PUBLIC has no `TEMP` on the database, so no role can attach
Tuisku's trigger functions to a table of its own. The migrating role must therefore own the
database, or the migration stops and asks for the `REVOKE TEMP` to be run by its owner. Operator
tokens can be created without a person (read, triage, admin) and only revoked afterwards. For
triage the API role gets `SELECT` on findings, incidents and their tables, and `INSERT` on the
append-only `triage_requests`, nothing more: no `UPDATE` on findings or incidents and no
events. An owner trigger applies each request with the triage rules (a live, unexpired operator
token with the triage role; a suppression at most 30 days from the finding's first suppression;
the incident transition table) and writes its event, or refuses it, and the API answers 404 or
409 as before. The request must come with the operator's bearer secret, which the API sets
for the transaction only and the trigger checks against the token's hash, so the API role
cannot triage as an operator whose token it has not seen. Statement logging can capture that secret:
`log_statement`, `log_min_duration_statement` and `auto_explain` with parameter logging may
write the `set_config` call with its value. Keep them off for the app role (as a superuser:
`ALTER ROLE tuisku_app SET log_statement = 'none'`, and no duration or auto_explain parameter
logging for it), or treat the server logs as secret. It cannot write notifications at all: the pages triage causes are written by
owner-defined triggers. ADR 0011 lists exactly what each role can
write.

Tuisku expects a database of its own. `REVOKE TEMP ON DATABASE ... FROM PUBLIC` applies to the
whole database, so any other application sharing it would lose temporary tables too. Two things
no grant can stop remain open to any role that can log in:

- **Large objects:** any role can call `lo_create()` and write large objects.
- **Unbounded writes:** a compromised API process can still insert evidence, and with it
  queue rows, as fast as Postgres accepts them.

Migrations also cap the app role (`TUISKU_APP_ROLE_CONNECTION_LIMIT`, 20) and set defaults
for its `statement_timeout` (30 s) and `idle_in_transaction_session_timeout` (60 s). A session
can override those timeouts, so they bound mistakes, not attacks. On Postgres 16 and later,
reserve slots for the worker so an exhausted pool cannot lock it out: set
`reserved_connections` (for example 3) and `GRANT pg_use_reserved_connections TO
tuisku_worker`. Give the database a disk quota, or at least disk alerts, sized to the retention
policy. The worker's backlog check (`tuisku.meta.backlog`) pages when the queue or the
notification outbox falls behind. A stalled worker cannot page about itself, and a compromised API could fake any health
view it serves, so monitor the worker process directly: `tuisku worker --health-port 8081`
(or `TUISKU_WORKER_HEALTH_PORT`, bound to `TUISKU_WORKER_HEALTH_HOST`) answers any `GET` with
200 `{"status": "ok"}` while its last healthy pass is newer than
`TUISKU_WORKER_HEARTBEAT_STALE_SECONDS` (120), and 503 otherwise, without authentication and
with status only. Set `TUISKU_WORKER_DEADMAN_URL` to have the worker fetch a dead-man's-switch
URL after each healthy round. `GET /v1/worker/health` on the API is advisory and needs the
`read` role: it shows the heartbeat and the age of the oldest queued row and undelivered
notification (ADR 0011, "Availability limits").

Only the worker role writes rule output: `tuisku`-evaluated detections and their links,
`detection_evidence`, `rule_firings`, `findings`, `incidents`, `finding_detections`,
`incident_findings`, `finding_overflow_groups`, `pack_loads`, `notification_deliveries`,
`evaluation_attempts` and `evaluation_dead_letter_rules`, and events with `system` or `rule:`
actors. Triggers enforce the parts that share a table with ingest. A compromised API process
therefore cannot forge rule output or firing keys (ADR 0011). A firing key is also accepted
only for a row linked to its detection in the same transaction. The worker serializes itself
with row locks on the worker-only tables `worker_locks` and `group_locks`, never with advisory
locks, which any role could take. Its connection runs with `lock_timeout` and
`statement_timeout`, so a lock held elsewhere delays one step and never stalls a pass.

Triggers set the timestamps of the histories, link tables, firing keys, pack loads and
deliveries to the database clock. Grants for both roles are made by the revision that creates
each table, so set both variables before the first `tuisku migrate`. For an existing database, run the same `GRANT` statements by hand. With
`TUISKU_APP_ROLE` unset no grants are made, and the owning role does everything; that suits
local development only. Independently of roles, triggers reject `UPDATE`, `DELETE` and
`TRUNCATE` on evidence tables for every role, owner included.
