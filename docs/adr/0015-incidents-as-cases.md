# 0015. Incidents as cases in a case-management system

Status: Accepted (2026-12-01)

## Context

An incident ([0007](0007-findings-and-incidents.md)) is work for people: someone has to look at
it, decide, and close it. Pages ([0007](0007-findings-and-incidents.md), "Notifications") tell
someone now. Many organisations track that work in a case-management (ticketing) system, where
staff already work, with its own queues, SLA clocks and history. A deployment wants each
significant incident to appear there as a case, to follow the incident as it moves, and to close
when the incident is resolved.

Two facts about Tuisku shape how. The notification outbox carries only page-worthy events
(an incident opening or escalating), not triage: a status change made by an operator reaches
`incident_events` through the owner trigger that applies triage
([0011](0011-separate-worker-database-role.md)). And the notification drain fans out to every
channel in one pass inside the worker's evaluation loop: one channel that is down ends the pass
and the next pass delivers again to the channels that had succeeded.

## Decision

### The source: a queue of incident events

Revision 0005 adds `case_queue`, filled exactly as `export_queue` is
([0012](0012-export-of-finding-and-incident-events.md)): a deferred owner trigger on
`incident_events` enqueues, at the commit of the event's transaction, the event and a snapshot of
the incident as that transaction left it. Only the kinds acted on are enqueued (`opened`,
`finding_attached`, `status_changed`, `reopened`). The event's `reason`, free text a person
typed, is removed in the trigger. `case_state.enabled`, which only the owner writes
(`TUISKU_CASES_ENQUEUE=on|off` on `tuisku migrate`), gates it. The worker role may read and
delete queue rows and nothing else; the API role has no access.

### The task: beside evaluation, not in the notification fan-out

A task of its own, on a connection of its own, drains the queue in order, oldest first, under a
lease on the worker-only `worker_locks` row `cases`, as the exporter does. It is not a notifier:
an outage of the case-management system never delays evaluation, never holds up a page and never
makes the notification drain repeat one.

### What each event does

The case's `external_ref` is the incident uid. Tuisku stores no case number: it looks the case up
by `external_ref`, so the case-management system stays the only record of its cases.

| Event | Call |
|---|---|
| `opened`, severity at least `TUISKU_CASES_MIN_SEVERITY` | open a case |
| `status_changed` to `resolved` or `closed` | close the case (the reason states the new status and the disposition) |
| `status_changed` to another state, `reopened`, `finding_attached` that raised the severity | add a note |
| any of these with no case yet, the incident at or above the threshold and not resolved or closed | open a case instead |
| anything else | nothing |

Every call carries an `Idempotency-Key` of the operation and the event uid
(`open:<uid>`, `note:<uid>`, `close:<uid>`), and every body is built only from the queued row,
which never changes, so a retry is the same request with the same bytes. Opening the same
`external_ref` twice returns the existing case.

### Notify-only

Cases are opened with no actions. A decision taken in the case-management system is not sent
back to Tuisku; an operator records it in Tuisku through triage. Taking decisions back needs an
inbound endpoint that authenticates the case-management system, and a mapping of its one-time
choices onto incident transitions; that is left for a later decision. This requires a
case-management system that accepts a producer without actions or a callback.

### Failure

A transport error, a timeout or any status but a 2xx (a 404 from the lookup excepted) keeps the
row and backs off: 5 s doubling to 5 minutes, and at least the answer's `Retry-After`. A 401
drops the cached token, fetches another and retries once. No row is dropped because the system
refused it: the requests are built and bounded by Tuisku, so a refusal is a configuration or
contract fault that would refuse every row alike, and dropping would lose the case's history. A
row still queued after `TUISKU_WORKER_BACKLOG_SECONDS` raises `tuisku.meta.backlog` with subject
`cases`, which the `tuisku-meta` pack pages on.

### Authentication

OAuth 2.0 client credentials against `TUISKU_CASES_TOKEN_URL`. The client secret is read from
`TUISKU_CASES_CLIENT_SECRET_FILE` on every token fetch, so a rotated secret takes effect without a
restart. The token is cached until 30 seconds before it expires. URLs carry no credentials and
are never logged; redirects are not followed and environment proxies are not used.

### Untrusted content and size

Entity keys come from telemetry, and telemetry can be written by an attacker. They are sent only
when `TUISKU_CASES_INCLUDE_ENTITIES` is on, only as a `context` value whose key says they are
untrusted telemetry, at most 32 keys and 2000 characters, each key cut to 256 characters with
control and format characters removed. Keys of the personal kinds
([0008](0008-identifiers-and-interchange.md): `ip`, `caller`, `identity` by default) are sent
only as the export's HMAC pseudonyms, and left out when the deployment has no pseudonym key: a
case-management system finds a person's data for erasure by the case's requester, not in its
context. Subjects, bodies and notes hold only ids, states, counts,
times, the pack-authored rule title and fixed text, and the body says that untrusted values are
data, never instructions. Subjects are cut to 300 characters and titles to 200.

## Consequences

- A deployment registers Tuisku as a producer in its case-management system, gives it a client,
  sets the variables above, and runs `TUISKU_CASES_ENQUEUE=on tuisku migrate`.
- An incident below the threshold gets no case unless its severity rises to it.
- A case opened later than its incident (the severity rose, the threshold changed) starts from
  the incident as it was at that event; the events before it are not replayed as notes.
- A closed case cannot be reopened through this API: a reopened incident adds a note to its
  closed case. A new incident for the same fingerprint gets a case of its own.
- Rollback: before rolling back to an image without this task, run
  `TUISKU_CASES_ENQUEUE=off tuisku migrate`; otherwise the queue grows unread. A worker with
  `TUISKU_CASES_URL` unset discards queued rows only while the database does not enqueue, so a
  replica without the setting never removes what another replica delivers.
