"""Case queue: incident events for a case-management system (ADR 0015).

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-01

Incidents open, update and close cases in a case-management (ticketing) system. An
owner-defined deferred trigger (``SECURITY DEFINER``) enqueues one ``case_queue`` row per
``incident_events`` row at the commit of the event's transaction, with the event and the
incident as that transaction left them, exactly as the export trigger does (ADR 0012). The
worker drains the queue on a task of its own: it reads the oldest rows, makes the calls, and
deletes each row after the case-management system accepted it.

Only the kinds the worker acts on are enqueued (``opened``, ``finding_attached``,
``status_changed``, ``reopened``). The snapshot holds ids, the pack-authored title, severity,
status, disposition, counts, times and entity keys; never free text a person typed (an event's
``reason``) and never telemetry-derived grouping values. The trigger only reads and inserts; it
never raises on missing data, so case management can never block evaluation or triage.

Enqueueing is gated by ``case_state.enabled``, which only the owner writes: ``tuisku migrate``
sets it when asked (``TUISKU_CASES_ENQUEUE=on|off``). Off, the default, the trigger writes
nothing.

The worker role gets ``SELECT`` and ``DELETE`` on the queue and ``SELECT`` on ``case_state``;
case workers take turns through a lease on the worker-only ``worker_locks`` row ``cases``. The
API role gets nothing.

Not expand-only by the convention: it adds a trigger function, a trigger on an existing table
and grants, which the migration-safety checker does not read. Nothing it adds changes what an
older image reads or writes; an older worker does not drain the queue, and the backlog check of
a newer one pages on it.
"""

import re
from collections.abc import Sequence

from alembic import context, op

revision: str = "0005"
down_revision: str | Sequence[str] | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Expand/contract migration-safety declaration (required; see AGENTS.md). Set to True only
# when this revision is expand-only: it only adds tables, nullable or defaulted
# columns, or plain indexes. Keep exactly one plain line: `= True` or `= False`.
expand_only = False

_ROLE_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")

TABLE_SQL = """
-- One row per incident event not yet accepted by the case-management system (ADR 0015).
CREATE TABLE case_queue (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_event_id bigint NOT NULL REFERENCES incident_events (id),
    event             jsonb NOT NULL CHECK (jsonb_typeof(event) = 'object'),
    state             jsonb NOT NULL CHECK (jsonb_typeof(state) = 'object'),
    enqueued_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX case_queue_enqueued_at_idx ON case_queue (enqueued_at);

-- Whether the trigger enqueues (ADR 0015). One row; only the owner writes it.
CREATE TABLE case_state (
    singleton  boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled    boolean NOT NULL DEFAULT false,
    changed_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO case_state (enabled) VALUES (false);

INSERT INTO worker_locks (name) VALUES ('cases') ON CONFLICT (name) DO NOTHING;
"""

ENQUEUE_SQL = """
CREATE FUNCTION tuisku_enqueue_case() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    state jsonb;
BEGIN
    IF TG_RELID NOT IN ('public.incident_events'::regclass::oid)
       OR TG_WHEN <> 'AFTER' OR TG_OP NOT IN ('INSERT') OR TG_LEVEL <> 'ROW' THEN
        RAISE EXCEPTION '% used out of place (ADR 0011)', TG_NAME
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT coalesce((SELECT s.enabled FROM public.case_state s), false) THEN
        RETURN NULL;  -- case management is off (ADR 0015)
    END IF;
    IF NEW.kind NOT IN ('opened', 'finding_attached', 'status_changed', 'reopened') THEN
        RETURN NULL;
    END IF;
    SELECT jsonb_build_object(
               'uid', i.uid,
               'title', i.title,
               'severity_id', i.severity_id,
               'status', i.status,
               'disposition', i.disposition,
               'rule_id', i.rule_id,
               'rule_rev', i.rule_rev,
               'overflow', i.overflow,
               'entity_keys', to_jsonb(i.entity_keys),
               'finding_count', i.finding_count,
               'opened_at', public.tuisku_export_time(i.opened_at),
               'previous_incident_uid', p.uid)
      INTO state
      FROM public.incidents i LEFT JOIN public.incidents p ON p.id = i.previous_incident_id
     WHERE i.id = NEW.incident_id;
    INSERT INTO public.case_queue (incident_event_id, event, state)
    VALUES (NEW.id,
            jsonb_build_object(
                'uid', NEW.uid,
                'at', public.tuisku_export_time(NEW.at),
                'kind', NEW.kind,
                -- The payload's structured fields only: never the reason a person typed.
                'payload', NEW.payload - 'reason'),
            coalesce(state, '{}'::jsonb));
    RETURN NULL;
END
$$;
-- Deferred: runs at commit, in the event's transaction, so the snapshot is what it committed.
CREATE CONSTRAINT TRIGGER incident_events_case AFTER INSERT ON incident_events
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tuisku_enqueue_case();
"""

# ADR 0011: no tuisku_* function is executable by PUBLIC.
REVOKE_SQL = "REVOKE EXECUTE ON FUNCTION tuisku_enqueue_case() FROM PUBLIC"


def _role(name: str) -> str | None:
    role = context.config.attributes.get(name)
    if not role:
        return None
    if not isinstance(role, str) or not _ROLE_NAME.fullmatch(role):
        raise ValueError(f"{name} must be a lowercase Postgres role name")
    return role


def upgrade() -> None:
    op.execute(TABLE_SQL)
    op.execute(ENQUEUE_SQL)
    op.execute(REVOKE_SQL)
    app, worker = _role("app_role"), _role("worker_role")
    if app is None:
        return  # single-role setup: the migrating role does everything
    if worker is None:
        raise ValueError("a separate worker role is required with an app role (ADR 0011)")
    # The worker drains: it reads and deletes, never inserts or updates. The API role gets
    # nothing at all.
    op.execute(f'GRANT SELECT, DELETE ON case_queue TO "{worker}"')
    op.execute(f'GRANT SELECT ON case_state TO "{worker}"')


def downgrade() -> None:
    op.execute("DROP TRIGGER incident_events_case ON incident_events")
    op.execute("DROP TABLE case_queue, case_state")
    op.execute("DELETE FROM worker_locks WHERE name = 'cases'")
    op.execute("DROP FUNCTION tuisku_enqueue_case()")
