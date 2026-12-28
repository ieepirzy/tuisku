"""Hubble flow adapter (ADR 0016): network flows as Cilium's Hubble exports them.

Input is one line of Hubble's JSON export, the same shape ``hubble observe -o json`` prints::

    {"flow": {"time": "...Z", "verdict": "FORWARDED", "IP": {...}, "l4": {"TCP": {...}},
              "source": {"namespace": "...", "pod_name": "..."}, "destination": {...},
              "l7": {"type": "REQUEST", "dns": {"query": "www.example.com."}},
              "destination_names": ["www.example.com"], "traffic_direction": "EGRESS"},
     "node_name": "...", "time": "..."}

Field names follow https://docs.cilium.io/en/stable/_api/v1/flow/README/. An export with a field
mask leaves fields out, so nothing but ``flow`` is required.

A flow becomes one observation: ``dns.query`` or ``dns.answer`` when Hubble saw the lookup,
otherwise ``network.flow``. A new connection or lookup that network policy refused also becomes
one detection, ``hubble.policy_denied``: the refusal is the enforcer's verdict on a policy the
estate wrote. Other drops (an invalid packet, a full table) are facts only. Records of other
types become ``hubble.unknown``.

Hubble reports packets, so one blocked connection that is retried gives several refusals.
``attempt`` is an opaque value that is the same for all of them, for rules that count attempts.

A looked-up name can carry data out of a network, so each name is measured: its main domain, and
the length and number of labels in front of it. A name is measured even when it is too long or
too odd to store. The main domain is the last two labels. That is a deliberate approximation
with no public suffix list: under a suffix such as ``co.uk`` it groups too much, never too
little. Only the main domain becomes an entity key, since a sender can make up endless names.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from typing import Any

from tuisku.adapters.base import (
    AdapterError,
    Authorship,
    DetectionDraft,
    ObservationDraft,
    ParseResult,
    RawRecord,
    Severity,
)
from tuisku.adapters.entities import domain_key, ip_key, k8s_namespace_key, k8s_pod_key, unique
from tuisku.adapters.flows import community_id
from tuisku.adapters.jsonsafe import bounded_str, loads_object_flagged
from tuisku.adapters.registry import register
from tuisku.adapters.timeparse import parse_timestamp_or_none

MAX_NAME = 1024
MAX_DOMAIN = 253
MAX_NAMES = 64

OCSF_NETWORK_ACTIVITY = 4001
OCSF_DNS_ACTIVITY = 4003

# Hubble's l4 member -> (protocol name, source field, destination field)
_L4 = {
    "TCP": ("tcp", "source_port", "destination_port"),
    "UDP": ("udp", "source_port", "destination_port"),
    "SCTP": ("sctp", "source_port", "destination_port"),
    "ICMPv4": ("icmp", "type", "code"),
    "ICMPv6": ("icmp6", "type", "code"),
}
_DIRECTIONS = {"EGRESS": "Outbound", "INGRESS": "Inbound"}
_BLOCKED = frozenset({"DROPPED", "ERROR"})
# Drop reasons that mean a policy said no (flow.proto, DropReason).
_POLICY_REASONS = frozenset({"POLICY_DENIED", "POLICY_DENY", "AUTH_REQUIRED"})
# Cilium's reserved identities for everything outside the cluster.
_WORLD_IDENTITIES = frozenset({2, 9, 10})
_WORLD_LABELS = frozenset({"reserved:world", "reserved:world-ipv4", "reserved:world-ipv6"})


def _text(max_len: int) -> Callable[[object], str | None]:
    return lambda value: bounded_str(value, max_len) or None


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value < 2**32 else None


def _port(value: object) -> int | None:
    number = _count(value)
    return number if number is not None and number <= 65535 else None


def _ip(value: object) -> str | None:
    key = ip_key(value)
    return key.removeprefix("ip:") if key else None


def _names(value: object) -> list[str] | None:
    if not isinstance(value, list) or not 0 < len(value) <= MAX_NAMES:
        return None
    return value if all(_text(MAX_NAME)(name) for name in value) else None


class _Fields:
    """Takes values out of a record. What is left, or does not convert, stays for ``unmapped``."""

    def __init__(self, record: dict[str, Any]) -> None:
        self.record = record

    def peek(self, *path: str) -> Any:
        node: Any = self.record
        for key in path:
            if not isinstance(node, dict):
                return None
            node = node.get(key)
        return node

    def take(self, convert: Callable[[object], Any], *path: str) -> Any:
        value = convert(self.peek(*path))
        if value is None:
            return None
        del self.peek(*path[:-1])[path[-1]]
        for end in range(len(path) - 1, 0, -1):  # drop the objects this emptied
            if self.peek(*path[:end]) == {}:
                del self.peek(*path[: end - 1])[path[end - 1]]
        return value


def _put(target: dict[str, Any], key: str, value: Any) -> None:
    if value is not None and value != {}:
        target[key] = value


def measure_name(name: str) -> dict[str, Any]:
    """The main domain of a DNS name, and how much stands in front of it."""
    labels = name.lower().rstrip(".").split(".")
    domain = ".".join(labels[-2:])
    front = labels[:-2]
    measured: dict[str, Any] = {
        "subdomain_length": len(".".join(front)),
        "subdomain_labels": len(front),
    }
    _put(measured, "domain", domain[-MAX_DOMAIN:] or None)
    return measured


def _attempt(
    name: object, source: dict[str, Any], target: dict[str, Any], connection: dict[str, Any]
) -> str:
    """The same value for every packet of one attempt: by name for a lookup, else by addresses
    and ports. Always a value, made of whatever the record has."""
    parts: list[Any] = [name] if isinstance(name, str) and name else []
    if not parts:
        ends = (source.get("ip"), source.get("port"), target.get("ip"), target.get("port"))
        parts = [connection.get("protocol_name"), *ends, target.get("hostname")]
    return hashlib.sha256(repr(parts).encode("utf-8", "replace")).hexdigest()[:16]


def _outside(identity: object, labels: object) -> bool | None:
    """Whether the destination is outside the cluster; None when the record does not say."""
    if isinstance(labels, list) and any(
        isinstance(label, str) and label in _WORLD_LABELS for label in labels
    ):
        return True
    number = _count(identity)
    if number in _WORLD_IDENTITIES:
        return True
    # Identities from 2**24 up stand for address ranges and names a policy lists. Only their
    # labels say which side they are on.
    if not number or number >= 2**24:
        return None
    return False


class HubbleAdapter:
    name = "hubble"
    version = "1.0.0"

    def parse(self, raw: RawRecord, options: Mapping[str, Any]) -> ParseResult:
        if options:
            raise AdapterError("the hubble adapter takes no options")
        record, flags = loads_object_flagged(raw.text())
        if not isinstance(record.get("flow"), dict):
            return self._unknown(record, flags)

        f = _Fields(record)
        event_time = parse_timestamp_or_none(f.peek("flow", "time"))
        if event_time is None:
            event_time = parse_timestamp_or_none(f.peek("time"))
        if event_time is None:
            flags = (*flags, "event_time_missing")

        attrs: dict[str, Any] = {}
        reply = f.peek("flow", "is_reply") is True
        verdict = f.take(_text(32), "flow", "verdict")
        reason = f.take(_text(64), "flow", "drop_reason_desc")
        blocked = verdict in _BLOCKED
        _put(attrs, "verdict", verdict)
        _put(attrs, "drop_reason", reason)
        if blocked or verdict == "FORWARDED":
            attrs["disposition"] = "Blocked" if blocked else "Allowed"

        source, target, connection = self._endpoints(f)
        direction = f.take(_text(16), "flow", "traffic_direction")
        _put(connection, "direction", _DIRECTIONS.get(direction or ""))
        outside = _outside(
            f.peek("flow", "destination", "identity"), f.peek("flow", "destination", "labels")
        )
        _put(target, "outside_cluster", outside)
        names = f.take(_names, "flow", "destination_names")
        if names is not None:
            target["hostname"] = names[0]
            target["domain"] = measure_name(names[0]).get("domain")
            if len(names) > 1:
                attrs["destination_names"] = names
        pods = [self._pod(f, side) for side in ("source", "destination")]
        dns = f.peek("flow", "l7", "dns")
        answer = isinstance(dns, dict) and f.peek("flow", "l7", "type") == "RESPONSE"
        # The pod the record is about: the one that calls out, or the one being called. Hubble
        # gives a DNS answer as egress from the DNS server, and there it is the one that asked.
        inbound = direction == "INGRESS" or answer
        near, far = (pods[1], pods[0]) if inbound else (pods[0], pods[1])
        _put(attrs, "k8s", near)
        _put(attrs, "peer", far)
        _put(attrs, "device", {"hostname": n} if (n := self._node(f)) else None)

        kind, ocsf_class = "network.flow", OCSF_NETWORK_ACTIVITY
        query_domain: str | None = None
        looked_up = f.peek("flow", "l7", "dns", "query")
        attrs["attempt"] = _attempt(looked_up, source, target, connection)
        if isinstance(dns, dict):
            kind, ocsf_class = ("dns.answer" if answer else "dns.query"), OCSF_DNS_ACTIVITY
            query, flags = self._query(f, flags)
            query_domain = query.get("domain")
            _put(attrs, "query", query)
            if answer:
                _put(attrs, "rcode_id", f.take(_count, "flow", "l7", "dns", "rcode") or 0)
        _put(attrs, "src_endpoint", source)
        _put(attrs, "dst_endpoint", target)
        _put(attrs, "connection_info", connection)

        keys = unique(
            k8s_pod_key(near.get("namespace"), near.get("pod")),
            k8s_namespace_key(near.get("namespace")),
            domain_key(query_domain),
            domain_key(target.get("domain")),
            k8s_pod_key(far.get("namespace"), far.get("pod")),
            ip_key(source.get("ip")),
            ip_key(target.get("ip")),
        )
        observation = ObservationDraft(
            kind=kind,
            event_time=event_time,
            attributes=attrs,
            ocsf_class_uid=ocsf_class,
            unmapped=record,
            entity_keys=keys,
            community_id=community_id(
                connection.get("protocol_name"),
                source.get("ip"),
                source.get("port"),
                target.get("ip"),
                target.get("port"),
            ),
            flags=flags,
        )
        # A refused lookup is refused by the DNS proxy, which reports no drop reason.
        refused = verdict == "DROPPED" and (
            reason in _POLICY_REASONS or f.peek("flow", "l7") is not None or kind != "network.flow"
        )
        if not refused or reply:
            return ParseResult(observations=(observation,))
        detection = DetectionDraft(
            kind="hubble.policy_denied",
            authorship=Authorship.LOCAL,
            identity="hubble:policy_denied",
            title="Network policy refused a connection or lookup",
            severity=Severity.LOW,
            event_time=event_time,
            rule_ref={"engine": "cilium", "name": "network policy", "reason": reason},
            attributes=attrs,
            entity_keys=keys,
            observation_refs=(0,),
            explanation={"summary": "Cilium enforced a network policy", "drop_reason": reason},
        )
        return ParseResult(observations=(observation,), detections=(detection,))

    @staticmethod
    def _endpoints(f: _Fields) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        source: dict[str, Any] = {}
        target: dict[str, Any] = {}
        connection: dict[str, Any] = {}
        _put(source, "ip", f.take(_ip, "flow", "IP", "source"))
        _put(target, "ip", f.take(_ip, "flow", "IP", "destination"))
        for member, (protocol, source_field, target_field) in _L4.items():
            if isinstance(f.peek("flow", "l4", member), dict):
                connection["protocol_name"] = protocol
                _put(source, "port", f.take(_port, "flow", "l4", member, source_field))
                _put(target, "port", f.take(_port, "flow", "l4", member, target_field))
                break
        return source, target, connection

    @staticmethod
    def _pod(f: _Fields, side: str) -> dict[str, Any]:
        pod: dict[str, Any] = {}
        _put(pod, "namespace", f.take(_text(253), "flow", side, "namespace"))
        _put(pod, "pod", f.take(_text(253), "flow", side, "pod_name"))
        return pod

    @staticmethod
    def _node(f: _Fields) -> str | None:
        return f.take(_text(253), "node_name")

    @staticmethod
    def _query(f: _Fields, flags: tuple[str, ...]) -> tuple[dict[str, Any], tuple[str, ...]]:
        query: dict[str, Any] = {}
        name = f.peek("flow", "l7", "dns", "query")
        if isinstance(name, str) and name:
            query.update(measure_name(name))
            stored = f.take(_text(MAX_NAME), "flow", "l7", "dns", "query")
            if stored is None:
                flags = (*flags, "query_name_too_long")
            _put(query, "hostname", stored.rstrip(".") if stored else None)
        types = f.peek("flow", "l7", "dns", "qtypes")
        if isinstance(types, list) and len(types) == 1:
            _put(query, "type", _text(16)(types[0]))
        return query, flags

    def _unknown(self, record: dict[str, Any], flags: tuple[str, ...]) -> ParseResult:
        return ParseResult(
            observations=(
                ObservationDraft(
                    kind="hubble.unknown",
                    event_time=parse_timestamp_or_none(record.get("time")),
                    attributes={},
                    unmapped=record,
                    flags=("no_flow", *flags),
                ),
            )
        )


ADAPTER = HubbleAdapter()
register(ADAPTER)
