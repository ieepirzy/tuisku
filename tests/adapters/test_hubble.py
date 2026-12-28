from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

import pytest

from tuisku.adapters import registry
from tuisku.adapters.base import AdapterError, Authorship, ParseResult, RawRecord
from tuisku.adapters.hubble import ADAPTER, MAX_NAME, measure_name
from tuisku.adapters.testing import (
    FIXED_RECEIVED_AT,
    assert_golden,
    result_to_jsonable,
    run_fixture_file,
)

FIXTURES = Path(__file__).parent.parent / "fixtures" / "hubble"


def _parse(record: Any, options: dict[str, Any] | None = None) -> ParseResult:
    body = json.dumps(record).encode()
    return ADAPTER.parse(RawRecord("t", body, FIXED_RECEIVED_AT), options or {})


def _line(name: str, index: int) -> dict[str, Any]:
    return json.loads((FIXTURES / f"{name}.ndjson").read_text().splitlines()[index])


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*.ndjson")), ids=lambda p: p.stem)
def test_golden(path: Path) -> None:
    assert_golden(run_fixture_file(ADAPTER, path), path.with_suffix(".expected.json"))


def test_registered_without_options() -> None:
    assert registry.get("hubble") is ADAPTER
    with pytest.raises(AdapterError, match="no options"):
        _parse(_line("flow", 0), {"x": 1})


@pytest.mark.parametrize(
    ("name", "domain", "length", "labels"),
    [
        ("www.example.com.", "example.com", 3, 1),
        ("a.b.Example.COM", "example.com", 3, 2),
        ("example.com", "example.com", 0, 0),
        ("localhost", "localhost", 0, 0),
        ("data.example.co.uk", "co.uk", 12, 2),  # no public suffix list: groups too much
    ],
)
def test_measured_names(name: str, domain: str, length: int, labels: int) -> None:
    assert measure_name(name) == {
        "domain": domain,
        "subdomain_length": length,
        "subdomain_labels": labels,
    }


def test_a_name_too_long_to_store_is_still_measured() -> None:
    record = _line("dns", 0)
    record["flow"]["l7"]["dns"]["query"] = "x" * MAX_NAME + ".example.com."
    [obs] = _parse(record).observations
    assert obs.attributes["query"]["subdomain_length"] == MAX_NAME
    assert "hostname" not in obs.attributes["query"]
    assert "query_name_too_long" in obs.flags


def test_made_up_names_never_become_entity_keys() -> None:
    [obs] = _parse(_line("dns", 1)).observations
    assert "domain:example.org" in obs.entity_keys
    assert not any("secret-part" in key for key in obs.entity_keys)


class TestRefusals:
    def test_a_policy_refusal_is_the_estates_verdict(self) -> None:
        result = _parse(_line("flow", 1))
        [det] = result.detections
        assert det.kind == "hubble.policy_denied"
        assert det.authorship is Authorship.LOCAL
        assert det.observation_refs == (0,)
        assert det.attributes["k8s"] == {"namespace": "jobs", "pod": "job-1"}
        assert det.attributes["dst_endpoint"]["outside_cluster"] is True

    def test_a_refused_lookup_has_no_reason_and_still_counts(self) -> None:
        assert len(_parse(_line("dns", 1)).detections) == 1

    def test_what_is_not_a_refusal(self) -> None:
        assert not _parse(_line("flow", 0)).detections
        assert not _parse(_line("flow", 3)).detections  # dropped, not by a policy
        reply = _line("flow", 1)
        reply["flow"]["is_reply"] = True
        assert not _parse(reply).detections

    def test_an_incoming_call_names_the_pod_that_was_called(self) -> None:
        [det] = _parse(_line("flow", 2)).detections
        assert det.attributes["k8s"] == {"namespace": "kube-system", "pod": "coredns-1"}
        assert det.attributes["peer"] == {"namespace": "jobs", "pod": "job-1"}


def test_an_answer_names_the_pod_that_asked() -> None:
    [obs] = _parse(_line("dns", 2)).observations
    assert obs.kind == "dns.answer"
    assert obs.attributes["k8s"] == {"namespace": "jobs", "pod": "job-1"}
    assert obs.attributes["peer"] == {"namespace": "kube-system", "pod": "coredns-1"}


class TestAttempts:
    @staticmethod
    def _attempt(record: dict[str, Any]) -> str:
        return _parse(record).observations[0].attributes["attempt"]

    def test_a_retry_is_the_same_attempt_and_a_new_connection_is_not(self) -> None:
        first, retry, second = (_line("flow", 1) for _ in range(3))
        retry["flow"]["time"] = "2026-11-01T10:00:01Z"
        second["flow"]["l4"]["TCP"]["source_port"] += 1
        assert self._attempt(first) == self._attempt(retry) != self._attempt(second)

    def test_a_lookup_is_known_by_its_name(self) -> None:
        a, again, other = (_line("dns", 1) for _ in range(3))
        again["flow"]["l4"]["UDP"]["source_port"] += 1
        other["flow"]["l7"]["dns"]["query"] = "other.example.org."
        assert self._attempt(a) == self._attempt(again) != self._attempt(other)

    def test_it_is_never_missing(self) -> None:
        assert self._attempt({"flow": {}})


def test_nothing_is_lost() -> None:
    """Every value of the record ends up in the attributes or stays in unmapped."""

    def leaves(node: Any) -> list[str]:
        if isinstance(node, dict):
            return [x for v in node.values() for x in leaves(v)]
        if isinstance(node, list):
            return [x for v in node for x in leaves(v)]
        return [str(node).lower().rstrip(".")]

    for name in ("flow", "dns"):
        for line in (FIXTURES / f"{name}.ndjson").read_text().splitlines():
            record = json.loads(line)
            [obs] = _parse(record).observations
            kept = set(leaves(result_to_jsonable(ParseResult(observations=(obs,)))))
            renamed = {"egress", "ingress", str(record["flow"].get("time")).lower()}
            assert set(leaves(record)) - renamed <= kept


def test_hostile_values_never_crash() -> None:
    rng = random.Random(1)
    junk: list[Any] = [None, True, -1, 2**70, 1.5, "", "x" * 5000, "\x00", [], [1], {}, {"a": {}}]

    def mutate(node: Any) -> Any:
        if rng.random() < 0.15:
            return rng.choice(junk)
        if isinstance(node, dict):
            return {k: mutate(v) for k, v in node.items()}
        return node

    for name in ("flow", "dns"):
        for line in (FIXTURES / f"{name}.ndjson").read_text().splitlines():
            for _ in range(200):
                result = _parse({"flow": mutate(json.loads(line)["flow"]), "time": 1})
                assert len(result.observations) == 1
                json.dumps(result_to_jsonable(result))
