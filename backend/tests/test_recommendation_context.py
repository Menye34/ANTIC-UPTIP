from types import SimpleNamespace

import pytest

from app.recommendation_context import collect_services, service_fact


def observation(**changes):
    data = dict(address="192.0.2.10", port=135, transport="tcp",
                service="msrpc", state="open", version=None)
    data.update(changes)
    return SimpleNamespace(id="obs-1", target_id="target-1",
                           evidence_id="evidence-1", is_partial=False,
                           observation_type="service_discovery", data=data,
                           collected_at="2026-11-30T10:00:00+00:00")


@pytest.mark.parametrize("service,port,transport", [
    ("msrpc", 135, "tcp"), ("vmware-auth", 902, "tcp"),
    ("netbios-ssn", 139, "tcp"), ("domain", 53, "udp"),
    ("unknown", 12345, "tcp"),
])
def test_accepts_generic_service(service, port, transport):
    fact = service_fact(observation(service=service, port=port, transport=transport))
    assert (fact.service, fact.port, fact.transport) == (service, port, transport)
    assert fact.evidence_id == "evidence-1"


@pytest.mark.parametrize("changes", [
    {"port": True}, {"port": 0}, {"port": 65536},
    {"state": "open|filtered"}, {"state": "closed"},
    {"transport": "invalid"}, {"service": "bad\nname"},
    {"address": "not-an-ip"}, {"version": "bad\nversion"},
])
def test_rejects_invalid_evidence(changes):
    assert service_fact(observation(**changes)) is None


def test_rejects_partial():
    item = observation()
    item.is_partial = True
    assert service_fact(item) is None


def test_latest_open_evidence_per_endpoint():
    old = observation(version="1.0")
    new = observation(version="2.0")
    new.id = "obs-2"
    new.collected_at = "2026-11-30T11:00:00+00:00"
    assert collect_services([new, old]) == collect_services([old, new])
    assert len(collect_services([old, new])) == 1
    assert collect_services([old, new])[0].version == "2.0"


@pytest.mark.parametrize("label,expected", [
    ("Custom Service / v2", "Custom Service / v2"),
    ("Vendor:Product+TLS?", "Vendor:Product+TLS?"),
    ("X" * 200, "X" * 200),
    (None, "unknown"),
    ("", "unknown"),
    ("   ", "unknown"),
])
def test_no_service_name_allowlist(label, expected):
    assert service_fact(observation(service=label)).service == expected


def test_context_combines_verified_sources_and_excludes_other_assessments():
    from app.recommendation_context import build_context

    baseline = observation()
    baseline.assessment_id = "assessment-1"
    recommended = observation(port=902, service="vmware-auth")
    recommended.id = "obs-2"
    recommended.assessment_id = "assessment-1"
    foreign = observation(port=139)
    foreign.assessment_id = "assessment-2"
    outside = observation(port=912)
    outside.assessment_id = "assessment-1"
    outside.target_id = "target-2"
    partial = observation(port=80)
    partial.assessment_id = "assessment-1"
    partial.is_partial = True
    context = build_context(
        assessment_id="assessment-1", scope_revision=3,
        authorized_target_ids=["target-1"],
        baseline_observations=[baseline, foreign, outside, partial],
        recommended_observations=[recommended],
    )
    assert context.scope_revision == 3
    assert {item.port for item in context.services} == {135, 902}
    assert {(item.observation_id, item.origin) for item in context.observations} == {
        ("obs-1", "baseline"), ("obs-2", "recommended"),
    }
