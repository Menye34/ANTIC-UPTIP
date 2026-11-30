import pytest

from app.recommendation_context import AssessmentContext, ServiceFact
from app.recommendation_reasoning import AdvisoryObjective
from app.recommendation_inventory import CapabilityEntry, capability_inventory
from app.recommendation_matching import describe_coverage, describe_assessment_coverage


def service(label, port, transport="tcp", identity="obs"):
    return ServiceFact("target", identity, "evidence", "192.0.2.10",
                       port, transport, label, None)


def objective(kind="configuration_review", identity="obs"):
    return AdvisoryObjective(identity, kind, "Review evidence", "deterministic")


def test_inventory_registration():
    entries = {entry.definition.key: entry.registration_status
               for entry in capability_inventory()}
    assert entries["http-server-assessment"] == "registered"
    assert entries["dns-service-identification"] == "registered"
    assert entries["http-response-passive-assessment"] == "registered"
    assert entries["web-application-assessment"] == "profile_not_implemented"


@pytest.mark.parametrize("label", ["http", "https"])
def test_http_candidates(label):
    result = describe_coverage(objective(), service(label, 8080))
    assert result.status == "pending_validation"
    assert {entry.definition.key for entry in result.candidates} == {
        "http-server-assessment", "http-response-passive-assessment"}


@pytest.mark.parametrize("label,port,transport", [
    ("custom-service", 8080, "tcp"),
    ("unknown", 80, "tcp"),
    ("http", 80, "udp"),
    ("domain", 53, "udp"),
    ("domain", 5353, "tcp"),
])
def test_no_inferred_compatibility(label, port, transport):
    kind = "identity_review" if label == "domain" else "configuration_review"
    result = describe_coverage(objective(kind), service(label, port, transport))
    assert result.status == "coverage_gap"
    assert result.reason == "no_matching_capability"
    assert result.candidates == ()


def test_dns_identity():
    result = describe_coverage(objective("identity_review"), service("domain", 53))
    assert result.status == "pending_validation"
    assert [entry.definition.key for entry in result.candidates] == [
        "dns-service-identification"]


def test_unregistered_candidate():
    entry = next(entry for entry in capability_inventory()
                 if entry.definition.key == "http-server-assessment")
    result = describe_coverage(objective(), service("http", 80),
                               inventory=(CapabilityEntry(entry.definition, None, False),))
    assert result.status == "coverage_gap"
    assert result.reason == "matching_capability_not_registered"
    assert len(result.candidates) == 1


def test_mismatched_observation():
    with pytest.raises(ValueError, match="objective_observation_mismatch"):
        describe_coverage(objective(identity="other"), service("http", 80))


def test_assessment_preserves_gaps_and_provenance():
    services = (service("http", 80), service("custom", 1234, identity="second"))
    context = AssessmentContext("assessment", 1, services, ())
    results = describe_assessment_coverage(
        context, (objective(), objective(identity="second")))
    assert [result.status for result in results] == ["pending_validation", "coverage_gap"]
    assert [result.observation_id for result in results] == ["obs", "second"]
    assert all(result.evidence_id == "evidence" for result in results)


def test_missing_observation():
    context = AssessmentContext("assessment", 1, (), ())
    with pytest.raises(ValueError, match="objective_observation_missing"):
        describe_assessment_coverage(context, (objective(),))


def test_ambiguous_observation():
    context = AssessmentContext("assessment", 1,
                                (service("http", 80), service("http", 81)), ())
    with pytest.raises(ValueError, match="ambiguous_service_observation"):
        describe_assessment_coverage(context, (objective(),))
