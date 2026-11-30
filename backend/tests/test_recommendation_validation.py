from dataclasses import replace
from types import SimpleNamespace

import pytest

from app.recommendation_context import AssessmentContext, ServiceFact, ObservationReference
from app.recommendation_reasoning import AdvisoryObjective
from app import recommendation_validation as validation


@pytest.fixture
def context():
    service = ServiceFact("target", "obs", "evidence", "192.0.2.10",
                          80, "tcp", "http", None)
    reference = ObservationReference("target", "obs", "evidence",
                                     "service_discovery", "baseline")
    return AssessmentContext("assessment", 1, (service,), (reference,))


@pytest.fixture
def objective():
    return AdvisoryObjective("obs", "configuration_review", "Review configuration",
                             "local_ai")


def test_valid_advisory(context, objective):
    result = validation.validate_objective(context, objective)
    assert result.valid
    assert result.coverage.status == "pending_validation"
    assert not result.execution_authorized


@pytest.mark.parametrize("changes,reason", [
    ({"objective": "invalid"}, "invalid_objective"),
    ({"origin": "unknown"}, "invalid_origin"),
    ({"rationale": ""}, "invalid_rationale"),
    ({"rationale": "x" * 401}, "invalid_rationale"),
    ({"observation_id": "missing"}, "missing_or_ambiguous_service"),
])
def test_invalid_objective(context, objective, changes, reason):
    result = validation.validate_objective(context, replace(objective, **changes))
    assert not result.valid
    assert result.reason == reason
    assert not result.execution_authorized


@pytest.mark.parametrize("field,value", [
    ("target_id", "other"), ("evidence_id", "other"),
    ("observation_type", "host_discovery"), ("origin", "unknown"),
])
def test_evidence_mismatch(context, objective, field, value):
    current = replace(context, observations=(
        replace(context.observations[0], **{field: value}),))
    assert validation.validate_objective(current, objective).reason == "evidence_mismatch"


def test_missing_evidence(context, objective):
    result = validation.validate_objective(replace(context, observations=()), objective)
    assert result.reason == "missing_or_ambiguous_evidence"


def test_ambiguous_evidence(context, objective):
    result = validation.validate_objective(
        replace(context, observations=context.observations * 2), objective)
    assert result.reason == "missing_or_ambiguous_evidence"


@pytest.mark.parametrize("changes,reason", [
    ({"assessment_id": "other"}, "assessment_mismatch"),
    ({"scope_revision": 2}, "scope_revision_changed"),
    ({"services": ()}, "assessment_context_changed"),
    ({"decisions": (("rec", "Deferred"),)}, "assessment_context_changed"),
])
def test_stale_context(context, objective, changes, reason):
    result = validation.validate_current_objective(
        context, replace(context, **changes), objective)
    assert not result.valid
    assert result.reason == reason


def test_current_context(context, objective):
    assert validation.validate_current_objective(context, context, objective).valid


@pytest.mark.parametrize("enabled,expected", [
    (True, "integration_enabled"), (False, "integration_unavailable"),
])
def test_profile_integration(context, objective, monkeypatch, enabled, expected):
    result = validation.validate_objective(context, objective)
    profiles = {entry.definition.key: entry.profile_id for entry in result.coverage.candidates}
    monkeypatch.setattr(validation, "for_item", lambda item: SimpleNamespace(
        PROFILE_ID=profiles[item["proposed_test"]["id"]],
        integration_available=lambda: enabled))
    outcomes = validation.validate_profiles(result)
    assert len(outcomes) == 2
    assert all(item.status == expected and not item.execution_authorized for item in outcomes)


def test_invalid_result_has_no_profiles():
    assert validation.validate_profiles(validation.ValidationResult(False, "invalid")) == ()
