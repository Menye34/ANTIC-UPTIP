import asyncio
from unittest.mock import AsyncMock

import pytest

from app import recommendation_reasoning as reasoning
from app.recommendation_context import AssessmentContext, ServiceFact
from app.ollama_client import OllamaUnavailable


def service(index=1):
    return ServiceFact("target", str(index), "evidence", "192.0.2.10",
                       index, "tcp", "custom-service", None)


def test_valid_objective():
    result = reasoning.parse_objective(
        '{"objective":"documentation_review","rationale":"Version unknown"}',
        service())
    assert result.observation_id == "1"
    assert result.origin == "local_ai"


@pytest.mark.parametrize("answer", [
    '{}',
    '{"objective":"invalid","rationale":"Review"}',
    '{"objective":"identity_review","rationale":""}',
    '{"objective":"identity_review","rationale":"Review","extra":true}',
    '{"objective":"identity_review","objective":"exposure_review","rationale":"Review"}',
    'not json',
])
def test_invalid_response(answer):
    with pytest.raises(OllamaUnavailable):
        reasoning.parse_objective(answer, service())


def test_unavailable_ai(monkeypatch):
    monkeypatch.setattr(reasoning, "generate", AsyncMock(
        side_effect=OllamaUnavailable("ai_disabled")))
    result = asyncio.run(reasoning.reason_service(service()))
    assert result.origin == "deterministic"


def test_complete_inventory_with_bounded_ai(monkeypatch):
    generate = AsyncMock(return_value={
        "answer": '{"objective":"identity_review","rationale":"Review identity"}'})
    monkeypatch.setattr(reasoning, "generate", generate)
    context = AssessmentContext("assessment", 1,
                                tuple(service(i) for i in range(1, 21)), ())
    result = asyncio.run(reasoning.reason_assessment(context, ai_budget=3))
    assert len(result) == 20
    assert generate.await_count == 3
    assert [item.observation_id for item in result] == [
        str(i) for i in range(1, 21)]
    assert sum(item.origin == "deterministic" for item in result) == 17


def test_empty_inventory():
    context = AssessmentContext("assessment", 1, (), ())
    assert asyncio.run(reasoning.reason_assessment(context)) == ()
