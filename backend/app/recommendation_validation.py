"""Independent advisory validation; never grants execution authority."""
from dataclasses import dataclass

from .recommendation_reasoning import OBJECTIVES
from .recommendation_matching import describe_coverage


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    reason: str
    coverage: object = None
    execution_authorized: bool = False


def validate_objective(context, objective, *, inventory=None):
    """Recompute coverage from trusted context, not supplied candidate claims."""
    if (not isinstance(objective.objective, str)
            or objective.objective not in OBJECTIVES):
        return ValidationResult(False, "invalid_objective")
    if objective.origin not in ("local_ai", "deterministic"):
        return ValidationResult(False, "invalid_origin")
    rationale = objective.rationale
    if (not isinstance(rationale, str) or not rationale.strip()
            or len(rationale) > 400 or not rationale.isprintable()):
        return ValidationResult(False, "invalid_rationale")
    services = [item for item in context.services
                if item.observation_id == objective.observation_id]
    if len(services) != 1:
        return ValidationResult(False, "missing_or_ambiguous_service")
    service = services[0]
    references = [item for item in context.observations
                  if item.observation_id == service.observation_id]
    if len(references) != 1:
        return ValidationResult(False, "missing_or_ambiguous_evidence")
    reference = references[0]
    if (reference.target_id != service.target_id
            or reference.evidence_id != service.evidence_id
            or reference.observation_type != "service_discovery"
            or reference.origin not in ("baseline", "recommended")):
        return ValidationResult(False, "evidence_mismatch")
    coverage = describe_coverage(objective, service, inventory=inventory)
    return ValidationResult(True, "advisory_provenance_valid", coverage)


def validate_current_objective(original_context, current_context, objective,
                               *, inventory=None):
    """Compare server-loaded snapshots before accepting advisory reasoning.

    The caller must reload current_context from the authorized database
    after inference, and use the existing transactional execution checks
    for any later action. Neither snapshot may originate from client input.
    """
    if original_context.assessment_id != current_context.assessment_id:
        return ValidationResult(False, "assessment_mismatch")
    if original_context.scope_revision != current_context.scope_revision:
        return ValidationResult(False, "scope_revision_changed")
    if original_context != current_context:
        return ValidationResult(False, "assessment_context_changed")
    return validate_objective(current_context, objective, inventory=inventory)
