"""Read-only advisory compatibility matching, without execution authority."""
from dataclasses import dataclass

from .recommendation_inventory import CapabilityEntry, capability_inventory


@dataclass(frozen=True)
class ObjectiveMatch:
    observation_id: str
    objective: str
    candidates: tuple[CapabilityEntry, ...]


def compatible(objective, service, entry):
    """Check known evidence requirements, never infer service from port alone."""
    if objective.observation_id != service.observation_id:
        return False
    definition = entry.definition
    if definition.source_type != "service_discovery":
        return False
    if definition.key == "dns-service-identification":
        return (objective.objective == "identity_review"
                and service.service == "domain"
                and service.transport == "tcp" and service.port == 53)
    if definition.key in ("http-server-assessment",
                          "http-response-passive-assessment"):
        return (objective.objective == "configuration_review"
                and service.service in ("http", "https")
                and service.transport == "tcp")
    return False


def match_objective(objective, service, *, inventory=None):
    """Return advisory candidates, including unregistered definitions.

    Unknown capabilities fail closed until compatibility is defined.
    Registration and compatibility do not imply availability or authorization.
    """
    if objective.observation_id != service.observation_id:
        raise ValueError("objective_observation_mismatch")
    entries = capability_inventory() if inventory is None else inventory
    return ObjectiveMatch(
        objective.observation_id, objective.objective,
        tuple(entry for entry in entries if compatible(objective, service, entry)),
    )


@dataclass(frozen=True)
class ObjectiveCoverage:
    observation_id: str
    target_id: str
    evidence_id: str
    objective: str
    rationale: str
    origin: str
    status: str
    reason: str
    candidates: tuple[CapabilityEntry, ...]


def describe_coverage(objective, service, *, inventory=None):
    """Describe potential coverage, never claim that testing is complete."""
    match = match_objective(objective, service, inventory=inventory)
    if not match.candidates:
        status = "coverage_gap"
        reason = "no_matching_capability"
    elif not any(entry.registration_status == "registered"
                 for entry in match.candidates):
        status = "coverage_gap"
        reason = "matching_capability_not_registered"
    else:
        status = "pending_validation"
        reason = "registered_candidate_requires_validation"
    return ObjectiveCoverage(
        service.observation_id, service.target_id, service.evidence_id,
        objective.objective, objective.rationale, objective.origin,
        status, reason, match.candidates,
    )


def describe_assessment_coverage(context, objectives, *, inventory=None):
    """Preserve each objective and reject ambiguous or missing provenance."""
    entries = capability_inventory() if inventory is None else tuple(inventory)
    services = {}
    for service in context.services:
        if service.observation_id in services:
            raise ValueError("ambiguous_service_observation")
        services[service.observation_id] = service
    results = []
    for objective in objectives:
        service = services.get(objective.observation_id)
        if service is None:
            raise ValueError("objective_observation_missing")
        results.append(describe_coverage(objective, service, inventory=entries))
    return tuple(results)
