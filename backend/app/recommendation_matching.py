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
