"""Read-only discovery context for recommendation planning.

Callers must supply assessment-scoped, verified observations. Normalization
does not grant authorization or establish vulnerabilities.
"""
from dataclasses import dataclass
from ipaddress import IPv4Address


@dataclass(frozen=True)
class ServiceFact:
    target_id: str
    observation_id: str
    evidence_id: str
    address: str
    port: int
    transport: str
    service: str
    version: str | None


def service_fact(observation):
    if observation.observation_type != "service_discovery" or observation.is_partial:
        return None
    data = observation.data
    if not isinstance(data, dict):
        return None
    address = data.get("address")
    try:
        if not isinstance(address, str) or str(IPv4Address(address)) != address:
            return None
    except ValueError:
        return None
    port = data.get("port")
    transport = data.get("transport")
    service = data.get("service")
    version = data.get("version")
    if (data.get("state") != "open" or type(port) is not int
            or not 1 <= port <= 65535 or transport not in ("tcp", "udp")
            or (service is not None and not isinstance(service, str))):
        return None
    # Labels are evidence, not executable instructions or capability identifiers.
    if service is not None and not service.isprintable() and service != "":
        return None
    service = (service or "").strip() or "unknown"
    if version is not None and (
        not isinstance(version, str) or not version.strip()
        or len(version) > 120 or not version.isprintable()
    ):
        return None
    if any(getattr(observation, key, None) is None
           for key in ("target_id", "id", "evidence_id")):
        return None
    return ServiceFact(str(observation.target_id), str(observation.id),
                       str(observation.evidence_id), address, port,
                       transport, service, version)


def collect_services(observations):
    """Retain latest valid open-service evidence per endpoint.

    This is a discovery inventory, not a claim of current reachability.
    """
    current = {}
    for observation in observations:
        fact = service_fact(observation)
        if fact is None:
            continue
        key = (fact.target_id, fact.address, fact.transport, fact.port)
        order = (str(getattr(observation, "collected_at", "")), fact.observation_id)
        if key not in current or order > current[key][0]:
            current[key] = (order, fact)
    return tuple(current[key][1] for key in sorted(current))


@dataclass(frozen=True)
class ObservationReference:
    target_id: str
    observation_id: str
    evidence_id: str
    observation_type: str
    origin: str


@dataclass(frozen=True)
class TestHistory:
    execution_id: str
    target_id: str
    profile_id: str
    status: str
    recommendation_id: str | None = None
    scope_revision: int | None = None


@dataclass(frozen=True)
class ReviewHistory:
    recommendation_id: str
    outcome: str
    revision: int


@dataclass(frozen=True)
class VerifiedRecommendationResult:
    recommendation_id: str
    execution_id: str
    target_id: str
    profile_id: str
    scope_revision: int
    observation_id: str
    evidence_id: str
    observation_type: str


@dataclass(frozen=True)
class AssessmentContext:
    assessment_id: str
    scope_revision: int
    services: tuple[ServiceFact, ...]
    observations: tuple[ObservationReference, ...]
    tests: tuple[TestHistory, ...] = ()
    reviews: tuple[ReviewHistory, ...] = ()
    decisions: tuple[tuple[str, str], ...] = ()
    verified_results: tuple[VerifiedRecommendationResult, ...] = ()


def build_context(*, assessment_id, scope_revision, authorized_target_ids,
                  baseline_observations, recommended_observations=()):
    """Build an inventory from trusted, assessment-scoped database results.

    The caller must verify execution and evidence provenance before calling.
    Target membership is checked again here; this is not execution authorization.
    """
    allowed = {str(target) for target in authorized_target_ids}
    references = {}
    accepted = {}
    for origin, observations in (
        ("baseline", baseline_observations),
        ("recommended", recommended_observations),
    ):
        for item in observations:
            if (item.is_partial or str(item.target_id) not in allowed
                    or str(getattr(item, "assessment_id", None)) != str(assessment_id)
                    or item.id is None or item.evidence_id is None
                    or not isinstance(item.observation_type, str)
                    or not isinstance(item.data, dict)):
                continue
            key = (origin, str(item.id))
            references[key] = ObservationReference(
                str(item.target_id), str(item.id), str(item.evidence_id),
                item.observation_type, origin)
            accepted[key] = item
    return AssessmentContext(
        str(assessment_id), scope_revision,
        collect_services(accepted[key] for key in sorted(accepted)),
        tuple(references[key] for key in sorted(references)),
    )
