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
