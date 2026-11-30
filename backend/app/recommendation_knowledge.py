"""General defensive assessment principles, not a vulnerability database."""

KNOWLEDGE_VERSION = 1
PRINCIPLES = (
    "A discovered service label is an observation, not verified product identity.",
    "An absent version is an information gap, not evidence of insecurity.",
    "An open endpoint does not establish unauthorized exposure or vulnerability.",
    "Configuration and exposure should be evaluated against authorized requirements.",
    "Use verified product documentation when available; do not invent CVE matches.",
    "Distinguish an untested objective from a successfully assessed objective.",
)


def knowledge_context(service):
    """Return general evidence gaps without a service-name allowlist."""
    gaps = []
    if service.service.casefold() in ("unknown", "unidentified"):
        gaps.append("Service identity is not established.")
    if not service.version:
        gaps.append("Service version is not established.")
    return {
        "knowledge_version": KNOWLEDGE_VERSION,
        "principles": PRINCIPLES,
        "information_gaps": gaps,
    }
