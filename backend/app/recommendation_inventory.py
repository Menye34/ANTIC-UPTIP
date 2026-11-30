"""Read-only recommendation capability inventory; no execution authority."""
from dataclasses import dataclass

from .recommendation_capabilities import CAPABILITIES, Capability
from .recommended_profiles import for_item
from .tool_adapter_registry import SPECS


@dataclass(frozen=True)
class CapabilityEntry:
    definition: Capability
    profile_id: str | None
    adapter_registered: bool

    @property
    def registration_status(self):
        if self.profile_id is None:
            return "profile_not_implemented"
        if not self.adapter_registered:
            return "adapter_not_registered"
        return "registered"


def capability_inventory():
    """Resolve actual recommendation profiles without launching any tool.

    Registration is not runtime availability, relevance or authorization.
    """
    entries = []
    for definition in CAPABILITIES:
        try:
            profile = for_item({
                "suggested_tool": definition.tool,
                "proposed_test": {"id": definition.key},
            })
        except ValueError:
            profile_id = None
        else:
            profile_id = profile.PROFILE_ID
        registered = profile_id is not None and any(
            spec.tool == definition.tool and profile_id in spec.profiles
            for spec in SPECS
        )
        entries.append(CapabilityEntry(definition, profile_id, registered))
    return tuple(entries)
