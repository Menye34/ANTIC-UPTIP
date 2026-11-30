"""Transactional recording of assessment target changes."""

from .models import TargetEvent


def target_snapshot(target):
    """Capture the target state at the time of an event."""
    return {
        "value": target.normalized_value,
        "kind": target.kind,
        "scope_status": target.scope_status,
        "classification_reason": target.classification_reason,
        "scope_revision": target.scope_revision,
        "revision": target.revision,
    }


def record_target_event(
    db,
    target,
    action,
    *,
    actor_id=None,
    before=None,
    after=None,
):
    """Append a target audit event to the current transaction."""

    if action not in (
        "added", "edited", "removed", "revalidated"
    ):
        raise ValueError("Unsupported target audit action")

    if action != "revalidated" and actor_id is None:
        raise ValueError("Target modification requires an actor")

    if action in ("edited", "revalidated") and before == after:
        return None

    event = TargetEvent(
        assessment_id=target.assessment_id,
        target_id=target.id,
        actor_id=actor_id,
        action=action,
        before=before,
        after=after,
    )

    db.add(event)

    return event
