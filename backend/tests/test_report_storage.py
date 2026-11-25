"""Report storage migration and integrity verification."""

from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from alembic import command
from sqlalchemy import inspect, text
from sqlalchemy.exc import DBAPIError, IntegrityError
import pytest

from app.models import GeneratedReport, ReportEvent
from test_testing_completion_migration import (
    history_db,
    scheduling_concurrency,
    seed,
)

pytestmark = pytest.mark.parametrize(
    "scheduling_concurrency",
    ["migration_0021_empty"],
    indirect=True,
)


def test_report_storage(history_db):
    app, factory, config = history_db

    identifier, actor = seed(
        app, factory,
        receipt=True,
        status="Finding Review",
    )

    command.upgrade(config, "0033")

    artifact = b"<html><body>Test report</body></html>"
    snapshot = {"assessment": {"id": str(identifier)}}
    report_id = uuid4()

    values = dict(
        id=report_id,
        assessment_id=identifier,
        generated_by=actor,
        name="Disposable security report",
        report_type="comprehensive",
        format="HTML",
        filename="test-report.html",
        media_type="text/html",
        schema_version=1,
        snapshot=snapshot,
        snapshot_digest="a" * 64,
        artifact=artifact,
        artifact_digest=sha256(artifact).hexdigest(),
        size_bytes=len(artifact),
        generated_at=datetime.now(timezone.utc),
    )

    with factory() as db:
        assert db.scalar(text(
            "SELECT version_num FROM alembic_version"
        )) == "0033"

        inspector = inspect(db.bind)

        for model in (GeneratedReport, ReportEvent):
            table = model.__tablename__

            assert {
                c["name"]
                for c in inspector.get_columns(table)
            } == set(model.__table__.columns.keys())

            for privilege in (
                "SELECT", "INSERT", "UPDATE",
                "DELETE", "TRUNCATE", "TRIGGER",
            ):
                allowed = db.scalar(text(
                    "SELECT has_table_privilege("
                    ":role, :table, :privilege)"
                ), {
                    "role": "uptip_runtime",
                    "table": table,
                    "privilege": privilege,
                })

                assert allowed == (
                    privilege in ("SELECT", "INSERT")
                )

                worker_exists = db.scalar(text(
                    "SELECT EXISTS (SELECT 1 FROM pg_roles "
                    "WHERE rolname='uptip_worker')"
                ))

                if worker_exists:
                    assert not db.scalar(text(
                        "SELECT has_table_privilege("
                        ":role, :table, :privilege)"
                    ), {
                        "role": "uptip_worker",
                        "table": table,
                        "privilege": privilege,
                    })

        db.add(GeneratedReport(**values))
        db.flush()

        event_id = uuid4()

        db.add(ReportEvent(
            id=event_id,
            assessment_id=identifier,
            report_id=report_id,
            actor_id=actor,
            action="Generated",
        ))

        db.commit()

        stored = db.get(GeneratedReport, report_id)
        assert stored.artifact == artifact
        assert stored.snapshot == snapshot
        assert db.get(ReportEvent, event_id).action == "Generated"

        # Reject invalid artifact integrity.
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(GeneratedReport(**{
                    **values,
                    "id": uuid4(),
                    "artifact_digest": "0" * 64,
                }))
                db.flush()

        # Reject invalid artifact size.
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(GeneratedReport(**{
                    **values,
                    "id": uuid4(),
                    "size_bytes": 0,
                }))
                db.flush()

        # Reject cross-assessment snapshot binding.
        with pytest.raises(IntegrityError):
            with db.begin_nested():
                db.add(GeneratedReport(**{
                    **values,
                    "id": uuid4(),
                    "snapshot": {
                        "assessment": {"id": str(uuid4())}
                    },
                }))
                db.flush()

        # Reject report and audit history mutations.
        for statement in (
            "UPDATE generated_reports SET name='Modified'",
            "DELETE FROM generated_reports",
            "UPDATE report_events SET action='Downloaded'",
            "DELETE FROM report_events",
            "TRUNCATE generated_reports, report_events",
        ):
            with pytest.raises(DBAPIError, match="immutable"):
                with db.begin_nested():
                    db.execute(text(statement))

        assert db.get(GeneratedReport, report_id).artifact == artifact
        assert db.get(ReportEvent, event_id).action == "Generated"

        db.rollback()
