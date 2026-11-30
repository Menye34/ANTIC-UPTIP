"""Authenticated DOCX report preview and download verification."""

from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
from uuid import uuid4

import pytest
from alembic import command
from docx import Document
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models import GeneratedReport, ReportEvent
from app.report_service import snapshot_digest
from test_assessments import add_analyst, sign_in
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

DOCX_MIME = (
    "application/vnd.openxmlformats-officedocument"
    ".wordprocessingml.document"
)


def test_docx_preview_and_download(history_db):
    app, factory, config = history_db

    assessment_id, actor_id = seed(
        app,
        factory,
        receipt=True,
        status="Finding Review",
    )

    command.upgrade(config, "0033")

    document = Document()
    document.add_heading("UPTIP Security Assessment", 0)
    document.add_paragraph("Disposable DOCX preview verification.")

    buffer = BytesIO()
    document.save(buffer)
    artifact = buffer.getvalue()

    snapshot = {
        "assessment": {"id": str(assessment_id)}
    }

    report_id = uuid4()
    invalid_id = uuid4()

    with factory() as db:
        for identifier, digest in (
            (report_id, snapshot_digest(snapshot)),
            (invalid_id, "0" * 64),
        ):
            db.add(GeneratedReport(
                id=identifier,
                assessment_id=assessment_id,
                generated_by=actor_id,
                name="Disposable DOCX report",
                report_type="comprehensive",
                format="DOCX",
                filename="test-report.docx",
                media_type=DOCX_MIME,
                schema_version=1,
                snapshot=snapshot,
                snapshot_digest=digest,
                artifact=artifact,
                artifact_digest=sha256(artifact).hexdigest(),
                size_bytes=len(artifact),
                generated_at=datetime.now(timezone.utc),
            ))

        outsider = add_analyst(db, "docx-preview-outsider")
        outsider_name = outsider.username
        db.commit()

    base = (
        f"/api/v1/assessments/{assessment_id}"
        f"/reports/{report_id}"
    )

    invalid_path = (
        f"/api/v1/assessments/{assessment_id}"
        f"/reports/{invalid_id}/preview"
    )

    with TestClient(app, base_url="https://testserver") as client:
        client.headers["Origin"] = "https://testserver"

        # Unauthenticated access.
        response = client.post(f"{base}/preview")
        assert response.status_code == 401

        # Authenticated assessment owner.
        headers = sign_in(client, "migration-history-owner")

        # Missing CSRF token.
        response = client.post(f"{base}/preview")
        assert response.status_code == 403

        # Successful DOCX preview.
        response = client.post(
            f"{base}/preview", headers=headers
        )

        assert response.status_code == 200
        assert response.content == artifact
        assert response.headers["content-type"] == DOCX_MIME
        assert response.headers["content-disposition"] == (
            'inline; filename="test-report.docx"'
        )
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert "sandbox" in response.headers["content-security-policy"]
        assert "default-src 'none'" in (
            response.headers["content-security-policy"]
        )

        # Confirm the returned artifact remains a valid DOCX.
        returned_document = Document(BytesIO(response.content))
        assert returned_document.paragraphs[0].text == (
            "UPTIP Security Assessment"
        )

        # Download preserves the original artifact.
        response = client.post(
            f"{base}/download", headers=headers
        )

        assert response.status_code == 200
        assert response.content == artifact
        assert response.headers["content-type"] == DOCX_MIME
        assert response.headers["content-disposition"] == (
            'attachment; filename="test-report.docx"'
        )

        # Invalid snapshot digest prevents delivery.
        response = client.post(invalid_path, headers=headers)
        assert response.status_code == 503

    # Another analyst must not access the owner's report.
    with TestClient(app, base_url="https://testserver") as client:
        client.headers["Origin"] = "https://testserver"
        headers = sign_in(client, outsider_name)

        for action in ("preview", "download"):
            response = client.post(
                f"{base}/{action}", headers=headers
            )
            assert response.status_code == 404

    # Only successful deliveries produce delivery audit events.
    with factory() as db:
        events = db.scalars(
            select(ReportEvent).where(
                ReportEvent.assessment_id == assessment_id
            )
        ).all()

        assert sorted(event.action for event in events) == [
            "Downloaded", "Previewed"
        ]

        assert all(
            event.actor_id == actor_id
            and event.report_id == report_id
            for event in events
        )
