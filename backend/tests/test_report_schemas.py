"""Unit tests for report data contracts."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.report_schemas import (
    GenerateReportRequest,
    ReportSnapshot,
    REPORT_TYPE_LABELS,
)


@pytest.fixture
def snapshot_data():
    now = datetime.now(timezone.utc)
    target_id = uuid4()

    return {
        "assessment": {
            "id": uuid4(),
            "reference": "TEST-001",
            "name": "Report Schema Test",
            "description": "Synthetic test fixture",
            "status": "Finding Review",
            "lead_analyst": "test_analyst",
            "assigned_analysts": ["test_analyst"],
            "created_at": now - timedelta(days=1),
            "testing_completed_at": now,
        },
        "generated_at": now,
        "generated_by": "test_analyst",
        "scope": [
            {
                "id": uuid4(),
                "kind": "IP",
                "value": "192.0.2.1",
                "tcp_ports": [80, 443],
            }
        ],
        "targets": [
            {
                "id": target_id,
                "kind": "IP",
                "value": "192.0.2.1",
                "scope_status": "In Scope",
                "scope_revision": 1,
            }
        ],
        "executions": [
            {
                "id": uuid4(),
                "workflow": "baseline",
                "target_id": target_id,
                "target": "192.0.2.1",
                "tool": "Nmap",
                "activity": "Service Discovery",
                "status": "Completed",
                "started_at": now - timedelta(minutes=10),
                "finished_at": now - timedelta(minutes=5),
                "is_partial": False,
                "attempt_count": 1,
            }
        ],
        "findings": [],
        "recommendation_decisions": [],
        "limitations": [],
        "completion": {
            "completed_at": now,
            "schema_version": 1,
            "snapshot_digest": "a" * 64,
            "findings_verified": True,
        },
    }


def make_finding(severity, created_at):
    return {
        "id": uuid4(),
        "title": "Synthetic security finding",
        "severity": severity,
        "affected_target": "192.0.2.1",
        "source": "Test fixture",
        "source_test": "Synthetic test",
        "description": "Synthetic description",
        "impact": "Synthetic impact",
        "security_control": "Test control",
        "observed_condition": "Test condition",
        "detected_issue": "Test issue",
        "remediation": "Test remediation",
        "created_at": created_at,
        "evidence": [],
    }


@pytest.mark.parametrize(
    "report_type", list(REPORT_TYPE_LABELS)
)
@pytest.mark.parametrize("output_format", ["PDF", "HTML", "DOCX"])
def test_supported_report_requests(report_type, output_format):
    request = GenerateReportRequest(
        report_type=report_type,
        format=output_format,
    )
    assert request.report_type == report_type
    assert request.format == output_format


@pytest.mark.parametrize(
    "data",
    [
        {"report_type": "unknown", "format": "PDF"},
        {"report_type": "comprehensive", "format": "EXE"},
        {"report_type": "comprehensive"},
        {
            "report_type": "comprehensive",
            "format": "PDF",
            "unexpected": True,
        },
    ],
)
def test_invalid_report_requests(data):
    with pytest.raises(ValidationError):
        GenerateReportRequest.model_validate(data)


def test_valid_snapshot(snapshot_data):
    snapshot = ReportSnapshot.model_validate(snapshot_data)
    assert snapshot.total_findings == 0
    assert len(snapshot.targets) == 1
    assert len(snapshot.executions) == 1


def test_severity_statistics(snapshot_data):
    now = snapshot_data["generated_at"]

    for severity in ["Critical", "High", "Medium", "Medium", "Low"]:
        snapshot_data["findings"].append(
            make_finding(severity, now)
        )

    snapshot = ReportSnapshot.model_validate(snapshot_data)

    assert snapshot.total_findings == 5
    assert snapshot.severity_counts == {
        "Critical": 1,
        "High": 1,
        "Medium": 2,
        "Low": 1,
        "Informational": 0,
        "Unclassified": 0,
    }


def test_snapshot_serialization_round_trip(snapshot_data):
    snapshot_data["findings"].append(
        make_finding("Medium", snapshot_data["generated_at"])
    )

    original = ReportSnapshot.model_validate(snapshot_data)
    serialized = original.model_dump_json()
    restored = ReportSnapshot.model_validate_json(serialized)

    assert restored == original
    assert restored.severity_counts == original.severity_counts


@pytest.mark.parametrize(
    "collection", ["targets", "scope", "executions"]
)
def test_duplicate_records_rejected(snapshot_data, collection):
    snapshot_data[collection].append(
        dict(snapshot_data[collection][0])
    )

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_duplicate_findings_rejected(snapshot_data):
    finding = make_finding(
        "Medium", snapshot_data["generated_at"]
    )

    snapshot_data["findings"] = [finding, dict(finding)]

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_unknown_execution_target_rejected(snapshot_data):
    snapshot_data["executions"][0]["target_id"] = uuid4()

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_invalid_execution_chronology(snapshot_data):
    execution = snapshot_data["executions"][0]
    execution["finished_at"] = (
        execution["started_at"] - timedelta(minutes=1)
    )

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_generation_before_completion_rejected(snapshot_data):
    snapshot_data["generated_at"] -= timedelta(minutes=1)

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_inconsistent_completion_dates(snapshot_data):
    snapshot_data["assessment"]["testing_completed_at"] -= (
        timedelta(minutes=1)
    )

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_unverified_findings_rejected(snapshot_data):
    snapshot_data["completion"]["findings_verified"] = False

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_invalid_completion_digest(snapshot_data):
    snapshot_data["completion"]["snapshot_digest"] = "invalid"

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_unknown_limitation_target(snapshot_data):
    snapshot_data["limitations"] = [
        {
            "code": "test_limitation",
            "description": "Synthetic limitation",
            "target_id": uuid4(),
        }
    ]

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_unknown_limitation_execution(snapshot_data):
    snapshot_data["limitations"] = [
        {
            "code": "test_limitation",
            "description": "Synthetic limitation",
            "execution_id": uuid4(),
        }
    ]

    with pytest.raises(ValidationError):
        ReportSnapshot.model_validate(snapshot_data)


def test_snapshot_is_frozen(snapshot_data):
    snapshot = ReportSnapshot.model_validate(snapshot_data)

    with pytest.raises(ValidationError):
        snapshot.generated_by = "another_analyst"


@pytest.mark.parametrize('severity', ['Critical', 'High', 'Medium', 'Low', 'Informational', 'Unclassified'])
def test_all_severities_and_source_reports_survive_every_report_format(snapshot_data, severity):
    from app.report_renderers import render_report
    finding = make_finding(severity, snapshot_data['generated_at'])
    finding['description'] = 'Scanner description rendered as text.'
    finding['classifications'] = [
        {'source': 'Nikto', 'reported_severity': None, 'confidence': None},
        {'source': 'OWASP ZAP', 'reported_severity': severity, 'confidence': 3},
    ]
    finding['severity_reason'] = 'Scanner-reported severity retained.'
    finding['review_status'] = 'Needs Review'
    snapshot_data['findings'] = [finding]
    snapshot = ReportSnapshot.model_validate(snapshot_data)
    for format in ('HTML', 'PDF', 'DOCX'):
        report = render_report(snapshot, 'comprehensive', format)
        assert report.content
        if format == 'HTML':
            html = report.content.decode()
            assert 'Source Classifications' in html
            assert 'Not provided' in html
            assert severity in html
