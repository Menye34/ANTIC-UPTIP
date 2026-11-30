"""Validated data contracts for security assessment reports."""

from datetime import date
from typing import Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    model_validator,
)


ReportType = Literal[
    "comprehensive",
    "executive_summary",
    "technical_findings",
]

ReportFormat = Literal["PDF", "HTML", "DOCX"]

Severity = Literal[
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
    "Unclassified",
]

REPORT_TYPE_LABELS = {
    "comprehensive": "Comprehensive Security Report",
    "executive_summary": "Executive Summary Report",
    "technical_findings": "Technical Findings Report",
}


class ReportSchema(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )


class GenerateReportRequest(ReportSchema):
    report_type: ReportType
    format: ReportFormat


class ReportAssessment(ReportSchema):
    id: UUID
    reference: str
    name: str
    description: str | None = None
    status: Literal["Finding Review"]
    lead_analyst: str
    assigned_analysts: tuple[str, ...]
    planned_start_date: date | None = None
    planned_end_date: date | None = None
    created_at: AwareDatetime
    testing_completed_at: AwareDatetime


class ReportScopeEntry(ReportSchema):
    id: UUID
    kind: str
    value: str
    tcp_ports: tuple[int, ...] | None = None


class ReportTarget(ReportSchema):
    id: UUID
    kind: str
    value: str
    scope_status: str
    classification_reason: str | None = None
    scope_revision: int = Field(ge=0)


class ReportExecution(ReportSchema):
    id: UUID
    workflow: Literal["baseline", "recommended"]
    target_id: UUID
    target: str
    tool: str | None = None
    activity: str
    profile_id: str | None = None
    profile_version: str | None = None
    status: str
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime | None = None
    reason_code: str | None = None
    is_partial: bool | None = None
    attempt_count: int = Field(ge=0)


class ReportEvidence(ReportSchema):
    observation_id: UUID
    workflow: Literal["baseline", "recommended"]
    observation_type: str
    source: str
    description: str
    collected_at: AwareDatetime
    evidence_digest: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
    )


class ReportFinding(ReportSchema):
    id: UUID
    title: str
    severity: Severity
    affected_target: str
    source: str
    source_test: str
    description: str
    impact: str
    security_control: str
    observed_condition: str
    detected_issue: str
    remediation: str
    created_at: AwareDatetime
    classifications: tuple[dict, ...] = ()
    severity_reason: str = ""
    review_status: str = "Needs Review"
    evidence: tuple[ReportEvidence, ...]


class ReportRecommendationDecision(ReportSchema):
    recommendation_id: str
    decision: Literal["Reviewed", "Deferred"]
    review_outcome: Literal["Accepted", "Rejected"] | None = None
    decided_at: AwareDatetime


class ReportLimitation(ReportSchema):
    code: str
    description: str
    target_id: UUID | None = None
    execution_id: UUID | None = None


class ReportCompletion(ReportSchema):
    completed_at: AwareDatetime
    schema_version: int = Field(ge=1)
    snapshot_digest: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
    )
    findings_verified: Literal[True]


class ReportDiscoveredHost(ReportSchema):
    target_id: UUID
    address: str
    status: str
    hostname: str | None = None
    operating_system: str | None = None


class ReportDiscoveredService(ReportSchema):
    target_id: UUID
    address: str
    port: int = Field(ge=1, le=65535)
    protocol: str
    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None


class ReportSnapshot(ReportSchema):
    schema_version: Literal[1] = 1
    assessment: ReportAssessment
    generated_at: AwareDatetime
    generated_by: str
    scope: tuple[ReportScopeEntry, ...]
    targets: tuple[ReportTarget, ...]
    executions: tuple[ReportExecution, ...]
    discovered_hosts: tuple[ReportDiscoveredHost, ...] = ()
    discovered_services: tuple[ReportDiscoveredService, ...] = ()
    findings: tuple[ReportFinding, ...]
    recommendation_decisions: tuple[
        ReportRecommendationDecision, ...
    ]
    limitations: tuple[ReportLimitation, ...]
    completion: ReportCompletion

    @model_validator(mode="after")
    def validate_consistency(self):
        target_ids = {target.id for target in self.targets}
        execution_ids = {execution.id for execution in self.executions}
        finding_ids = {finding.id for finding in self.findings}
        scope_ids = {entry.id for entry in self.scope}

        if len(target_ids) != len(self.targets):
            raise ValueError("Duplicate assessment targets")

        if len(execution_ids) != len(self.executions):
            raise ValueError("Duplicate execution records")

        if len(finding_ids) != len(self.findings):
            raise ValueError("Duplicate finding records")

        if len(scope_ids) != len(self.scope):
            raise ValueError("Duplicate scope entries")

        if self.generated_at < self.completion.completed_at:
            raise ValueError("Report predates testing completion")

        if self.assessment.testing_completed_at != self.completion.completed_at:
            raise ValueError("Inconsistent testing completion dates")

        if self.assessment.created_at > self.completion.completed_at:
            raise ValueError("Invalid assessment chronology")

        for execution in self.executions:
            if execution.target_id not in target_ids:
                raise ValueError("Execution references an unknown target")

            if (
                execution.started_at is not None
                and execution.finished_at is not None
                and execution.finished_at < execution.started_at
            ):
                raise ValueError("Invalid execution chronology")

        for limitation in self.limitations:
            if (
                limitation.target_id is not None
                and limitation.target_id not in target_ids
            ):
                raise ValueError("Limitation references an unknown target")

            if (
                limitation.execution_id is not None
                and limitation.execution_id not in execution_ids
            ):
                raise ValueError("Limitation references an unknown execution")

        return self

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def severity_counts(self) -> dict[str, int]:
        return {
            severity: sum(
                finding.severity == severity
                for finding in self.findings
            )
            for severity in (
                "Critical",
                "High",
                "Medium",
                "Low",
                "Informational",
                "Unclassified",
            )
        }
