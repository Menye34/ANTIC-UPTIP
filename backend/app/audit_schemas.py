"""Read-only Analyst Audit Log response contracts."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AuditModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AuditEvent(AuditModel):
    id: str
    occurred_at: datetime
    event_type: str
    activity: str
    activity_type: str

    assessment_id: UUID
    assessment_name: str

    actor_id: UUID | None = None
    performed_by: str
    actor_type: Literal["User", "System", "Unknown"]

    status: Literal[
        "Success",
        "Failed",
        "Blocked",
        "Cancelled",
        "Pending",
        "In Progress",
        "Unknown",
    ]


class AuditResource(AuditModel):
    label: str
    value: str


class AuditEventDetails(AuditEvent):
    resources: list[AuditResource] = Field(default_factory=list)
    description: str


class AuditAssessmentOption(AuditModel):
    id: UUID
    name: str


class AuditFilterOptions(AuditModel):
    assessments: list[AuditAssessmentOption]
    activity_types: list[str]
    statuses: list[str]


class AuditLogResponse(AuditModel):
    events: list[AuditEvent]
    filters: AuditFilterOptions

    total: int = Field(ge=0)
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=100)
    total_pages: int = Field(ge=0)
