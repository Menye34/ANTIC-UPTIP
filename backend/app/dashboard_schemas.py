"""Read-only Analyst Dashboard response contracts."""

from datetime import date, datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class DashboardModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class DashboardAnalyst(DashboardModel):
    username: str


class DashboardSummary(DashboardModel):
    active_assessments: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    critical_high_findings: int = Field(ge=0)
    testing_results: int = Field(ge=0)


class DashboardAssessment(DashboardModel):
    id: UUID
    name: str
    status: Literal[
        'Draft', 'Ready', 'Testing', 'Finding Review'
    ]
    current_work: str
    end_date: date | None
    updated_at: datetime


class DashboardSeverity(DashboardModel):
    critical: int = Field(ge=0)
    high: int = Field(ge=0)
    medium: int = Field(ge=0)
    low: int = Field(ge=0)


class DashboardTool(DashboardModel):
    name: str
    description: str
    state: Literal[
        'enabled', 'disabled', 'unavailable', 'unknown'
    ]


class DashboardActivity(DashboardModel):
    id: str
    assessment_id: UUID
    assessment_name: str
    event_type: str
    title: str
    occurred_at: datetime


class DashboardAttention(DashboardModel):
    id: str
    assessment_id: UUID
    assessment_name: str
    title: str
    kind: Literal[
        'findings_available',
        'testing_results_available',
        'deadline_approaching',
        'deadline_overdue',
        'testing_requires_attention',
    ]


class DashboardResponse(DashboardModel):
    analyst: DashboardAnalyst
    summary: DashboardSummary
    assessments: list[DashboardAssessment]
    severity: DashboardSeverity
    tools: list[DashboardTool]
    recent_activity: list[DashboardActivity]
    attention: list[DashboardAttention]
    generated_at: datetime
