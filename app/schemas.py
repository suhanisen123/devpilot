"""Pydantic v2 schemas for DevPilot API requests and responses."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


# --- Auth ---
class UserRegister(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)


class UserLogin(BaseModel):
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut


class APIKeyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    scope: str = Field(default="analyze:read_write", max_length=64)


class APIKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    key_prefix: str
    scope: str
    is_active: bool
    created_at: datetime
    last_used_at: datetime | None = None


class APIKeyCreatedResponse(APIKeyOut):
    api_key: str


# --- Projects ---
class ProjectCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    description: str = Field(default="", max_length=500)
    language: str = Field(default="python", max_length=32)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    owner_id: int
    name: str
    description: str
    language: str
    created_at: datetime
    report_count: int = 0
    latest_score: int | None = None


# --- Analysis & Reports ---
class AnalyzeRequest(BaseModel):
    filename: str = Field(default="module.py", min_length=1, max_length=200)
    source_code: str = Field(..., min_length=1)


class CodeIssueOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tool: str
    rule_id: str
    severity: str
    line: int
    col: int
    message: str
    code_snippet: str


class AnalysisReportSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    filename: str
    quality_score: int
    maintainability_index: float
    avg_complexity: float
    total_issues: int
    high_count: int
    medium_count: int
    low_count: int
    complexity_count: int
    scan_duration_ms: float
    tools_run: str
    created_at: datetime


class AnalysisReportDetail(AnalysisReportSummary):
    source_code: str
    issues: list[CodeIssueOut] = []
    ai_explanation: dict[str, Any] | None = None


class ExplainRequest(BaseModel):
    prefer_llm: bool = Field(default=True)
    max_findings: int = Field(default=8, ge=1, le=25)


class ExplanationItem(BaseModel):
    rule_id: str
    line: int
    tool: str
    severity: str
    explanation: str
    suggested_fix: str
    grounded: bool
    citation_check: str


class AIExplanationResponse(BaseModel):
    report_id: int
    provider: str
    secrets_redacted: int
    grounding_score: float
    all_grounded: bool
    summary: str
    items: list[ExplanationItem]
