"""Report retrieval and Responsible AI grounded explanation routes."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.deps import get_current_user
from app.models import AnalysisReport, Project, User
from app.schemas import (
    AIExplanationResponse,
    AnalysisReportDetail,
    AnalysisReportSummary,
    CodeIssueOut,
    ExplainRequest,
)
from app.services.ai_explainer import generate_grounded_explanations

router = APIRouter(prefix="/reports", tags=["Reports"])


def _get_owned_report(db: Session, report_id: int, user: User) -> AnalysisReport:
    report = db.get(AnalysisReport, report_id)
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    project = db.get(Project, report.project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to report")
    return report


@router.get("/{report_id}", response_model=AnalysisReportDetail)
def get_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisReportDetail:
    report = _get_owned_report(db, report_id, current_user)
    ai_payload = None
    if report.ai_explanation_json:
        try:
            ai_payload = json.loads(report.ai_explanation_json)
        except json.JSONDecodeError:
            ai_payload = None

    return AnalysisReportDetail(
        **AnalysisReportSummary.model_validate(report).model_dump(),
        source_code=report.source_code,
        issues=[CodeIssueOut.model_validate(i) for i in report.issues],
        ai_explanation=ai_payload,
    )


@router.post("/{report_id}/explain", response_model=AIExplanationResponse)
def explain_report(
    report_id: int,
    payload: ExplainRequest | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AIExplanationResponse:
    req = payload or ExplainRequest()
    report = _get_owned_report(db, report_id, current_user)
    issue_dicts = [
        {
            "tool": i.tool,
            "rule_id": i.rule_id,
            "severity": i.severity,
            "line": i.line,
            "message": i.message,
            "code_snippet": i.code_snippet,
        }
        for i in report.issues
    ]

    result = generate_grounded_explanations(
        report_id=report.id,
        issues=issue_dicts,
        source_code=report.source_code,
        prefer_llm=req.prefer_llm,
        max_findings=req.max_findings,
    )

    report.ai_explanation_json = json.dumps(result)
    db.commit()

    return AIExplanationResponse(**result)
