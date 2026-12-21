"""Project CRUD and static analysis execution routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.deps import get_current_user
from app.models import AnalysisReport, CodeIssue, Project, User
from app.schemas import (
    AnalysisReportDetail,
    AnalysisReportSummary,
    AnalyzeRequest,
    CodeIssueOut,
    ProjectCreate,
    ProjectOut,
    ProjectUpdate,
)
from app.services.analyzer import analyze_python_code

router = APIRouter(prefix="/projects", tags=["Projects"])


def _get_owned_project(db: Session, project_id: int, user: User) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Project not found")
    if project.owner_id != user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to project")
    return project


def _serialize_project(project: Project) -> ProjectOut:
    reports = project.reports
    return ProjectOut(
        id=project.id,
        owner_id=project.owner_id,
        name=project.name,
        description=project.description,
        language=project.language,
        created_at=project.created_at,
        report_count=len(reports),
        latest_score=reports[0].quality_score if reports else None,
    )


@router.get("", response_model=list[ProjectOut])
def list_projects(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ProjectOut]:
    projects = db.execute(
        select(Project)
        .where(Project.owner_id == current_user.id)
        .order_by(Project.created_at.desc())
    ).scalars().all()
    return [_serialize_project(p) for p in projects]


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    project = Project(
        owner_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        language=payload.language.strip().lower() or "python",
    )
    db.add(project)
    db.commit()
    db.refresh(project)
    return _serialize_project(project)


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    project = _get_owned_project(db, project_id, current_user)
    return _serialize_project(project)


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: int,
    payload: ProjectUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    project = _get_owned_project(db, project_id, current_user)
    if payload.name is not None:
        project.name = payload.name.strip()
    if payload.description is not None:
        project.description = payload.description.strip()
    db.commit()
    db.refresh(project)
    return _serialize_project(project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    project = _get_owned_project(db, project_id, current_user)
    db.delete(project)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{project_id}/reports", response_model=list[AnalysisReportSummary])
def list_project_reports(
    project_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AnalysisReportSummary]:
    project = _get_owned_project(db, project_id, current_user)
    return [AnalysisReportSummary.model_validate(r) for r in project.reports]


@router.post(
    "/{project_id}/analyze",
    response_model=AnalysisReportDetail,
    status_code=status.HTTP_201_CREATED,
)
def analyze_project_code(
    project_id: int,
    payload: AnalyzeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisReportDetail:
    settings = get_settings()
    project = _get_owned_project(db, project_id, current_user)

    if len(payload.source_code.encode("utf-8")) > settings.MAX_CODE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Source code exceeds maximum allowed size ({settings.MAX_CODE_BYTES} bytes)",
        )

    result = analyze_python_code(payload.source_code, payload.filename)

    report = AnalysisReport(
        project_id=project.id,
        filename=result.filename,
        source_code=payload.source_code,
        quality_score=result.quality_score,
        maintainability_index=result.maintainability_index,
        avg_complexity=result.avg_complexity,
        total_issues=result.total_issues,
        high_count=result.high_count,
        medium_count=result.medium_count,
        low_count=result.low_count,
        complexity_count=result.complexity_count,
        scan_duration_ms=result.scan_duration_ms,
        tools_run=",".join(result.tools_run) or "none",
    )
    db.add(report)
    db.flush()

    for finding in result.issues:
        db.add(
            CodeIssue(
                report_id=report.id,
                tool=finding.tool,
                rule_id=finding.rule_id,
                severity=finding.severity,
                line=finding.line,
                col=finding.col,
                message=finding.message,
                code_snippet=finding.code_snippet,
            )
        )

    db.commit()
    db.refresh(report)

    return AnalysisReportDetail(
        **AnalysisReportSummary.model_validate(report).model_dump(),
        source_code=report.source_code,
        issues=[CodeIssueOut.model_validate(i) for i in report.issues],
        ai_explanation=None,
    )
