"""Static Quality, Security & Complexity Engine using Ruff, Bandit, and Radon.

Executes tools strictly as read-only static analyzers inside an isolated
temporary directory. User-submitted Python code is never imported or executed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.config import get_settings


@dataclass
class IssueFinding:
    tool: str
    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW | COMPLEXITY
    line: int
    col: int
    message: str
    code_snippet: str = ""


@dataclass
class AnalysisResult:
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
    tools_run: list[str] = field(default_factory=list)
    issues: list[IssueFinding] = field(default_factory=list)


def _safe_filename(filename: str) -> str:
    base = Path(filename.strip() or "module.py").name
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    if not cleaned.endswith(".py"):
        cleaned = f"{cleaned}.py"
    return cleaned or "module.py"


def _line_snippet(lines: list[str], line_num: int) -> str:
    if 1 <= line_num <= len(lines):
        return lines[line_num - 1].strip()[:240]
    return ""


def _run_json_tool(cmd: list[str], timeout: int) -> tuple[object | None, bool]:
    """Run a CLI analyzer safely and parse its stdout JSON without raising."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, False

    raw = (proc.stdout or "").strip()
    if not raw:
        return None, True

    try:
        return json.loads(raw), True
    except json.JSONDecodeError:
        return None, False


def _run_ruff(target_path: Path, lines: list[str], timeout: int) -> tuple[list[IssueFinding], bool]:
    cmd = [
        sys.executable,
        "-m",
        "ruff",
        "check",
        "--select",
        "E,F,W,B,I",
        "--output-format",
        "json",
        "--no-cache",
        str(target_path),
    ]
    data, ok = _run_json_tool(cmd, timeout)
    if not ok or not isinstance(data, list):
        return [], ok

    findings: list[IssueFinding] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "RUFF")
        location = item.get("location") or {}
        line_num = int(location.get("row") or 1)
        col_num = int(location.get("column") or 0)
        message = str(item.get("message") or "Lint issue detected").strip()

        if code.startswith(("F821", "E999", "B0")):
            severity = "MEDIUM"
        else:
            severity = "LOW"

        findings.append(
            IssueFinding(
                tool="ruff",
                rule_id=code,
                severity=severity,
                line=line_num,
                col=col_num,
                message=message,
                code_snippet=_line_snippet(lines, line_num),
            )
        )
    return findings, True


def _run_bandit(target_path: Path, lines: list[str], timeout: int) -> tuple[list[IssueFinding], bool]:
    cmd = [
        sys.executable,
        "-m",
        "bandit",
        "-f",
        "json",
        "-q",
        str(target_path),
    ]
    data, ok = _run_json_tool(cmd, timeout)
    if not ok or not isinstance(data, dict):
        return [], ok

    results = data.get("results") or []
    findings: list[IssueFinding] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("test_id") or "B000")
        raw_sev = str(item.get("issue_severity") or "LOW").upper()
        severity = raw_sev if raw_sev in {"HIGH", "MEDIUM", "LOW"} else "LOW"
        # Promote high-impact web/injection rules explicitly if Bandit rates them MEDIUM
        if rule_id in {"B608", "B602", "B307", "B102", "B105", "B106"} and severity == "MEDIUM":
            severity = "HIGH"
        line_num = int(item.get("line_number") or 1)
        col_num = int(item.get("col_offset") or 0)
        message = str(item.get("issue_text") or "Security issue detected").strip()
        snippet = str(item.get("code") or "").strip().splitlines()
        code_snippet = (snippet[0].strip()[:240] if snippet else _line_snippet(lines, line_num))

        findings.append(
            IssueFinding(
                tool="bandit",
                rule_id=rule_id,
                severity=severity,
                line=line_num,
                col=col_num,
                message=message,
                code_snippet=code_snippet,
            )
        )
    return findings, True


def _run_radon(
    target_path: Path, lines: list[str], timeout: int
) -> tuple[list[IssueFinding], float, float, bool]:
    cc_cmd = [sys.executable, "-m", "radon", "cc", "-j", str(target_path)]
    mi_cmd = [sys.executable, "-m", "radon", "mi", "-j", str(target_path)]

    cc_data, cc_ok = _run_json_tool(cc_cmd, timeout)
    mi_data, mi_ok = _run_json_tool(mi_cmd, timeout)

    findings: list[IssueFinding] = []
    complexities: list[float] = []

    if cc_ok and isinstance(cc_data, dict):
        for entries in cc_data.values():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                score = float(entry.get("complexity") or 1)
                complexities.append(score)
                if score >= 6:
                    line_num = int(entry.get("lineno") or 1)
                    col_num = int(entry.get("col_offset") or 0)
                    rank = str(entry.get("rank") or "B")
                    name = str(entry.get("name") or "block")
                    findings.append(
                        IssueFinding(
                            tool="radon",
                            rule_id=f"CC-{rank}",
                            severity="COMPLEXITY",
                            line=line_num,
                            col=col_num,
                            message=(
                                f"Function '{name}' has cyclomatic complexity {int(score)} "
                                f"(rank {rank}); consider decomposing into smaller helpers."
                            ),
                            code_snippet=_line_snippet(lines, line_num),
                        )
                    )

    avg_cc = round(sum(complexities) / len(complexities), 2) if complexities else 1.0

    maintainability = 100.0
    if mi_ok and isinstance(mi_data, dict):
        for val in mi_data.values():
            if isinstance(val, dict) and "mi" in val:
                maintainability = round(float(val["mi"]), 2)
                break
        if maintainability < 50.0:
            findings.append(
                IssueFinding(
                    tool="radon",
                    rule_id="MI-LOW",
                    severity="COMPLEXITY",
                    line=1,
                    col=0,
                    message=(
                        f"Module Maintainability Index is {maintainability:.1f}/100 "
                        "(below 50 threshold); refactor complex functions and reduce nesting."
                    ),
                    code_snippet=_line_snippet(lines, 1),
                )
            )

    return findings, avg_cc, maintainability, (cc_ok or mi_ok)


def compute_quality_score(issues: list[IssueFinding], maintainability_index: float) -> int:
    """Deterministic 0-100 quality score from findings and maintainability index."""
    penalties = {
        "HIGH": 15,
        "MEDIUM": 8,
        "LOW": 3,
        "COMPLEXITY": 5,
    }
    score = 100.0
    for issue in issues:
        score -= penalties.get(issue.severity, 3)

    if maintainability_index < 65.0:
        score -= (65.0 - maintainability_index) * 0.25

    return int(max(0, min(100, round(score))))


def analyze_python_code(source_code: str, filename: str = "module.py") -> AnalysisResult:
    """Analyze Python source code with Ruff, Bandit, and Radon in a temp directory."""
    settings = get_settings()
    safe_name = _safe_filename(filename)
    lines = source_code.splitlines()
    start = time.perf_counter()

    all_issues: list[IssueFinding] = []
    tools_run: list[str] = []
    avg_cc = 1.0
    maintainability = 100.0

    with tempfile.TemporaryDirectory(prefix="devpilot_scan_") as tmp_dir:
        target_path = Path(tmp_dir) / safe_name
        target_path.write_text(source_code, encoding="utf-8")
        os.chmod(target_path, 0o400)

        ruff_issues, ruff_ok = _run_ruff(target_path, lines, settings.ANALYSIS_TIMEOUT_SEC)
        if ruff_ok:
            tools_run.append("ruff")
            all_issues.extend(ruff_issues)

        bandit_issues, bandit_ok = _run_bandit(target_path, lines, settings.ANALYSIS_TIMEOUT_SEC)
        if bandit_ok:
            tools_run.append("bandit")
            all_issues.extend(bandit_issues)

        radon_issues, avg_cc, maintainability, radon_ok = _run_radon(
            target_path, lines, settings.ANALYSIS_TIMEOUT_SEC
        )
        if radon_ok:
            tools_run.append("radon")
            all_issues.extend(radon_issues)

    # Sort deterministically: severity weight, then line number, then rule_id
    sev_order = {"HIGH": 0, "MEDIUM": 1, "COMPLEXITY": 2, "LOW": 3}
    all_issues.sort(key=lambda i: (sev_order.get(i.severity, 9), i.line, i.rule_id))

    high_count = sum(1 for i in all_issues if i.severity == "HIGH")
    medium_count = sum(1 for i in all_issues if i.severity == "MEDIUM")
    low_count = sum(1 for i in all_issues if i.severity == "LOW")
    complexity_count = sum(1 for i in all_issues if i.severity == "COMPLEXITY")

    quality_score = compute_quality_score(all_issues, maintainability)
    duration_ms = round((time.perf_counter() - start) * 1000.0, 2)

    return AnalysisResult(
        filename=safe_name,
        quality_score=quality_score,
        maintainability_index=maintainability,
        avg_complexity=avg_cc,
        total_issues=len(all_issues),
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        complexity_count=complexity_count,
        scan_duration_ms=duration_ms,
        tools_run=tools_run,
        issues=all_issues,
    )
