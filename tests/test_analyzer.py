"""Tests for Ruff, Bandit, and Radon static analysis engine."""

from __future__ import annotations

from pathlib import Path

from app.services.analyzer import analyze_python_code, compute_quality_score

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_clean_fixture_scores_high() -> None:
    code = (SAMPLES / "clean_service.py").read_text(encoding="utf-8")
    result = analyze_python_code(code, "clean_service.py")
    assert result.quality_score >= 90
    assert result.high_count == 0
    assert set(result.tools_run) == {"ruff", "bandit", "radon"}


def test_insecure_fixture_detects_bandit_and_ruff_issues() -> None:
    code = (SAMPLES / "insecure_api.py").read_text(encoding="utf-8")
    result = analyze_python_code(code, "insecure_api.py")
    rule_ids = {i.rule_id for i in result.issues}
    # Bandit security findings
    assert "B608" in rule_ids  # SQL injection
    assert "B602" in rule_ids  # subprocess shell=True
    assert "B307" in rule_ids  # eval()
    assert "B324" in rule_ids  # weak md5 hash
    assert "B105" in rule_ids  # hardcoded password
    # Ruff lint/bugbear findings
    assert "F401" in rule_ids  # unused import os
    assert "B006" in rule_ids  # mutable default arg
    assert result.quality_score < 40
    assert result.high_count >= 4


def test_complex_fixture_detects_radon_complexity() -> None:
    code = (SAMPLES / "complex_engine.py").read_text(encoding="utf-8")
    result = analyze_python_code(code, "complex_engine.py")
    radon_issues = [i for i in result.issues if i.tool == "radon"]
    assert len(radon_issues) >= 1
    assert any(i.rule_id.startswith("CC-") for i in radon_issues)
    assert result.avg_complexity >= 6.0


def test_filename_path_traversal_is_sanitized() -> None:
    result = analyze_python_code("x = 1\n", "../../etc/passwd")
    assert ".." not in result.filename
    assert "/" not in result.filename
    assert result.filename.endswith(".py")


def test_quality_score_is_clamped_between_0_and_100() -> None:
    assert compute_quality_score([], 100.0) == 100
    assert compute_quality_score([], 0.0) >= 0
