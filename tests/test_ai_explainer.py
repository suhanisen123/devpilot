"""Tests for secret redaction and Responsible AI grounding verification gate."""

from __future__ import annotations

from app.services.ai_explainer import (
    REDACTED_TOKEN,
    generate_grounded_explanations,
    redact_secrets,
    verify_grounding,
)


def test_redact_secrets_masks_api_keys_aws_jwt_and_passwords() -> None:
    sample = (
        'OPENAI_API_KEY = "sk-proj-abc123def456ghi789jkl"\n'
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'GH = "ghp_1234567890abcdefghijklmnop"\n'
        'PASSWORD = "superSecretPassword"\n'
        'JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"\n'
    )
    redacted, count = redact_secrets(sample)
    assert count >= 5
    assert "sk-proj-abc123" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_1234567890" not in redacted
    assert "superSecretPassword" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert REDACTED_TOKEN in redacted


def test_redact_secrets_masks_database_url_password() -> None:
    url = "postgresql://admin:MyDbPass99@localhost:5432/devpilot"
    redacted, count = redact_secrets(url)
    assert count == 1
    assert "MyDbPass99" not in redacted
    assert f"admin:{REDACTED_TOKEN}@localhost" in redacted


def test_verify_grounding_accepts_valid_citation_and_rejects_hallucination() -> None:
    ok, msg = verify_grounding("Bandit flagged B608 at line 14 for SQL injection.", "B608", 14)
    assert ok is True
    assert "Verified" in msg

    bad_line, _ = verify_grounding("Bandit flagged B608 at line 99.", "B608", 14)
    assert bad_line is False

    bad_rule, _ = verify_grounding("Line 14 has a possible security issue.", "B608", 14)
    assert bad_rule is False


def test_generate_grounded_explanations_offline_mode() -> None:
    issues = [
        {
            "tool": "bandit",
            "rule_id": "B608",
            "severity": "HIGH",
            "line": 12,
            "message": "Possible SQL injection vector.",
            "code_snippet": 'DB_PASSWORD = "leakPassword123"',
        },
        {
            "tool": "ruff",
            "rule_id": "F401",
            "severity": "LOW",
            "line": 2,
            "message": "`os` imported but unused",
            "code_snippet": "import os",
        },
    ]
    out = generate_grounded_explanations(
        report_id=1,
        issues=issues,
        source_code='API_KEY = "sk-proj-secret1234567890abcd"',
        prefer_llm=False,
    )
    assert out["provider"] == "deterministic-grounded"
    assert out["secrets_redacted"] >= 2
    assert out["all_grounded"] is True
    assert out["grounding_score"] == 1.0
    assert len(out["items"]) == 2
    assert all(item["grounded"] for item in out["items"])
