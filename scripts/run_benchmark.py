"""Run reproducible DevPilot benchmarks across the sample Python fixtures."""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.services.ai_explainer import generate_grounded_explanations, redact_secrets  # noqa: E402
from app.services.analyzer import analyze_python_code  # noqa: E402


def main() -> None:
    samples_dir = ROOT / "samples"
    fixtures = [
        "clean_service.py",
        "insecure_api.py",
        "complex_engine.py",
    ]

    latencies: list[float] = []
    results = []
    total_grounded = 0
    total_explained = 0

    for name in fixtures:
        code = (samples_dir / name).read_text(encoding="utf-8")
        analysis = analyze_python_code(code, filename=name)
        latencies.append(analysis.scan_duration_ms)

        issue_dicts = [
            {
                "tool": i.tool,
                "rule_id": i.rule_id,
                "severity": i.severity,
                "line": i.line,
                "message": i.message,
                "code_snippet": i.code_snippet,
            }
            for i in analysis.issues
        ]
        explanation = generate_grounded_explanations(
            report_id=0,
            issues=issue_dicts,
            source_code=code,
            prefer_llm=False,
            max_findings=20,
        )
        items = explanation["items"]
        total_explained += len(items)
        total_grounded += sum(1 for x in items if x["grounded"])

        results.append(
            {
                "fixture": name,
                "quality_score": analysis.quality_score,
                "maintainability_index": analysis.maintainability_index,
                "avg_complexity": analysis.avg_complexity,
                "total_issues": analysis.total_issues,
                "high": analysis.high_count,
                "medium": analysis.medium_count,
                "complexity": analysis.complexity_count,
                "low": analysis.low_count,
                "scan_ms": analysis.scan_duration_ms,
                "tools": analysis.tools_run,
                "secrets_redacted": explanation["secrets_redacted"],
                "grounding_score": explanation["grounding_score"],
            }
        )

    # Verify secret redaction rate against explicit test corpus
    secret_probes = [
        'API_KEY = "sk-proj-testSecretValue123456"',
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
        'TOKEN = "ghp_1234567890abcdefghij123456"',
        'PASSWORD = "mySuperSecretPassword"',
        'JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123"',
    ]
    caught = sum(1 for p in secret_probes if redact_secrets(p)[1] > 0)
    redaction_rate = round(caught / len(secret_probes), 2)
    grounding_rate = round(total_grounded / total_explained, 2) if total_explained else 1.0

    summary = {
        "fixtures": results,
        "median_scan_ms": round(statistics.median(latencies), 2),
        "secret_redaction_probes_caught": f"{caught}/{len(secret_probes)}",
        "secret_redaction_rate": redaction_rate,
        "grounding_items_passed": f"{total_grounded}/{total_explained}",
        "grounding_pass_rate": grounding_rate,
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
