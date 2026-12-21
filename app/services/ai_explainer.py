"""Secret-Redacting Grounded AI Code Explainer with Citation Verification Gate.

Responsible AI pipeline:
1. Pre-LLM Secret Redactor strips API keys, JWTs, AWS keys, passwords, and DB creds.
2. Grounded Prompt sends ONLY structured findings + redacted snippet (never raw secrets).
3. Optional live Gemini/OpenAI call if API key is configured; deterministic rule-grounded
   fallback when running offline or when no provider key is set.
4. Verification Gate checks every explanation explicitly cites the exact rule_id AND line.
"""

from __future__ import annotations

import json
import re
from typing import Any

import requests

from app.config import get_settings

REDACTED_TOKEN = "[REDACTED_SECRET]"

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b")),
    ("db_uri_creds", re.compile(r"(://[^:\s/]+:)([^@\s]+)(@)")),
    (
        "assigned_secret",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|private_key)\b"
            r"\s*[:=]\s*['\"])([^'\"]{4,})(['\"])"
        ),
    ),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """Replace sensitive credentials in text with [REDACTED_SECRET] and return count."""
    redacted = text
    total_count = 0

    for name, pattern in _SECRET_PATTERNS:
        if name in {"db_uri_creds", "assigned_secret"}:
            matches = len(pattern.findall(redacted))
            if matches:
                redacted = pattern.sub(rf"\1{REDACTED_TOKEN}\3", redacted)
                total_count += matches
        else:
            redacted, n = pattern.subn(REDACTED_TOKEN, redacted)
            total_count += n

    return redacted, total_count


_RULE_GUIDANCE: dict[str, tuple[str, str]] = {
    "B102": (
        "Using exec() executes arbitrary Python code and opens a critical remote code execution risk.",
        "Replace exec() with allow-listed dispatch or safe parsing (ast.literal_eval / json.loads).",
    ),
    "B105": (
        "Hardcoded password or secret string in source code exposes credentials to anyone with repo access.",
        "Move credentials to environment variables (os.getenv) or a secrets manager and rotate the key.",
    ),
    "B106": (
        "Hardcoded password passed as a function argument leaks secrets in code and stack traces.",
        "Inject credentials at runtime from environment variables or secure configuration.",
    ),
    "B107": (
        "Hardcoded password used as a default parameter silently falls back to an insecure credential.",
        "Remove the default secret value and fail fast if the credential is not provided.",
    ),
    "B110": (
        "A broad try/except/pass block silently swallows exceptions, hiding runtime and security bugs.",
        "Catch specific exception types and log or handle the error explicitly.",
    ),
    "B301": (
        "Deserializing untrusted data with pickle can trigger arbitrary code execution.",
        "Use JSON or a schema-validated format instead of pickle for untrusted inputs.",
    ),
    "B307": (
        "Using eval() evaluates arbitrary expressions and can lead to remote code execution.",
        "Replace eval() with ast.literal_eval() for literals or an explicit safe expression parser.",
    ),
    "B324": (
        "Weak cryptographic hash algorithm (MD5/SHA-1) is vulnerable to collision attacks.",
        "Use hashlib.sha256() for integrity checks or PBKDF2/Argon2 for password hashing.",
    ),
    "B602": (
        "Running subprocess with shell=True enables shell command injection if any input is dynamic.",
        "Pass command arguments as a list with shell=False and validate any external parameters.",
    ),
    "B608": (
        "String-formatted SQL risks SQL injection, allowing attackers to read or modify arbitrary data.",
        "Use parameterized queries (placeholders like ? or %s) so the database driver escapes user inputs.",
    ),
    "F401": (
        "Unused import clutters the module namespace and slows maintenance.",
        "Remove the unused import or reference it explicitly if intended as a public re-export.",
    ),
    "F841": (
        "Assigned local variable is never used, which may indicate dead code or a logic oversight.",
        "Remove the unused assignment or use the variable in the intended computation.",
    ),
    "F821": (
        "Undefined name will raise a NameError at runtime.",
        "Define the variable/import before use or fix the identifier typo.",
    ),
    "B006": (
        "Mutable default argument (list/dict/set) is shared across calls, causing subtle state leaks.",
        "Default the parameter to None and initialize a fresh mutable object inside the function body.",
    ),
    "E501": (
        "Line exceeds the recommended length limit, reducing readability in diffs and code reviews.",
        "Wrap the expression or extract an intermediate variable to keep lines concise.",
    ),
    "E711": (
        "Comparison to None using == or != can behave unexpectedly with custom __eq__ methods.",
        "Use identity checks: 'is None' or 'is not None'.",
    ),
    "E722": (
        "Bare except catches SystemExit and KeyboardInterrupt, masking critical shutdown signals.",
        "Catch 'Exception' or a narrower exception class explicitly.",
    ),
}


def verify_grounding(explanation_text: str, rule_id: str, line: int) -> tuple[bool, str]:
    """Responsible AI verification gate: ensure rule_id AND line number are cited."""
    has_rule = rule_id.lower() in explanation_text.lower()
    line_pattern = re.compile(rf"\b(?:line\s+{line}|l{line})\b", re.IGNORECASE)
    has_line = bool(line_pattern.search(explanation_text))

    if has_rule and has_line:
        return True, f"Verified citation: {rule_id} at line {line}"
    missing = []
    if not has_rule:
        missing.append(f"rule_id '{rule_id}'")
    if not has_line:
        missing.append(f"line {line}")
    return False, f"Unverified: missing {', '.join(missing)}"


def _deterministic_explain(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for f in findings:
        rule_id = str(f["rule_id"])
        line = int(f["line"])
        tool = str(f["tool"])
        severity = str(f["severity"])
        message = str(f["message"])

        if rule_id in _RULE_GUIDANCE:
            why, fix = _RULE_GUIDANCE[rule_id]
        elif rule_id.startswith("CC-"):
            why = (
                "High cyclomatic complexity increases branching paths, making unit testing and "
                "bug isolation significantly harder."
            )
            fix = "Extract nested branches into focused helper functions or use early returns."
        elif rule_id.startswith("MI-"):
            why = (
                "Low maintainability index indicates excessive nesting, size, or complexity across "
                "the module."
            )
            fix = "Break the module into cohesive smaller functions with clear single responsibilities."
        else:
            why = f"{tool.capitalize()} reported: {message}"
            fix = "Review the flagged code line and update it to satisfy the rule cleanly."

        explanation = f"[{rule_id} at line {line}] ({tool}, {severity}) {why}"
        grounded, check_msg = verify_grounding(explanation, rule_id, line)
        items.append(
            {
                "rule_id": rule_id,
                "line": line,
                "tool": tool,
                "severity": severity,
                "explanation": explanation,
                "suggested_fix": fix,
                "grounded": grounded,
                "citation_check": check_msg,
            }
        )
    return items


def _call_gemini(prompt: str, api_key: str, timeout: float) -> str | None:
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"gemini-2.0-flash:generateContent?key={api_key}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
    }
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
        if resp.status_code != 200:
            return None
        data = resp.json()
        return data["candidates"][0]["content"]["parts"][0]["text"]
    except (requests.RequestException, KeyError, IndexError, ValueError):
        return None


def _call_openai(prompt: str, api_key: str, timeout: float) -> str | None:
    url = "https://api.openai.com/v1/chat/completions"
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": "gpt-4o-mini",
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": "Return only valid JSON strictly citing rule_id and line."},
            {"role": "user", "content": prompt},
        ],
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
        if resp.status_code != 200:
            return None
        data = resp.json()
        return data["choices"][0]["message"]["content"]
    except (requests.RequestException, KeyError, IndexError, ValueError):
        return None


def _parse_llm_items(raw_json: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    try:
        parsed = json.loads(raw_json)
        raw_items = parsed.get("items") if isinstance(parsed, dict) else None
        if not isinstance(raw_items, list) or not raw_items:
            return None
    except (json.JSONDecodeError, TypeError):
        return None

    verified: list[dict[str, Any]] = []
    for idx, f in enumerate(findings):
        candidate = raw_items[idx] if idx < len(raw_items) and isinstance(raw_items[idx], dict) else {}
        explanation = str(candidate.get("explanation") or "").strip()
        suggested_fix = str(candidate.get("suggested_fix") or "").strip()
        if not explanation:
            return None
        grounded, check_msg = verify_grounding(explanation, str(f["rule_id"]), int(f["line"]))
        verified.append(
            {
                "rule_id": str(f["rule_id"]),
                "line": int(f["line"]),
                "tool": str(f["tool"]),
                "severity": str(f["severity"]),
                "explanation": explanation,
                "suggested_fix": suggested_fix or "Follow the static analyzer rule recommendation.",
                "grounded": grounded,
                "citation_check": check_msg,
            }
        )
    return verified


def generate_grounded_explanations(
    report_id: int,
    issues: list[dict[str, Any]],
    source_code: str,
    prefer_llm: bool = True,
    max_findings: int = 8,
) -> dict[str, Any]:
    """Redact secrets, explain findings, and run the Responsible AI citation gate."""
    settings = get_settings()
    selected = issues[:max_findings]

    # Pre-LLM secret redaction across source snippet and issue messages/snippets
    _, source_redactions = redact_secrets(source_code)
    redacted_findings: list[dict[str, Any]] = []
    finding_redactions = 0

    for item in selected:
        msg, r1 = redact_secrets(str(item.get("message") or ""))
        snip, r2 = redact_secrets(str(item.get("code_snippet") or ""))
        finding_redactions += r1 + r2
        redacted_findings.append(
            {
                "tool": str(item.get("tool") or "static"),
                "rule_id": str(item.get("rule_id") or "RULE"),
                "severity": str(item.get("severity") or "LOW"),
                "line": int(item.get("line") or 1),
                "message": msg,
                "code_snippet": snip,
            }
        )

    total_redacted = source_redactions + finding_redactions

    if not redacted_findings:
        return {
            "report_id": report_id,
            "provider": "deterministic-grounded",
            "secrets_redacted": total_redacted,
            "grounding_score": 1.0,
            "all_grounded": True,
            "summary": "No static quality, security, or complexity issues were flagged in this scan.",
            "items": [],
        }

    provider = "deterministic-grounded"
    items: list[dict[str, Any]] | None = None

    if prefer_llm and (settings.GEMINI_API_KEY or settings.OPENAI_API_KEY):
        prompt = (
            "You are DevPilot, a strict Python code review assistant. "
            "Explain ONLY the structured findings below. For each item in 'items', "
            "include 'explanation' (MUST explicitly cite the exact rule_id and 'line N') "
            "and 'suggested_fix'. Never invent new findings.\n"
            f"Findings JSON:\n{json.dumps(redacted_findings, indent=2)}"
        )
        raw_text: str | None = None
        if settings.GEMINI_API_KEY:
            raw_text = _call_gemini(prompt, settings.GEMINI_API_KEY, settings.AI_PROVIDER_TIMEOUT_SEC)
            if raw_text:
                provider = "gemini-2.0-flash"
        elif settings.OPENAI_API_KEY:
            raw_text = _call_openai(prompt, settings.OPENAI_API_KEY, settings.AI_PROVIDER_TIMEOUT_SEC)
            if raw_text:
                provider = "openai-gpt-4o-mini"

        if raw_text:
            items = _parse_llm_items(raw_text, redacted_findings)
            if items is None:
                provider = "deterministic-grounded"

    if items is None:
        items = _deterministic_explain(redacted_findings)

    grounded_count = sum(1 for i in items if i["grounded"])
    grounding_score = round(grounded_count / len(items), 2) if items else 1.0
    all_grounded = grounded_count == len(items)

    summary = (
        f"Explained {len(items)} finding(s) via {provider}. "
        f"Secrets redacted before prompt: {total_redacted}. "
        f"Citation grounding check: {grounded_count}/{len(items)} passed."
    )

    return {
        "report_id": report_id,
        "provider": provider,
        "secrets_redacted": total_redacted,
        "grounding_score": grounding_score,
        "all_grounded": all_grounded,
        "summary": summary,
        "items": items,
    }
