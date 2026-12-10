from pathlib import Path

from .vulnerability_rules import get_rule

# Map Bandit test IDs to our rule IDs / severity overrides where appropriate.
BANDIT_RULE_MAP = {
    "B105": {"rule_id": "HARDCODED_PASSWORD", "name": "Hardcoded Password String"},
    "B106": {"rule_id": "HARDCODED_PASSWORD", "name": "Hardcoded Password Argument"},
    "B107": {"rule_id": "HARDCODED_PASSWORD", "name": "Hardcoded Password Default"},
    "B307": {"rule_id": "UNSAFE_EVAL", "name": "Use of eval()"},
    "B102": {"rule_id": "UNSAFE_EXEC", "name": "Use of exec()"},
    "B602": {"rule_id": "INSECURE_SUBPROCESS", "name": "subprocess call with shell=True"},
    "B603": {"rule_id": "INSECURE_SUBPROCESS", "name": "subprocess call without shell validation"},
    "B604": {"rule_id": "INSECURE_SUBPROCESS", "name": "Function call with shell=True parameter"},
    "B605": {"rule_id": "INSECURE_SUBPROCESS", "name": "OS command execution (shell)"},
    "B606": {"rule_id": "INSECURE_SUBPROCESS", "name": "start_process_with_no_shell"},
    "B607": {"rule_id": "INSECURE_SUBPROCESS", "name": "start_process_with_partial_path"},
    "B608": {"rule_id": "SQL_INJECTION", "name": "Possible SQL Injection"},
    "B301": {"rule_id": "WEAK_CRYPTO", "name": "Pickle usage (unsafe deserialization)"},
    "B303": {"rule_id": "WEAK_CRYPTO", "name": "Use of weak MD5/SHA1 hash"},
    "B324": {"rule_id": "WEAK_CRYPTO", "name": "Insecure hash function"},
    "B201": {"rule_id": "DEBUG_MODE", "name": "Flask app run with debug=True"},
    "B108": {"rule_id": "INSECURE_TEMP_FILE", "name": "Insecure temp file usage"},
}

SEVERITY_MAP = {
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "UNDEFINED": "Informational",
}


def _map_bandit_severity(issue):
    """Map Bandit severity/confidence to our severity levels."""
    test_id = str(getattr(issue, "test_id", ""))
    bandit_sev = str(getattr(issue, "severity", "LOW")).upper()
    bandit_conf = str(getattr(issue, "confidence", "LOW")).upper()

    # Escalate especially dangerous issues.
    if test_id in {"B307", "B102", "B608"}:
        return "Critical"
    if test_id in {"B602", "B605", "B105", "B106", "B107"}:
        return "High" if bandit_sev in {"HIGH", "MEDIUM"} else "Medium"
    if test_id == "B201":
        return "Medium"

    mapped = SEVERITY_MAP.get(bandit_sev, "Low")
    # Slight escalation when confidence and severity are both high.
    if mapped == "High" and bandit_conf == "HIGH" and test_id in {"B602", "B603", "B604"}:
        return "High"
    return mapped


def run_bandit_scan(file_path):
    """Run Bandit static analysis using its Python API (no shell execution of target file)."""
    findings = []
    errors = []
    path = Path(file_path)

    try:
        from bandit.core import config as b_config
        from bandit.core import manager as b_manager
    except Exception as exc:
        return [], [f"Bandit is not available: {exc}. Install dependencies from requirements.txt."]

    try:
        conf = b_config.BanditConfig()
        mgr = b_manager.BanditManager(conf, "file", debug=False, verbose=False, quiet=True, ignore_nosec=False)
        try:
            mgr.discover_files([str(path)], recursive=False)
        except TypeError:
            # Compatibility across Bandit versions
            mgr.discover_files([str(path)])
        mgr.run_tests()
        issues = mgr.get_issue_list()
    except Exception as exc:
        return [], [f"Bandit scan failed: {exc}"]

    for issue in issues:
        test_id = str(getattr(issue, "test_id", ""))
        mapped = BANDIT_RULE_MAP.get(test_id)
        rule_id = mapped["rule_id"] if mapped else "BANDIT_FINDING"
        rule = get_rule(rule_id)

        name = rule["vulnerability_name"]
        if mapped and mapped.get("name"):
            # Keep our standard name but add context in description if generic.
            name = rule["vulnerability_name"]

        severity = _map_bandit_severity(issue)
        # Use rule severity as baseline if our mapping returned low but rule is stronger.
        # but keep mapped result; it is already considered.

        line_number = int(getattr(issue, "linenumber", 1) or 1)
        code_snippet = str(getattr(issue, "get_code", lambda: "")() or "").strip()
        if not code_snippet:
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                if 1 <= line_number <= len(lines):
                    code_snippet = lines[line_number - 1].strip()
            except Exception:
                code_snippet = "(code snippet unavailable)"

        bandit_text = str(getattr(issue, "text", "") or "").strip()
        description = rule["description"]
        if bandit_text:
            description = f"{rule['description']} Bandit ({test_id}): {bandit_text}"

        findings.append({
            "vulnerability_name": name,
            "severity": severity,
            "line_number": line_number,
            "code_snippet": code_snippet[:300],
            "description": description,
            "impact": rule["impact"],
            "recommendation": rule["recommendation"],
            "secure_example": rule["secure_example"],
            "source_tool": f"Bandit ({test_id})" if test_id else "Bandit",
        })

    return findings, errors
