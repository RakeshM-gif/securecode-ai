from pathlib import Path

from .bandit_scanner import run_bandit_scan
from .custom_scanner import run_custom_scan
from .generic_scanner import run_generic_scan
from .recommendation_engine import consolidate_findings, summarize_findings


def scan_source_file(file_path):
    """Run static analysis engines based on file type and return consolidated findings + summary."""
    findings = []
    errors = []
    ext = Path(file_path).suffix.lower()

    if ext == ".py":
        # Deep scan for Python: custom AST rules + Bandit
        custom_findings, custom_errors = run_custom_scan(file_path)
        findings.extend(custom_findings)
        errors.extend(custom_errors)

        bandit_findings, bandit_errors = run_bandit_scan(file_path)
        findings.extend(bandit_findings)
        errors.extend(bandit_errors)
    else:
        # Rule-based scan for other supported languages (prototype extension)
        generic_findings, generic_errors = run_generic_scan(file_path)
        findings.extend(generic_findings)
        errors.extend(generic_errors)
        errors.append(
            f"Note: {ext} scanning uses rule-based static checks (not Bandit/AST deep analysis)."
        )

    consolidated = consolidate_findings(findings)
    summary = summarize_findings(consolidated)
    summary["engine_errors"] = errors
    summary["file_type"] = ext
    return consolidated, summary
