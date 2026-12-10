from .vulnerability_rules import SEVERITY_ORDER, SEVERITY_WEIGHTS


def _normalize_severity(severity):
    s = (severity or "").strip().capitalize()
    if s.lower() == "informational":
        return "Informational"
    if s in SEVERITY_ORDER:
        return s
    return "Low"


def consolidate_findings(findings):
    """Deduplicate findings from multiple engines while preserving useful details."""
    merged = {}
    for raw in findings:
        finding = dict(raw)
        finding["severity"] = _normalize_severity(finding.get("severity"))
        finding["line_number"] = int(finding.get("line_number") or 1)
        finding["code_snippet"] = (finding.get("code_snippet") or "").strip() or "(no snippet captured)"
        finding["vulnerability_name"] = (finding.get("vulnerability_name") or "Security Issue").strip()
        finding["description"] = (finding.get("description") or "").strip()
        finding["impact"] = (finding.get("impact") or "").strip()
        finding["recommendation"] = (finding.get("recommendation") or "").strip()
        finding["secure_example"] = (finding.get("secure_example") or "").strip()
        finding["source_tool"] = (finding.get("source_tool") or "Scanner").strip()

        # Merge key: same issue type and line usually means same finding.
        key = (
            finding["vulnerability_name"].lower(),
            finding["line_number"],
            finding["code_snippet"].lower(),
        )

        existing = merged.get(key)
        if not existing:
            merged[key] = finding
            continue

        # Keep highest severity.
        if SEVERITY_ORDER.get(finding["severity"], 99) < SEVERITY_ORDER.get(existing["severity"], 99):
            existing["severity"] = finding["severity"]

        # Merge source tools.
        tools = set(t.strip() for t in existing["source_tool"].split(",") if t.strip())
        tools.add(finding["source_tool"])
        existing["source_tool"] = ", ".join(sorted(tools))

        # Prefer longer descriptions/recommendations (often contain Bandit context).
        for field in ("description", "impact", "recommendation", "secure_example", "code_snippet"):
            if len(finding.get(field, "")) > len(existing.get(field, "")):
                existing[field] = finding[field]

    consolidated = list(merged.values())
    consolidated.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 99), f["line_number"], f["vulnerability_name"].lower()))
    return consolidated


def summarize_findings(findings):
    summary = {
        "total": len(findings),
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "risk_score": 0,
    }
    for f in findings:
        sev = _normalize_severity(f.get("severity"))
        if sev == "Critical":
            summary["critical"] += 1
        elif sev == "High":
            summary["high"] += 1
        elif sev == "Medium":
            summary["medium"] += 1
        elif sev == "Low":
            summary["low"] += 1
        else:
            summary["info"] += 1
        summary["risk_score"] += SEVERITY_WEIGHTS.get(sev, 1)

    # Cap score for display friendliness.
    summary["risk_score"] = min(summary["risk_score"], 100)
    summary["risk_level"] = risk_level_from_summary(summary)
    return summary


def risk_level_from_summary(summary):
    if summary.get("critical", 0) > 0 or summary.get("risk_score", 0) >= 25:
        return "Critical"
    if summary.get("high", 0) > 0 or summary.get("risk_score", 0) >= 12:
        return "High"
    if summary.get("medium", 0) > 0 or summary.get("risk_score", 0) >= 4:
        return "Medium"
    if summary.get("low", 0) > 0 or summary.get("info", 0) > 0:
        return "Low"
    return "Secure"


def build_security_assessment(summary):
    total = summary.get("total", 0)
    if total == 0:
        return (
            "No vulnerabilities were detected by the configured static analysis rules and Bandit checks. "
            "This does not guarantee the code is completely secure; manual review and broader security testing are still recommended."
        )
    if summary.get("critical", 0) > 0:
        return (
            "Critical security issues were detected. The code should not be considered safe for production use until these issues are remediated "
            "and the file is rescanned."
        )
    if summary.get("high", 0) > 0:
        return (
            "High-risk vulnerabilities were detected. Remediation is strongly recommended before deployment, followed by another security scan."
        )
    if summary.get("medium", 0) > 0:
        return (
            "Medium-risk issues were detected. The code may be functional, but security improvements are recommended to reduce exposure."
        )
    return (
        "Only low/informational issues were detected. Review the findings and apply secure coding improvements where appropriate."
    )
