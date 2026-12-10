import re
from pathlib import Path


def make_finding(rule_id, vulnerability_name, severity, line_number, code_snippet,
                 description, impact, recommendation, secure_example, source_tool):
    return {
        "rule_id": rule_id,
        "vulnerability_name": vulnerability_name,
        "severity": severity,
        "line_number": line_number,
        "code_snippet": code_snippet,
        "description": description,
        "impact": impact,
        "recommendation": recommendation,
        "secure_example": secure_example,
        "source_tool": source_tool,
    }


# Lightweight rule-based checks for non-Python files (prototype-level SAST coverage).
# This improves language limitation, but it is still static analysis (not full semantic/runtime analysis).

PATTERNS = {
    ".js": [
        ("JS_EVAL", "Use of eval() in JavaScript", "High", re.compile(r"\beval\s*\("),
         "JavaScript eval() executes a string as code. If input is attacker-controlled, it can lead to script/code injection.",
         "An attacker may execute arbitrary JavaScript, steal data, or manipulate application behavior.",
         "Avoid eval(). Use safe parsing (JSON.parse for JSON), explicit logic, or allow-listed handlers.",
         "const data = JSON.parse(userInput);"),
        ("JS_INNERHTML", "Potential DOM XSS via innerHTML", "Medium", re.compile(r"\.\s*innerHTML\s*="),
         "Assigning untrusted content to innerHTML can inject malicious scripts into the page (DOM-based XSS).",
         "Attackers may execute scripts in users' browsers, steal sessions, or deface content.",
         "Use textContent for plain text or sanitize/escape HTML before insertion.",
         "element.textContent = userInput;"),
        ("JS_DOCUMENT_WRITE", "Unsafe document.write() usage", "Medium", re.compile(r"\bdocument\.write\s*\("),
         "document.write() can inject untrusted HTML/JavaScript into the page.",
         "This may enable cross-site scripting (XSS) and unpredictable page behavior.",
         "Avoid document.write(). Use DOM APIs like createElement() and textContent.",
         "const p = document.createElement('p'); p.textContent = msg; document.body.appendChild(p);"),
        ("JS_HARDCODED_SECRET", "Hardcoded secret/token in JavaScript", "High", re.compile(r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"][^'\"]{4,}['\"]"),
         "A secret-like value appears hardcoded in source code.",
         "Secrets in source control or client-side code can be leaked and abused.",
         "Move secrets to environment/server-side config and rotate exposed credentials.",
         "const apiKey = process.env.API_KEY;"),
        ("JS_SQL_CONCAT", "Possible SQL query string concatenation", "High", re.compile(r"(?i)\b(select|insert|update|delete)\b.+(\+|\$\{)"),
         "SQL query appears to be built dynamically using string concatenation/template interpolation.",
         "This can allow SQL injection if untrusted input is included.",
         "Use parameterized queries/prepared statements provided by your database library.",
         "db.query('SELECT * FROM users WHERE id = ?', [userId]);"),
    ],
    ".php": [
        ("PHP_EVAL", "Use of eval() in PHP", "Critical", re.compile(r"\beval\s*\("),
         "eval() executes arbitrary PHP code from strings.",
         "Attacker-controlled input can lead to remote code execution.",
         "Avoid eval(). Use explicit conditional logic or safe parsers.",
         "// Replace eval() with a controlled switch/dispatch implementation."),
        ("PHP_SYSTEM_EXEC", "Dangerous command execution function", "High", re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\("),
         "The code calls a command execution function that can run OS commands.",
         "If input reaches this call, command injection may compromise the server.",
         "Avoid shell commands when possible. Validate/allow-list inputs and use safe APIs.",
         "$output = []; // use safe library/API instead of shell_exec($cmd);"),
        ("PHP_SQL_CONCAT", "Possible SQL injection via string concatenation", "High", re.compile(r"(?i)\$\w+\s*=\s*['\"].*\b(select|insert|update|delete)\b.*\.\s*\$"),
         "SQL query appears to be built by concatenating variables into the query string.",
         "Untrusted input may alter query logic and expose or modify database data.",
         "Use prepared statements (PDO/MySQLi) with bound parameters.",
         "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]);"),
        ("PHP_INCLUDE_INPUT", "Potential file inclusion vulnerability", "High", re.compile(r"\b(include|require|include_once|require_once)\s*\(\s*\$"),
         "Dynamic file inclusion using variables can allow Local/Remote File Inclusion.",
         "Attackers may read sensitive files or execute malicious included files.",
         "Use an allow-list of known file names and never include raw user input paths.",
         "$allowed = ['home'=>'home.php']; include $allowed[$page] ?? 'home.php';"),
        ("PHP_HARDCODED_SECRET", "Hardcoded secret/password in PHP", "High", re.compile(r"(?i)\$(password|passwd|api[_-]?key|secret|token)\s*=\s*['\"][^'\"]{4,}['\"]"),
         "A secret-like value appears hardcoded in PHP source.",
         "Leaked credentials can be abused to access systems or APIs.",
         "Load secrets from environment/config outside source code and rotate exposed values.",
         "$dbPassword = getenv('DB_PASSWORD');"),
    ],
    ".java": [
        ("JAVA_RUNTIME_EXEC", "Runtime command execution", "High", re.compile(r"\bRuntime\.getRuntime\(\)\.exec\s*\("),
         "The code executes OS commands via Runtime.exec().",
         "Unsafely constructed commands can lead to command injection.",
         "Avoid shell command execution; use safe Java APIs and strict allow-list validation.",
         "ProcessBuilder pb = new ProcessBuilder(\"ping\", \"-n\", \"1\", host);"),
        ("JAVA_SQL_CONCAT", "Possible SQL injection via string concatenation", "High", re.compile(r"(?i)(\"|\bString\b).*\b(select|insert|update|delete)\b.*(\+|\bappend\()"),
         "SQL query appears to be built dynamically with concatenation/appends.",
         "This may allow SQL injection when untrusted input is included.",
         "Use PreparedStatement with placeholders.",
         "PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM users WHERE id=?\"); ps.setInt(1, id);"),
        ("JAVA_HARDCODED_SECRET", "Hardcoded secret/password in Java", "High", re.compile(r"(?i)\b(password|passwd|apiKey|secret|token)\b\s*=\s*\"[^\"]{4,}\""),
         "A secret-like value is hardcoded in source code.",
         "Credentials in code repositories can be leaked and abused.",
         "Read secrets from environment variables or a secret manager.",
         "String apiKey = System.getenv(\"API_KEY\");"),
        ("JAVA_WEAK_HASH", "Weak hash algorithm (MD5/SHA1)", "Medium", re.compile(r"(?i)MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-1|SHA1)\"\s*\)"),
         "MD5/SHA-1 are weak for security-sensitive hashing.",
         "Weak hashes increase risk of collisions or brute-force attacks.",
         "Use SHA-256+ for general hashing and a password KDF (BCrypt/Argon2/PBKDF2) for passwords.",
         "MessageDigest digest = MessageDigest.getInstance(\"SHA-256\");"),
    ],
}


def run_generic_scan(file_path):
    path = Path(file_path)
    ext = path.suffix.lower()
    rules = PATTERNS.get(ext)
    if not rules:
        return [], [f"No generic scanner rules configured for {ext} files."]

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        return [], [f"Generic scanner could not read file: {exc}"]

    findings = []
    lines = text.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        # Skip obvious comments for lightweight noise reduction.
        if ext in {".js", ".java"} and stripped.startswith("//"):
            continue
        if ext == ".php" and (stripped.startswith("//") or stripped.startswith("#") or stripped.startswith("/*")):
            continue

        for rule_id, name, severity, pattern, desc, impact, rec, example in rules:
            if pattern.search(line):
                findings.append(make_finding(
                    rule_id=rule_id,
                    vulnerability_name=name,
                    severity=severity,
                    line_number=line_no,
                    code_snippet=line.rstrip()[:300],
                    description=desc + " (Rule-based static check; verify context.)",
                    impact=impact,
                    recommendation=rec,
                    secure_example=example,
                    source_tool=f"Generic Rule ({ext})",
                ))

    # Deduplicate by rule + line + snippet
    unique = []
    seen = set()
    for f in findings:
        k = (f["vulnerability_name"], f["line_number"], f["code_snippet"])
        if k in seen:
            continue
        seen.add(k)
        unique.append(f)
    return unique, []
