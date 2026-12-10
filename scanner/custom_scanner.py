import ast
from pathlib import Path

from .vulnerability_rules import get_rule

SECRET_NAME_HINTS = (
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "token", "access_key", "secret_key", "auth_token", "private_key",
)
PASSWORD_ONLY_HINTS = ("password", "passwd", "pwd")
SQL_EXEC_METHODS = {"execute", "executemany", "executescript", "raw"}
SUBPROCESS_FUNCS = {"run", "call", "check_call", "check_output", "Popen"}
WEAK_HASH_NAMES = {"md5", "sha1"}


def _get_line(lines, line_no):
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].rstrip()
    return ""


def _name_of(node):
    if isinstance(node, ast.Name):
        return node.id.lower()
    if isinstance(node, ast.Attribute):
        return node.attr.lower()
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.lower()
    return ""


def _is_constant_str(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(node.value.strip())


def _const_str_value(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _is_nontrivial_secret(value):
    v = value.strip()
    if len(v) < 4:
        return False
    placeholders = {"password", "your_password", "changeme", "change_me", "example", "test", "dummy", "<password>", "none", "null"}
    if v.lower() in placeholders:
        # Still flag obvious test passwords? "password"/"test" can be risky examples but avoid noisy false positives.
        # We'll flag "password" and "test123" like strings only when assigned to password-like names by caller.
        return False
    return True


def _looks_like_secret_name(name):
    n = name.lower()
    return any(h in n for h in SECRET_NAME_HINTS)


def _looks_like_password_name(name):
    n = name.lower()
    return any(h in n for h in PASSWORD_ONLY_HINTS)


def _is_sql_query_string(text):
    t = text.strip().lower()
    return t.startswith(("select ", "insert ", "update ", "delete ", "create ", "drop ", "alter ", "with "))


def _contains_dynamic_node(node):
    """Return True if node contains non-constant/dynamic expression."""
    dynamic_types = (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.BinOp, ast.JoinedStr, ast.FormattedValue)
    for child in ast.walk(node):
        if isinstance(child, dynamic_types):
            # Constants are fine; JoinedStr/BinOp may include constants but are dynamic composition.
            if isinstance(child, ast.Constant):
                continue
            return True
    return False


def _is_dynamic_sql_expr(node):
    # f-string SQL: f"SELECT ... {user}"
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)

    # "SELECT ..." + user
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        has_sql_constant = False
        has_dynamic = False
        for part in (node.left, node.right):
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                if _is_sql_query_string(part.value) or "?" not in part.value:
                    has_sql_constant = has_sql_constant or _is_sql_query_string(part.value)
            else:
                has_dynamic = True
        # also inspect nested
        for child in ast.walk(node):
            if isinstance(child, ast.Constant) and isinstance(child.value, str) and _is_sql_query_string(child.value):
                has_sql_constant = True
            if not isinstance(child, (ast.Constant, ast.BinOp, ast.Add, ast.Load)):
                # any name/call/attribute/subscript means dynamic
                if isinstance(child, (ast.Name, ast.Call, ast.Attribute, ast.Subscript, ast.JoinedStr, ast.FormattedValue)):
                    has_dynamic = True
        return has_sql_constant and has_dynamic

    # "SELECT ... %s" % user / "...".format(user)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        attr = node.func.attr
        if attr == "format":
            if isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str):
                if _is_sql_query_string(node.func.value.value) and (node.args or node.keywords):
                    return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            if _is_sql_query_string(node.left.value):
                return True

    return False


def _make_finding(rule_id, line_number, code_snippet, source_tool="Custom AST Rule", override=None):
    rule = get_rule(rule_id)
    if override:
        rule.update(override)
    return {
        "vulnerability_name": rule["vulnerability_name"],
        "severity": rule["severity"],
        "line_number": line_number,
        "code_snippet": code_snippet.strip()[:300],
        "description": rule["description"],
        "impact": rule["impact"],
        "recommendation": rule["recommendation"],
        "secure_example": rule["secure_example"],
        "source_tool": source_tool,
    }


def run_custom_scan(file_path):
    path = Path(file_path)
    findings = []
    errors = []

    try:
        source = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        source = path.read_text(encoding="latin-1", errors="replace")
    except Exception as exc:
        return [], [f"Custom scanner could not read file: {exc}"]

    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=path.name)
    except SyntaxError as exc:
        return [], [f"Custom scanner could not parse Python file: {exc.msg} (line {exc.lineno})"]

    # Track names assigned to SQL strings for simple taint-like detection.
    sql_string_vars = {}

    for node in ast.walk(tree):
        # Detect assignments for secrets and SQL variable tracking.
        if isinstance(node, ast.Assign):
            for target in node.targets:
                target_name = _name_of(target)
                if target_name:
                    # Track SQL variables
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        if _is_sql_query_string(node.value.value):
                            sql_string_vars[target_name] = {"dynamic": False, "line": node.lineno}
                    elif _is_dynamic_sql_expr(node.value):
                        # dynamic SQL assigned to variable
                        sql_string_vars[target_name] = {"dynamic": True, "line": node.lineno}
                        findings.append(_make_finding(
                            "SQL_INJECTION",
                            node.lineno,
                            _get_line(lines, node.lineno),
                            override={"description": "An SQL query appears to be constructed dynamically using string concatenation, formatting, or an f-string before execution."}
                        ))

                    # Hardcoded secrets/passwords
                    if _looks_like_secret_name(target_name) and _is_constant_str(node.value):
                        value = _const_str_value(node.value)
                        # allow empty and obvious placeholders except common bad demo passwords
                        lowered = value.strip().lower()
                        obvious_bad = lowered in {"password", "admin", "admin123", "123456", "test", "test123", "qwerty"}
                        if _is_nontrivial_secret(value) or obvious_bad:
                            rule_id = "HARDCODED_PASSWORD" if _looks_like_password_name(target_name) else "HARDCODED_SECRET"
                            findings.append(_make_finding(rule_id, node.lineno, _get_line(lines, node.lineno)))

        # Also catch annotated assignments: password: str = "..."
        if isinstance(node, ast.AnnAssign):
            target_name = _name_of(node.target)
            if target_name and node.value and _looks_like_secret_name(target_name) and _is_constant_str(node.value):
                value = _const_str_value(node.value)
                lowered = value.strip().lower()
                obvious_bad = lowered in {"password", "admin", "admin123", "123456", "test", "test123", "qwerty"}
                if _is_nontrivial_secret(value) or obvious_bad:
                    rule_id = "HARDCODED_PASSWORD" if _looks_like_password_name(target_name) else "HARDCODED_SECRET"
                    findings.append(_make_finding(rule_id, node.lineno, _get_line(lines, node.lineno)))

        # dict/list literals with secret keys
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                key_name = _name_of(k)
                if key_name and _looks_like_secret_name(key_name) and _is_constant_str(v):
                    value = _const_str_value(v)
                    lowered = value.strip().lower()
                    obvious_bad = lowered in {"password", "admin", "admin123", "123456", "test", "test123", "qwerty"}
                    if _is_nontrivial_secret(value) or obvious_bad:
                        rule_id = "HARDCODED_PASSWORD" if _looks_like_password_name(key_name) else "HARDCODED_SECRET"
                        findings.append(_make_finding(rule_id, getattr(node, "lineno", 1), _get_line(lines, getattr(node, "lineno", 1))))

        # Function calls
        if isinstance(node, ast.Call):
            func_name = _name_of(node.func)
            full_attr = node.func.attr.lower() if isinstance(node.func, ast.Attribute) else ""

            # eval / exec
            if isinstance(node.func, ast.Name) and node.func.id == "eval":
                findings.append(_make_finding("UNSAFE_EVAL", node.lineno, _get_line(lines, node.lineno)))
            if isinstance(node.func, ast.Name) and node.func.id == "exec":
                findings.append(_make_finding("UNSAFE_EXEC", node.lineno, _get_line(lines, node.lineno)))

            # SQL execute with dynamic argument
            if full_attr in SQL_EXEC_METHODS and node.args:
                first = node.args[0]
                if _is_dynamic_sql_expr(first):
                    findings.append(_make_finding("SQL_INJECTION", node.lineno, _get_line(lines, node.lineno)))
                elif isinstance(first, ast.Name):
                    var_info = sql_string_vars.get(first.id.lower())
                    if var_info and var_info.get("dynamic"):
                        findings.append(_make_finding("SQL_INJECTION", node.lineno, _get_line(lines, node.lineno)))
                elif isinstance(first, ast.Constant) and isinstance(first.value, str):
                    # Safe parameterized query literals are ignored.
                    pass

            # subprocess usage
            if isinstance(node.func, ast.Attribute):
                mod_name = _name_of(node.func.value)
                if mod_name == "subprocess" and full_attr in SUBPROCESS_FUNCS:
                    shell_true = any(
                        (kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True)
                        for kw in node.keywords
                    )
                    dynamic_cmd = False
                    if node.args:
                        cmd = node.args[0]
                        if isinstance(cmd, ast.Constant) and isinstance(cmd.value, str):
                            # shell command string is risky, especially with shell=True
                            dynamic_cmd = shell_true
                        elif isinstance(cmd, (ast.JoinedStr, ast.BinOp)):
                            dynamic_cmd = True
                        elif isinstance(cmd, ast.Name):
                            dynamic_cmd = shell_true
                        elif isinstance(cmd, ast.List):
                            # list args are safer; flag only when shell=True
                            dynamic_cmd = shell_true
                    if shell_true or dynamic_cmd:
                        findings.append(_make_finding("INSECURE_SUBPROCESS", node.lineno, _get_line(lines, node.lineno)))

            # os.system / os.popen
            if isinstance(node.func, ast.Attribute) and _name_of(node.func.value) == "os" and full_attr in {"system", "popen"}:
                findings.append(_make_finding(
                    "INSECURE_SUBPROCESS",
                    node.lineno,
                    _get_line(lines, node.lineno),
                    override={"description": "The code uses an OS command execution function that invokes a shell command string. This is risky when input is untrusted."}
                ))

            # weak crypto hashlib.md5 / hashlib.sha1
            if isinstance(node.func, ast.Attribute) and _name_of(node.func.value) == "hashlib" and full_attr in WEAK_HASH_NAMES:
                findings.append(_make_finding("WEAK_CRYPTO", node.lineno, _get_line(lines, node.lineno)))
            # md5(...) / sha1(...) direct calls
            if isinstance(node.func, ast.Name) and node.func.id.lower() in WEAK_HASH_NAMES:
                findings.append(_make_finding("WEAK_CRYPTO", node.lineno, _get_line(lines, node.lineno)))

            # insecure temp file
            if isinstance(node.func, ast.Attribute) and _name_of(node.func.value) == "tempfile" and full_attr == "mktemp":
                findings.append(_make_finding("INSECURE_TEMP_FILE", node.lineno, _get_line(lines, node.lineno)))
            if isinstance(node.func, ast.Name) and node.func.id == "mktemp":
                findings.append(_make_finding("INSECURE_TEMP_FILE", node.lineno, _get_line(lines, node.lineno)))

            # debug mode: app.run(debug=True)
            if isinstance(node.func, ast.Attribute) and full_attr == "run":
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        findings.append(_make_finding("DEBUG_MODE", node.lineno, _get_line(lines, node.lineno)))

        # Flask config DEBUG=True / app.config['DEBUG']=True
        if isinstance(node, ast.Assign):
            for target in node.targets:
                # DEBUG = True
                if isinstance(target, ast.Name) and target.id.upper() == "DEBUG":
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        findings.append(_make_finding("DEBUG_MODE", node.lineno, _get_line(lines, node.lineno)))
                # app.config['DEBUG'] = True
                if isinstance(target, ast.Subscript):
                    key_name = ""
                    if isinstance(target.slice, ast.Constant) and isinstance(target.slice.value, str):
                        key_name = target.slice.value.upper()
                    if key_name == "DEBUG" and isinstance(node.value, ast.Constant) and node.value.value is True:
                        findings.append(_make_finding("DEBUG_MODE", node.lineno, _get_line(lines, node.lineno)))

    # de-duplicate obvious exact duplicates
    unique = []
    seen = set()
    for f in findings:
        key = (f["vulnerability_name"], f["line_number"], f["code_snippet"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)

    return unique, errors
