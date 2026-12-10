# SecureCode AI - Architecture

## System Architecture (High-Level)

```text
+-----------------------------------------------------------------------------------+
|                                 USER (Browser)                                    |
|                         Student / Developer / Security Analyst                    |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          | HTTP (localhost:5000)
                                          v
+-----------------------------------------------------------------------------------+
|                               FLASK WEB APPLICATION                               |
|                                      app.py                                       |
|-----------------------------------------------------------------------------------|
|  Auth Routes        Upload Routes        Scan Routes         Reports/Settings     |
|  - /register        - /upload           - /scan/<id>        - /history            |
|  - /login           - file validation   - results view      - /report/<id>/pdf    |
|  - /logout                               - assessment       - /settings           |
+--------------------------+---------------------------+----------------------------+
                           |                           |
                           |                           |
                           v                           v
+---------------------------------------+   +---------------------------------------+
|        FILE VALIDATION LAYER          |   |          REPORTING LAYER              |
|---------------------------------------|   |---------------------------------------|
| - .py extension check                 |   | - ReportLab PDF generator             |
| - size limit (1 MB)                   |   | - Scan summary + findings table       |
| - secure_filename()                   |   | - Severity summary + assessment       |
| - isolated uploads/ storage           |   | - Download as attachment              |
| - static analysis only (NO EXECUTION) |   +-------------------+-------------------+
+--------------------------+------------+                       |
                           |                                    |
                           v                                    |
+-----------------------------------------------------------------------------------+
|                         SOURCE CODE ANALYSIS ENGINE                               |
|                               scanner/__init__.py                                 |
|-----------------------------------------------------------------------------------|
|                                                                                   |
|   +-----------------------------+      +--------------------------------------+   |
|   |   Custom AST Scanner        |      |          Bandit Scanner              |   |
|   |   custom_scanner.py         |      |          bandit_scanner.py            |   |
|   |-----------------------------|      |--------------------------------------|   |
|   | - ast.parse()               |      | - Bandit Python API                  |   |
|   | - hardcoded secrets         |      | - known insecure patterns            |   |
|   | - SQL injection patterns    |      | - severity/confidence mapping        |   |
|   | - eval()/exec()             |      | - issue text + line numbers          |   |
|   | - insecure subprocess       |      +--------------------------------------+   |
|   | - weak hashes (MD5/SHA1)    |                        |                         |
|   | - debug mode                |                        |                         |
|   | - insecure temp files       |                        |                         |
|   +--------------+--------------+                        |                         |
|                  |                                       |                         |
|                  +-------------------+-------------------+                         |
|                                      v                                             |
|                    +------------------------------------------+                    |
|                    |      Recommendation / Consolidation       |                    |
|                    |      recommendation_engine.py             |                    |
|                    |------------------------------------------|                    |
|                    | - normalize severities                   |                    |
|                    | - deduplicate findings                   |                    |
|                    | - calculate risk score                   |                    |
|                    | - build final assessment                 |                    |
|                    +-------------------+----------------------+                    |
|                                        |                                           |
+----------------------------------------+-------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                                 SQLite DATABASE                                   |
|                              database/securecode.db                               |
|-----------------------------------------------------------------------------------|
| users(id, username, email, password_hash, created_at)                            |
| scans(id, user_id, filename, stored_filename, scan_date, counts, risk_score...)  |
| findings(id, scan_id, vuln_name, severity, line, snippet, description, ...)      |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                                WEB DASHBOARD UI                                   |
|-----------------------------------------------------------------------------------|
| Dashboard | Upload | Scan Results | Scan History | PDF Report | Settings          |
| Bootstrap 5 + custom dark cybersecurity theme + Chart.js                          |
+-----------------------------------------------------------------------------------+
```

## Workflow

```text
User
  -> Login/Register
  -> Upload .py file
  -> Flask validates file (type/size/name)
  -> File stored safely in uploads/ (not executed)
  -> Scanner runs:
       1. Custom AST rules
       2. Bandit static analysis
  -> Findings consolidated + severity classified
  -> Recommendations/secure examples attached
  -> Scan + findings saved to SQLite
  -> Dashboard/Results pages display report
  -> User downloads PDF report
```

## Security Controls

- Static analysis only (no execution of uploaded code)
- Upload extension and size validation
- Secure filename handling
- Password hashing
- Session-based authentication
- Per-user scan/report access checks
- Isolated folders for uploads and generated reports
