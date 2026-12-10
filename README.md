# SecureCode AI

## Intelligent Source Code Vulnerability Detection and Recommendation Platform

SecureCode AI is a web-based cybersecurity prototype that scans uploaded Python source code for common security vulnerabilities using **static analysis only**. It combines:

- **Bandit** (Python security linter) for known insecure patterns
- **Custom AST-based rules** for project-specific vulnerability detection
- A **Flask** dashboard for scan management and reporting
- **SQLite** for users, scans, and findings
- **ReportLab** for downloadable PDF security reports

> This project is designed for a B.E. CSE (Cyber Security) Product Development Lab demonstration.

---

## Features

### Implemented modules
- **Authentication**: Register, login, logout, password hashing (Werkzeug), session-based access control
- **Dashboard**: Total scans, total vulnerabilities, severity counts, chart, recent scans/findings
- **Source code upload**: multi-language file validation (`.py`, `.js`, `.php`, `.java`), size limit, safe filename storage
- **Vulnerability detection engine**:
  - Hardcoded passwords/secrets/API keys
  - SQL injection patterns / unsafe query construction
  - Unsafe `eval()` / `exec()`
  - Insecure subprocess/command execution
  - Weak cryptographic hashes (MD5/SHA1)
  - Debug mode enabled / risky config patterns
  - Insecure temporary file usage (`mktemp`) (Python deep scan)
- **Classification**: Critical / High / Medium / Low / Informational
- **Recommendation engine**: Explanation, impact, remediation, secure code example
- **Scan history**: Previous scans with timestamps and severity counts
- **PDF report generation**: Downloadable per-scan security report
- **Settings**: Profile info and password change

---

## Tech Stack

- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js (CDN)
- **Backend**: Python, Flask
- **Security Analysis**: Bandit + custom Python AST rules
- **Database**: SQLite
- **PDF**: ReportLab

---

## Project Structure

```text
securecode-ai/
    app.py
    config.py
    requirements.txt
    database.py
    scanner/
        __init__.py
        bandit_scanner.py
        custom_scanner.py
        vulnerability_rules.py
        recommendation_engine.py
    reports/
        __init__.py
        pdf_generator.py
    templates/
        base.html
        login.html
        register.html
        dashboard.html
        upload.html
        scan_results.html
        scan_history.html
        settings.html
        error.html
    static/
        css/
            style.css
        js/
            dashboard.js
        images/
    uploads/
    generated_reports/
    database/
    sample_files/
        vulnerable_sample.py
        secure_sample.py
    README.md
```

---

## Security Design (Important)

This prototype follows safe static-analysis practices:

- **Uploaded code is NEVER executed**
- **No `subprocess` execution of uploaded files**
- Only `.py` files are accepted
- File size limit: **1 MB**
- Filenames are sanitized (`werkzeug.utils.secure_filename`)
- Uploaded files are stored in an isolated `uploads/` folder
- Passwords are stored as secure hashes (Werkzeug)
- Auth-protected routes require login session
- Users can only access their own scans/reports

> Note: Static analysis cannot guarantee complete security. It may miss context-specific/runtime issues and can produce false positives.

---

## Local Setup (Windows)

### 1. Open PowerShell in the project folder
```powershell
cd "C:\Users\Rakesh\OneDrive\Documents\Default Project\securecode-ai"
```

### 2. Create virtual environment
```powershell
python -m venv venv
```

### 3. Activate virtual environment
```powershell
venv\Scripts\activate
```

### 4. Install dependencies
```powershell
pip install -r requirements.txt
```

### 5. Run the application
```powershell
python app.py
```

### 6. Open in browser
```text
http://127.0.0.1:5000
```

---

## If `python` is not recognized (Windows)

If you see an error like `Python was not found`, use one of these:

- Install Python from https://www.python.org/downloads/ and check **"Add Python to PATH"** during installation
- Or use the Python launcher if installed:
  ```powershell
  py -m venv venv
  ```

Then activate the venv and continue with the same steps.

---

## How to Use (Demo Flow)

1. Register a new user account
2. Log in
3. Go to **Scan Code**
4. Upload `sample_files/vulnerable_sample.py`
5. View scan results (severity, line numbers, explanation, recommendation)
6. Download the PDF report
7. Upload `sample_files/secure_sample.py` and compare results
8. Open **Scan History** to view previous scans

---

## Sample Test Files

### `sample_files/vulnerable_sample.py` (intentional issues)
Includes:
- Hardcoded test password
- Unsafe `eval()` usage
- SQL query built using unsafe string formatting (`%s`)
- Weak MD5 hash usage

### `sample_files/secure_sample.py` (safer patterns)
Includes:
- Environment-based secret handling pattern
- Parameterized SQL query (`?` placeholder)
- Safe literal parsing using `ast.literal_eval()`
- SHA-256 hashing example

---

## Test Cases and Expected Results

| Test Case | Input File | Expected Result |
|---|---|---|
| TC1 - Hardcoded password detection | `vulnerable_sample.py` | Detects hardcoded password/secret finding with line number |
| TC2 - SQL injection pattern detection | `vulnerable_sample.py` | Detects SQL injection risk from unsafe query formatting |
| TC3 - Unsafe eval detection | `vulnerable_sample.py` | Detects `eval()` usage as Critical/High-risk issue |
| TC4 - Weak crypto detection | `vulnerable_sample.py` | Detects MD5 weak hash usage |
| TC5 - Secure sample comparison | `secure_sample.py` | No findings for the above insecure patterns (or significantly reduced findings) |
| TC6 - File validation | non-`.py` file | Upload rejected with error message |
| TC7 - Large file validation | file > 1 MB | Upload rejected |
| TC8 - Auth protection | access dashboard while logged out | Redirected to login |
| TC9 - PDF report generation | completed scan | PDF downloads successfully with summary and findings |
| TC10 - Scan history | after multiple scans | Scans listed with timestamps and counts |

### Manual verification checklist
- [ ] Vulnerable sample shows multiple findings
- [ ] Findings include line numbers and code snippets
- [ ] Each finding includes recommendation and secure example
- [ ] Secure sample does not report the same vulnerable patterns
- [ ] Dashboard counts update after scans
- [ ] PDF report opens and contains scan details
- [ ] User cannot view another user's scan/report

---

## Screenshots (for project report)

Capture these screens for your documentation/evaluation:

1. Login page
2. Registration page
3. Dashboard (with stats and chart)
4. Upload page (before scan)
5. Scan results page (vulnerable sample)
6. Expanded finding details (code + recommendation)
7. Scan history page
8. PDF report opened in PDF viewer
9. Settings page

### Suggested screenshot folder (optional)
You can create a folder like:
```text
securecode-ai/screenshots/
```
and save images as:
- `01-login.png`
- `02-register.png`
- `03-dashboard.png`
- `04-upload.png`
- `05-scan-results-vulnerable.png`
- `06-finding-details.png`
- `07-history.png`
- `08-pdf-report.png`
- `09-settings.png`

---

## Notes / Limitations (Good to mention in viva)

- Supports **Python (.py)** files only in this prototype
- Static analysis only (no dynamic/runtime testing)
- Bandit/custom rules detect common patterns, not all vulnerabilities
- No claim of "100% secure" when scan returns zero findings
- Designed as an educational prototype, not a production-grade SAST platform

---

## Future Enhancements

- Multi-language scanning (JavaScript, PHP, Java)
- OWASP mapping (CWE/OWASP Top 10 tags)
- Admin panel and role-based access
- Scan export in JSON/CSV
- CI/CD integration and API endpoints
- Docker deployment

---

## License / Academic Use

This project is created for academic demonstration in a Product Development Lab.
Use responsibly and scan only code you own or have permission to analyze.
