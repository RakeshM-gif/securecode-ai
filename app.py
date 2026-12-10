import os
import uuid
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, url_for, session,
    flash, send_file, abort
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config
from database import (
    init_db, create_user, get_user_by_username, get_user_by_id,
    create_scan, save_findings, get_scan_by_id, get_findings_for_scan,
    get_user_scans, get_dashboard_stats, get_recent_findings, update_password
)
from scanner import scan_source_file
from reports import generate_pdf_report
from scanner.recommendation_engine import build_security_assessment, risk_level_from_summary


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Ensure required folders exist
    for folder in [app.config["UPLOAD_FOLDER"], app.config["REPORT_FOLDER"], app.config["SAMPLE_FOLDER"], app.config["DATABASE_PATH"].parent]:
        Path(folder).mkdir(parents=True, exist_ok=True)

    init_db()

    # -----------------------------
    # Helpers
    # -----------------------------
    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id"):
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)
        return wrapped

    def allowed_file(filename):
        ext = Path(filename).suffix.lower()
        return ext in app.config["ALLOWED_EXTENSIONS"]

    def allowed_extensions_label():
        exts = sorted(app.config["ALLOWED_EXTENSIONS"])
        return ", ".join(exts)

    def get_current_user():
        uid = session.get("user_id")
        if not uid:
            return None
        return get_user_by_id(uid)

    @app.context_processor
    def inject_globals():
        return {
            "current_user": get_current_user(),
            "app_name": "SecureCode AI",
            "current_year": datetime.utcnow().year,
        }

    @app.template_filter("format_dt")
    def format_dt(value):
        if not value:
            return "-"
        try:
            dt = datetime.fromisoformat(value)
            return dt.strftime("%d %b %Y, %H:%M UTC")
        except Exception:
            return value

    @app.template_filter("severity_badge")
    def severity_badge(severity):
        mapping = {
            "Critical": "danger",
            "High": "warning-orange",
            "Medium": "warning",
            "Low": "info",
            "Informational": "secondary",
        }
        return mapping.get(severity, "secondary")

    # -----------------------------
    # Auth routes
    # -----------------------------
    @app.route("/")
    def index():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            errors = []
            if len(username) < 3 or len(username) > 30:
                errors.append("Username must be between 3 and 30 characters.")
            if not username.replace("_", "").replace("-", "").isalnum():
                errors.append("Username may contain letters, numbers, hyphens, and underscores only.")
            if "@" not in email or "." not in email or len(email) > 120:
                errors.append("Please enter a valid email address.")
            if len(password) < 8:
                errors.append("Password must be at least 8 characters long.")
            if password != confirm_password:
                errors.append("Passwords do not match.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("register.html", username=username, email=email)

            ok, err = create_user(username, email, password)
            if not ok:
                flash(err, "danger")
                return render_template("register.html", username=username, email=email)

            flash("Account created successfully. Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""

            if not username or not password:
                flash("Username and password are required.", "danger")
                return render_template("login.html", username=username)

            user = get_user_by_username(username)
            if not user or not check_password_hash(user["password_hash"], password):
                flash("Invalid username or password.", "danger")
                return render_template("login.html", username=username)

            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session.permanent = False
            flash(f"Welcome back, {user['username']}!", "success")

            next_url = request.args.get("next")
            if next_url and next_url.startswith("/"):
                return redirect(next_url)
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout")
    @login_required
    def logout():
        session.clear()
        flash("You have been logged out securely.", "success")
        return redirect(url_for("login"))

    # -----------------------------
    # Dashboard
    # -----------------------------
    @app.route("/dashboard")
    @login_required
    def dashboard():
        user_id = session["user_id"]
        stats = get_dashboard_stats(user_id)
        recent_scans = get_user_scans(user_id, limit=5)
        recent_findings = get_recent_findings(user_id, limit=5)

        # Chart data (severity distribution)
        chart_data = {
            "labels": ["Critical", "High", "Medium", "Low", "Informational"],
            "values": [
                int(stats["critical_count"] or 0),
                int(stats["high_count"] or 0),
                int(stats["medium_count"] or 0),
                int(stats["low_count"] or 0),
                int(stats["info_count"] or 0),
            ],
        }

        return render_template(
            "dashboard.html",
            stats=stats,
            recent_scans=recent_scans,
            recent_findings=recent_findings,
            chart_data=chart_data,
            active_page="dashboard",
        )

    # -----------------------------
    # Upload / Scan
    # -----------------------------
    @app.route("/upload", methods=["GET", "POST"])
    @login_required
    def upload():
        if request.method == "POST":
            if "source_file" not in request.files:
                flash("No file part found in the request.", "danger")
                return redirect(request.url)

            file = request.files["source_file"]
            if not file or file.filename == "":
                flash(f"Please select a source code file to scan ({allowed_extensions_label()}).", "danger")
                return redirect(request.url)

            original_name = file.filename
            ext = Path(original_name).suffix.lower()
            if not allowed_file(original_name):
                flash(f"Unsupported file type. Allowed file types: {allowed_extensions_label()}.", "danger")
                return redirect(request.url)

            safe_name = secure_filename(original_name)
            if not safe_name:
                flash("Invalid file name.", "danger")
                return redirect(request.url)

            # Ensure sanitized filename keeps a valid extension
            if Path(safe_name).suffix.lower() not in app.config["ALLOWED_EXTENSIONS"]:
                safe_name = f"{Path(safe_name).stem or 'upload'}{ext}"

            # Read content size safely
            file.stream.seek(0, os.SEEK_END)
            size = file.stream.tell()
            file.stream.seek(0)
            if size > app.config["MAX_CONTENT_LENGTH"]:
                flash("File is too large. Maximum allowed size is 1 MB.", "danger")
                return redirect(request.url)
            if size == 0:
                flash("The selected file is empty.", "danger")
                return redirect(request.url)

            unique_name = f"{session['user_id']}_{uuid.uuid4().hex}_{safe_name}"
            stored_path = Path(app.config["UPLOAD_FOLDER"]) / unique_name
            file.save(stored_path)

            # Extra safety: confirm it's a plain text file (best-effort)
            try:
                stored_path.read_text(encoding="utf-8", errors="strict")
            except Exception:
                # allow latin-1 fallback but still treat as text
                try:
                    stored_path.read_text(encoding="latin-1", errors="replace")
                except Exception:
                    stored_path.unlink(missing_ok=True)
                    flash("Could not read the uploaded file as text. Please upload a valid source code text file.", "danger")
                    return redirect(request.url)

            # Create scan record and run static analysis (never execute the file)
            scan_id = create_scan(session["user_id"], safe_name, unique_name)
            try:
                findings, summary = scan_source_file(stored_path)
                save_findings(scan_id, findings, summary)
            except Exception:
                # Keep the app stable; record a failed scan state.
                from database import get_db_connection
                conn = get_db_connection()
                conn.execute("UPDATE scans SET scan_status = ? WHERE id = ? AND user_id = ?", ("Failed", scan_id, session["user_id"]))
                conn.commit()
                conn.close()
                flash("An error occurred while scanning the file. Please try another valid Python file.", "danger")
                return redirect(url_for("history"))

            # Flash engine notes if any (non-fatal)
            for err in summary.get("engine_errors", []):
                flash(f"Scanner note: {err}", "warning")

            if summary["total"] == 0:
                flash("Scan completed. No vulnerabilities were detected by the configured rules. This does not guarantee the code is fully secure.", "success")
            else:
                flash(f"Scan completed. {summary['total']} potential issue(s) detected. Review findings for context and false positives.", "warning")

            return redirect(url_for("scan_results", scan_id=scan_id))

        return render_template("upload.html", active_page="upload", allowed_exts=allowed_extensions_label())

    @app.route("/scan/<int:scan_id>")
    @login_required
    def scan_results(scan_id):
        scan = get_scan_by_id(scan_id, session["user_id"])
        if not scan:
            abort(404)
        findings = get_findings_for_scan(scan_id, session["user_id"])

        summary = {
            "total": scan["total_vulnerabilities"],
            "critical": scan["critical_count"],
            "high": scan["high_count"],
            "medium": scan["medium_count"],
            "low": scan["low_count"],
            "info": scan["info_count"],
            "risk_score": scan["risk_score"],
        }
        summary["risk_level"] = risk_level_from_summary(summary)
        assessment = build_security_assessment(summary)

        return render_template(
            "scan_results.html",
            scan=scan,
            findings=findings,
            summary=summary,
            assessment=assessment,
            active_page="history",
        )

    # -----------------------------
    # History
    # -----------------------------
    @app.route("/history")
    @login_required
    def history():
        scans = get_user_scans(session["user_id"])
        return render_template("scan_history.html", scans=scans, active_page="history")

    # -----------------------------
    # PDF report
    # -----------------------------
    @app.route("/report/<int:scan_id>/download")
    @login_required
    def download_report(scan_id):
        scan = get_scan_by_id(scan_id, session["user_id"])
        if not scan:
            abort(404)
        findings = get_findings_for_scan(scan_id, session["user_id"])

        report_name = f"securecodeai_scan_{scan['id']}_{Path(scan['filename']).stem}.pdf"
        report_path = Path(app.config["REPORT_FOLDER"]) / report_name
        generate_pdf_report(scan, findings, report_path)

        return send_file(
            report_path,
            as_attachment=True,
            download_name=report_name,
            mimetype="application/pdf",
        )

    # -----------------------------
    # Settings
    # -----------------------------
    @app.route("/settings", methods=["GET", "POST"])
    @login_required
    def settings():
        user = get_user_by_id(session["user_id"])
        if not user:
            session.clear()
            return redirect(url_for("login"))

        if request.method == "POST":
            action = request.form.get("action")
            if action == "change_password":
                current_password = request.form.get("current_password") or ""
                new_password = request.form.get("new_password") or ""
                confirm_password = request.form.get("confirm_password") or ""

                if not check_password_hash(user["password_hash"], current_password):
                    flash("Current password is incorrect.", "danger")
                    return redirect(url_for("settings"))
                if len(new_password) < 8:
                    flash("New password must be at least 8 characters long.", "danger")
                    return redirect(url_for("settings"))
                if new_password != confirm_password:
                    flash("New password and confirmation do not match.", "danger")
                    return redirect(url_for("settings"))
                if check_password_hash(user["password_hash"], new_password):
                    flash("New password must be different from the current password.", "warning")
                    return redirect(url_for("settings"))

                update_password(user["id"], generate_password_hash(new_password))
                flash("Password updated successfully.", "success")
                return redirect(url_for("settings"))

            flash("Unknown settings action.", "danger")
            return redirect(url_for("settings"))

        return render_template("settings.html", user=user, active_page="settings")

    # -----------------------------
    # Errors
    # -----------------------------
    @app.errorhandler(404)
    def not_found(e):
        if session.get("user_id"):
            return render_template("error.html", code=404, message="The requested page was not found."), 404
        return redirect(url_for("login"))

    @app.errorhandler(413)
    def too_large(e):
        flash("Uploaded file is too large. Maximum size is 1 MB.", "danger")
        return redirect(url_for("upload"))

    @app.errorhandler(500)
    def server_error(e):
        return render_template("error.html", code=500, message="An internal server error occurred. Please try again."), 500

    return app


app = create_app()

if __name__ == "__main__":
    # Debug should remain off by default for safer local behavior.
    debug_mode = os.environ.get("FLASK_DEBUG") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
