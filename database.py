import sqlite3
from datetime import datetime
from pathlib import Path

from werkzeug.security import generate_password_hash

from config import Config


def get_db_connection():
    Config.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db():
    conn = get_db_connection()
    cur = conn.cursor()

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            stored_filename TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            total_vulnerabilities INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            info_count INTEGER NOT NULL DEFAULT 0,
            scan_status TEXT NOT NULL DEFAULT 'Completed',
            risk_score INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            vulnerability_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            line_number INTEGER NOT NULL,
            code_snippet TEXT NOT NULL,
            description TEXT NOT NULL,
            impact TEXT NOT NULL,
            recommendation TEXT NOT NULL,
            secure_example TEXT NOT NULL,
            source_tool TEXT NOT NULL DEFAULT 'Custom Rule',
            FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
        )
        """
    )

    cur.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)")

    conn.commit()
    conn.close()


def create_user(username, email, password):
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (
                username.strip(),
                email.strip().lower(),
                generate_password_hash(password),
                datetime.utcnow().isoformat(timespec="seconds"),
            ),
        )
        conn.commit()
        return True, None
    except sqlite3.IntegrityError as exc:
        msg = str(exc).lower()
        if "username" in msg:
            return False, "Username already exists."
        if "email" in msg:
            return False, "Email already exists."
        return False, "Account could not be created."
    finally:
        conn.close()


def get_user_by_username(username):
    conn = get_db_connection()
    user = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (username.strip(),),
    ).fetchone()
    conn.close()
    return user


def get_user_by_id(user_id):
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return user


def update_password(user_id, new_password_hash):
    conn = get_db_connection()
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (new_password_hash, user_id),
    )
    conn.commit()
    conn.close()


def create_scan(user_id, filename, stored_filename):
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO scans (
            user_id, filename, stored_filename, scan_date, scan_status
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            user_id,
            filename,
            stored_filename,
            datetime.utcnow().isoformat(timespec="seconds"),
            "Completed",
        ),
    )
    scan_id = cur.lastrowid
    conn.commit()
    conn.close()
    return scan_id


def save_findings(scan_id, findings, summary):
    conn = get_db_connection()
    cur = conn.cursor()

    for f in findings:
        cur.execute(
            """
            INSERT INTO findings (
                scan_id, vulnerability_name, severity, line_number, code_snippet,
                description, impact, recommendation, secure_example, source_tool
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                f["vulnerability_name"],
                f["severity"],
                f["line_number"],
                f["code_snippet"],
                f["description"],
                f["impact"],
                f["recommendation"],
                f["secure_example"],
                f.get("source_tool", "Custom Rule"),
            ),
        )

    cur.execute(
        """
        UPDATE scans
        SET total_vulnerabilities = ?,
            critical_count = ?,
            high_count = ?,
            medium_count = ?,
            low_count = ?,
            info_count = ?,
            risk_score = ?,
            scan_status = ?
        WHERE id = ?
        """,
        (
            summary["total"],
            summary["critical"],
            summary["high"],
            summary["medium"],
            summary["low"],
            summary["info"],
            summary["risk_score"],
            "Completed",
            scan_id,
        ),
    )

    conn.commit()
    conn.close()


def get_scan_by_id(scan_id, user_id):
    conn = get_db_connection()
    scan = conn.execute(
        "SELECT * FROM scans WHERE id = ? AND user_id = ?",
        (scan_id, user_id),
    ).fetchone()
    conn.close()
    return scan


def get_findings_for_scan(scan_id, user_id):
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT f.*
        FROM findings f
        JOIN scans s ON s.id = f.scan_id
        WHERE f.scan_id = ? AND s.user_id = ?
        ORDER BY
            CASE f.severity
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                WHEN 'Low' THEN 4
                ELSE 5
            END,
            f.line_number ASC
        """,
        (scan_id, user_id),
    ).fetchall()
    conn.close()
    return rows


def get_user_scans(user_id, limit=None):
    conn = get_db_connection()
    query = """
        SELECT *
        FROM scans
        WHERE user_id = ?
        ORDER BY datetime(scan_date) DESC, id DESC
    """
    params = [user_id]
    if limit:
        query += " LIMIT ?"
        params.append(limit)
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return rows


def get_dashboard_stats(user_id):
    conn = get_db_connection()
    stats = conn.execute(
        """
        SELECT
            COUNT(*) AS total_scans,
            COALESCE(SUM(total_vulnerabilities), 0) AS total_vulnerabilities,
            COALESCE(SUM(critical_count), 0) AS critical_count,
            COALESCE(SUM(high_count), 0) AS high_count,
            COALESCE(SUM(medium_count), 0) AS medium_count,
            COALESCE(SUM(low_count), 0) AS low_count,
            COALESCE(SUM(info_count), 0) AS info_count
        FROM scans
        WHERE user_id = ?
        """,
        (user_id,),
    ).fetchone()
    conn.close()
    return stats


def get_recent_findings(user_id, limit=5):
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT f.vulnerability_name, f.severity, f.line_number, s.filename, s.scan_date, s.id AS scan_id
        FROM findings f
        JOIN scans s ON s.id = f.scan_id
        WHERE s.user_id = ?
        ORDER BY datetime(s.scan_date) DESC, f.id DESC
        LIMIT ?
        """,
        (user_id, limit),
    ).fetchall()
    conn.close()
    return rows
