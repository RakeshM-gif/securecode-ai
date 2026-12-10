"""
SECURE SAMPLE (for SecureCode AI testing comparison)
This file demonstrates safer coding patterns.
"""

import ast
import hashlib
import os
import sqlite3


def get_db_password():
    # Environment-based secret handling (secure pattern)
    password = os.environ.get("APP_DB_PASSWORD")
    if not password:
        raise RuntimeError("APP_DB_PASSWORD environment variable is not set.")
    return password


def get_user_by_name(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    # Parameterized SQL query (secure pattern)
    query = "SELECT id, username, email FROM users WHERE username = ?"
    cursor.execute(query, (username,))

    result = cursor.fetchone()
    conn.close()
    return result


def calculate_expression(user_input):
    # Safe alternative to eval for literal values (secure pattern)
    # Accepts only Python literals like numbers, strings, lists, dicts, tuples.
    return ast.literal_eval(user_input)


def hash_password(password):
    # Modern secure hashing example (secure pattern)
    # For real password storage, prefer a password hashing library like Werkzeug/bcrypt/Argon2.
    salt = os.environ.get("APP_PASSWORD_SALT", "demo-salt")
    return hashlib.sha256(f"{salt}:{password}".encode("utf-8")).hexdigest()


if __name__ == "__main__":
    # Safe demo flow (no hardcoded secrets, no eval, no unsafe SQL formatting)
    _ = get_db_password  # shows intended secret-loading pattern
    name = input("Enter username: ")
    print(get_user_by_name(name))
    expr = input("Enter Python literal (e.g., 10 or [1,2,3]): ")
    print(calculate_expression(expr))
    print(hash_password("example-input"))
