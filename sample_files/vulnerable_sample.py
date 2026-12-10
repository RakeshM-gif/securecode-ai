"""
VULNERABLE SAMPLE (for SecureCode AI testing only)
This file intentionally contains insecure patterns.
DO NOT use this code in real applications.
"""

import hashlib
import sqlite3


# Hardcoded test password (vulnerability)
DB_PASSWORD = "test123"
API_KEY = "AKIA_TEST_SECRET_123456"


def get_user_by_name(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    # SQL query construction using unsafe string formatting (vulnerability)
    query = "SELECT id, username, email FROM users WHERE username = '%s'" % username
    cursor.execute(query)

    result = cursor.fetchone()
    conn.close()
    return result


def calculate_expression(user_input):
    # Unsafe eval usage (vulnerability)
    return eval(user_input)


def hash_password(password):
    # Weak hash usage (vulnerability)
    return hashlib.md5(password.encode()).hexdigest()


if __name__ == "__main__":
    # Example unsafe usage for testing scanner detection
    print("DB password:", DB_PASSWORD)
    name = input("Enter username: ")
    print(get_user_by_name(name))
    expr = input("Enter expression: ")
    print(calculate_expression(expr))
    print(hash_password("admin123"))
