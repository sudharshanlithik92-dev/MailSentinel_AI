
import sqlite3
from datetime import datetime

DATABASE_NAME = "mailsentinel.db"


def get_connection():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS investigations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT UNIQUE NOT NULL,
            filename TEXT,
            sender TEXT,
            receiver TEXT,
            subject TEXT,
            email_hash TEXT,
            ml_classification TEXT,
            phishing_probability REAL,
            url_risk_score INTEGER,
            header_risk_score INTEGER,
            investigation_date TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_investigation(data):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO investigations (
            case_id, filename, sender, receiver, subject,
            email_hash, ml_classification, phishing_probability,
            url_risk_score, header_risk_score, investigation_date
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        data.get("case_id"),
        data.get("filename"),
        data.get("sender"),
        data.get("receiver"),
        data.get("subject"),
        data.get("email_hash"),
        data.get("ml_classification"),
        data.get("phishing_probability"),
        data.get("url_risk_score"),
        data.get("header_risk_score"),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_all_investigations():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM investigations
        ORDER BY id DESC
    """)

    records = [dict(row) for row in cursor.fetchall()]
    conn.close()

    return records


def get_investigation(case_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT * FROM investigations WHERE case_id = ?",
        (case_id,)
    )

    record = cursor.fetchone()
    conn.close()

    return dict(record) if record else None
