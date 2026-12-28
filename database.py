import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL UNIQUE,
    file_extension TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL,
    md5 TEXT NOT NULL,
    sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL REFERENCES evidence (evidence_id),
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    observed_sha256 TEXT,
    logged_at TEXT NOT NULL
);
"""


@contextmanager
def open_database(database_path):
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def create_tables(database_path):
    with open_database(database_path) as connection:
        connection.executescript(SCHEMA)


def add_audit_entry(connection, evidence_id, action, result, observed_sha256, logged_at):
    connection.execute(
        "INSERT INTO audit_log (evidence_id, action, result, observed_sha256, logged_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (evidence_id, action, result, observed_sha256, logged_at),
    )


def add_evidence(database_path, record):
    with open_database(database_path) as connection:
        connection.execute(
            "INSERT INTO evidence (evidence_id, original_filename, stored_filename, "
            "file_extension, file_size, uploaded_at, md5, sha256) "
            "VALUES (:evidence_id, :original_filename, :stored_filename, "
            ":file_extension, :file_size, :uploaded_at, :md5, :sha256)",
            record,
        )
        add_audit_entry(
            connection,
            record["evidence_id"],
            "UPLOAD",
            "RECORDED",
            record["sha256"],
            record["uploaded_at"],
        )


def record_verification(database_path, evidence_id, result, observed_sha256, logged_at):
    with open_database(database_path) as connection:
        add_audit_entry(
            connection, evidence_id, "VERIFICATION", result, observed_sha256, logged_at
        )


def find_evidence(database_path, search_term=""):
    with open_database(database_path) as connection:
        return connection.execute(
            "SELECT * FROM evidence "
            "WHERE instr(lower(original_filename), lower(?)) > 0 "
            "OR instr(lower(evidence_id), lower(?)) > 0 "
            "OR ? = '' "
            "ORDER BY uploaded_at DESC, rowid DESC",
            (search_term, search_term, search_term),
        ).fetchall()


def get_evidence(database_path, evidence_id):
    with open_database(database_path) as connection:
        return connection.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()


def get_audit_history(database_path, evidence_id):
    with open_database(database_path) as connection:
        return connection.execute(
            "SELECT * FROM audit_log WHERE evidence_id = ? ORDER BY log_id DESC",
            (evidence_id,),
        ).fetchall()


def get_statistics(database_path):
    with open_database(database_path) as connection:
        return connection.execute(
            "SELECT "
            "(SELECT COUNT(*) FROM evidence) AS total_items, "
            "(SELECT COALESCE(SUM(file_size), 0) FROM evidence) AS total_size, "
            "(SELECT COUNT(*) FROM audit_log WHERE action = 'VERIFICATION') AS total_checks, "
            "(SELECT COUNT(*) FROM audit_log WHERE log_id IN "
            "(SELECT MAX(log_id) FROM audit_log GROUP BY evidence_id) "
            "AND result IN ('WARNING', 'ERROR')) AS needs_attention"
        ).fetchone()
