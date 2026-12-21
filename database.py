import sqlite3

DB_NAME = "certificates.db"

EXTRA_COLUMNS = (
    "domain", "san_domains", "fingerprint",
    "tls_version", "cipher", "last_scanned",
)


def init_db(db_name=DB_NAME):
    """Create the certificates table, and add any missing columns."""
    connection = sqlite3.connect(db_name)
    with connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS certificates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                subject TEXT NOT NULL,
                issuer TEXT NOT NULL,
                serial_number TEXT UNIQUE NOT NULL,
                expiry_date TEXT NOT NULL,
                days_remaining INTEGER NOT NULL,
                status TEXT NOT NULL
            )
        """)
        existing = [
            row[1] for row in
            connection.execute("PRAGMA table_info(certificates)")
        ]
        for column in EXTRA_COLUMNS:
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE certificates ADD COLUMN {column} TEXT"
                )
    connection.close()
