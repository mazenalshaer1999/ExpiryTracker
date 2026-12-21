
import sqlite3

from database import init_db


def test_init_db_creates_certificate_table(tmp_path):
    db_path = tmp_path / "test.db"

    init_db(str(db_path))

    connection = sqlite3.connect(db_path)

    columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(certificates)"
        )
    }

    connection.close()

    expected = {
        "subject",
        "issuer",
        "serial_number",
        "expiry_date",
        "domain",
        "fingerprint",
        "tls_version",
        "cipher",
        "last_scanned"
    }

    assert expected.issubset(columns)
