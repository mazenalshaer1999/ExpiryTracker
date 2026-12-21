
import sqlite3
from datetime import datetime, timedelta, timezone

import monitor


def test_monitor_creates_and_marks_alerts(tmp_path, monkeypatch):
    db_path = tmp_path / "monitor.db"
    monkeypatch.setattr(monitor, "DB_NAME", str(db_path))

    connection = sqlite3.connect(db_path)

    connection.execute("""
        CREATE TABLE certificates (
            serial_number TEXT UNIQUE,
            domain TEXT,
            expiry_date TEXT
        )
    """)

    expiry = (
        datetime.now(timezone.utc) + timedelta(days=3)
    ).isoformat()

    connection.execute(
        """
        INSERT INTO certificates
        (serial_number, domain, expiry_date)
        VALUES (?, ?, ?)
        """,
        ("12345", "example.com", expiry)
    )

    connection.commit()
    connection.close()

    count = monitor.monitor_certificates()

    assert count == 1

    alerts = monitor.get_alerts()

    assert len(alerts) == 1
    assert alerts[0][1] == "example.com"
    assert alerts[0][2] == "Urgent"
    assert alerts[0][6] == 0

    alert_id = alerts[0][0]

    monitor.mark_alert_as_read(alert_id)

    updated_alerts = monitor.get_alerts()

    assert updated_alerts[0][6] == 1
