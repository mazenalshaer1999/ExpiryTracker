
import sqlite3
from datetime import datetime, timezone


DB_NAME = "certificates.db"


def get_days_remaining(expiry_date):

    expiry = datetime.fromisoformat(
        expiry_date.replace("Z", "+00:00")
    )

    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)

    today = datetime.now(timezone.utc)

    return (expiry - today).days


def create_alerts_table():

    connection = sqlite3.connect(DB_NAME)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            serial_number TEXT NOT NULL,
            domain TEXT,
            alert_type TEXT NOT NULL,
            message TEXT NOT NULL,
            expiry_date TEXT NOT NULL,
            created_at TEXT NOT NULL,
            is_read INTEGER DEFAULT 0,
            UNIQUE(serial_number, alert_type, expiry_date)
        )
    """)

    connection.commit()
    connection.close()


def monitor_certificates():

    create_alerts_table()

    connection = sqlite3.connect(DB_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT serial_number, domain, expiry_date
        FROM certificates
        WHERE domain IS NOT NULL
    """)

    certificates = cursor.fetchall()

    new_alerts = 0

    for serial_number, domain, expiry_date in certificates:

        if not expiry_date:
            continue

        try:
            days = get_days_remaining(expiry_date)
        except (ValueError, TypeError):
            continue

        if days < 0:
            alert_type = "Expired"
            message = f"Certificate for {domain} has expired."

        elif days <= 1:
            alert_type = "Critical"
            message = f"Certificate for {domain} expires within 1 day."

        elif days <= 7:
            alert_type = "Urgent"
            message = f"Certificate for {domain} expires within 7 days."

        elif days <= 30:
            alert_type = "Warning"
            message = f"Certificate for {domain} expires within 30 days."

        else:
            continue

        cursor.execute("""
            INSERT OR IGNORE INTO alerts (
                serial_number,
                domain,
                alert_type,
                message,
                expiry_date,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            str(serial_number),
            domain,
            alert_type,
            message,
            expiry_date,
            datetime.now(timezone.utc).isoformat()
        ))

        if cursor.rowcount > 0:
            new_alerts += 1

    connection.commit()
    connection.close()

    return new_alerts


def get_alerts():

    create_alerts_table()

    connection = sqlite3.connect(DB_NAME)

    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            domain,
            alert_type,
            message,
            expiry_date,
            created_at,
            is_read
        FROM alerts
        ORDER BY
            CASE alert_type
                WHEN 'Expired' THEN 1
                WHEN 'Critical' THEN 2
                WHEN 'Urgent' THEN 3
                WHEN 'Warning' THEN 4
                ELSE 5
            END,
            expiry_date ASC
    """)

    alerts = cursor.fetchall()

    connection.close()

    return alerts


def mark_alert_as_read(alert_id):

    connection = sqlite3.connect(DB_NAME)

    connection.execute("""
        UPDATE alerts
        SET is_read = 1
        WHERE id = ?
    """, (alert_id,))

    connection.commit()
    connection.close()


if __name__ == "__main__":

    count = monitor_certificates()

    print(f"Monitoring completed. New alerts: {count}")
