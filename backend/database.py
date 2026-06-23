import sqlite3

DATABASE_NAME = "sentinelwave.db"


def connect_db():

    connection = sqlite3.connect(DATABASE_NAME)

    connection.row_factory = sqlite3.Row

    return connection


def create_tables():

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            title TEXT NOT NULL,

            message TEXT NOT NULL,

            level TEXT NOT NULL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packet_logs (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            log TEXT NOT NULL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE NOT NULL,

            password TEXT NOT NULL,

            role TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT NOT NULL,

            action TEXT NOT NULL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""

        CREATE TABLE IF NOT EXISTS scan_history (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            target TEXT NOT NULL,

            scan_type TEXT NOT NULL,

            host_status TEXT NOT NULL,

            open_ports INTEGER NOT NULL,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )

    """)

    connection.commit()

    connection.close()


def insert_alert(title, message, level):

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        INSERT INTO alerts (
            title,
            message,
            level
        )

        VALUES (?, ?, ?)

    """, (title, message, level))

    connection.commit()

    connection.close()


def get_recent_alerts(limit=10):

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *
        FROM alerts

        ORDER BY created_at DESC

        LIMIT ?

    """, (limit,))

    alerts = cursor.fetchall()

    connection.close()

    return alerts


def create_user(username, password, role):

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        INSERT INTO users (
            username,
            password,
            role
        )

        VALUES (?, ?, ?)

    """, (username, password, role))

    connection.commit()

    connection.close()


def get_user(username):

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *
        FROM users

        WHERE username = ?

    """, (username,))

    user = cursor.fetchone()

    connection.close()

    return user


def get_all_users():

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        SELECT id, username, role
        FROM users

        ORDER BY id DESC

    """)

    users = cursor.fetchall()

    connection.close()

    return users


def insert_audit_log(username, action):

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        INSERT INTO audit_logs (
            username,
            action
        )

        VALUES (?, ?)

    """, (username, action))

    connection.commit()

    connection.close()


def get_audit_logs():

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *
        FROM audit_logs

        ORDER BY created_at DESC

    """)

    logs = cursor.fetchall()

    connection.close()

    return logs

def insert_scan_history(
    target,
    scan_type,
    host_status,
    open_ports,
    scan_results
):
    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        INSERT INTO scan_history (

            target,
            scan_type,
            host_status,
            open_ports,
            scan_results

        )

        VALUES (?, ?, ?, ?, ?)

    """, (

        target,
        scan_type,
        host_status,
        open_ports,
        scan_results

    ))

    connection.commit()

    connection.close()


def get_scan_history():

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *
        FROM scan_history

        ORDER BY created_at DESC

    """)

    scans = cursor.fetchall()

    connection.close()

    return scans

def get_scan_by_id(scan_id):

    connection = connect_db()

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *
        FROM scan_history

        WHERE id = ?

    """, (scan_id,))

    scan = cursor.fetchone()

    connection.close()

    return scan