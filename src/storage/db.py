import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path("data/ids.db")

def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        protocol INTEGER,
        alert TEXT,
        abuse_score INTEGER,
        usage_type TEXT,
        country_code TEXT,
        created_at TEXT
    )
    """)
    conn.commit()
    conn.close()

def insert_event(event: dict):
    conn = get_conn()
    cur = conn.cursor()

    abuse = event.get("abuseipdb") or {}
    score = abuse.get("abuseConfidenceScore")
    usage = abuse.get("usageType")
    cc = abuse.get("countryCode")

    cur.execute("""
    INSERT INTO events (timestamp, src_ip, dst_ip, protocol, alert, abuse_score, usage_type, country_code, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        event.get("timestamp"),
        event.get("src_ip"),
        event.get("dst_ip"),
        event.get("protocol"),
        event.get("alert"),
        score,
        usage,
        cc,
        datetime.utcnow().isoformat()
    ))
    conn.commit()
    conn.close()

def recent_events(limit=200, alert_filter=None):
    conn = get_conn()
    cur = conn.cursor()

    if alert_filter and alert_filter != "ALL":
        cur.execute("""
        SELECT * FROM events WHERE alert = ?
        ORDER BY id DESC LIMIT ?
        """, (alert_filter, limit))
    else:
        cur.execute("""
        SELECT * FROM events
        ORDER BY id DESC LIMIT ?
        """, (limit,))

    rows = cur.fetchall()
    conn.close()
    return rows

def stats():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) AS c FROM events")
    total = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) AS c FROM events WHERE alert='BLOCKLIST_MATCH'")
    block = cur.fetchone()["c"]

    cur.execute("SELECT COUNT(*) AS c FROM events WHERE alert='ABUSEIPDB_MATCH'")
    abuse = cur.fetchone()["c"]

    conn.close()
    return {"total": total, "blocklist": block, "abuseipdb": abuse}

def clear_events():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("DELETE FROM events")
    conn.commit()
    conn.close()
