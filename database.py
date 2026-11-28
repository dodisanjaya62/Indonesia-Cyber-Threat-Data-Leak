import sqlite3
from pathlib import Path
from config import DB_PATH

def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with connect() as con:
        con.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            source_id TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            summary TEXT,
            url TEXT,
            published_at TEXT,
            collected_at TEXT NOT NULL,
            incident_type TEXT,
            sector TEXT,
            location_name TEXT,
            latitude REAL,
            longitude REAL,
            verification_status TEXT DEFAULT 'Belum diverifikasi',
            confidence_note TEXT
        )
        """)
        con.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            cve_id TEXT PRIMARY KEY,
            vendor_project TEXT,
            product TEXT,
            vulnerability_name TEXT,
            date_added TEXT,
            due_date TEXT,
            known_ransomware_use TEXT,
            source_url TEXT,
            collected_at TEXT NOT NULL
        )
        """)
        con.execute("""
        CREATE TABLE IF NOT EXISTS collection_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT,
            started_at TEXT,
            finished_at TEXT,
            records_seen INTEGER DEFAULT 0,
            records_added INTEGER DEFAULT 0,
            status TEXT,
            message TEXT
        )
        """)
        con.commit()

def insert_incident(item):
    with connect() as con:
        cur = con.execute("""
        INSERT OR IGNORE INTO incidents
        (source, source_id, title, summary, url, published_at, collected_at,
         incident_type, sector, location_name, latitude, longitude,
         verification_status, confidence_note)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            item["source"], item["source_id"], item["title"], item["summary"],
            item["url"], item["published_at"], item["collected_at"],
            item["incident_type"], item["sector"], item["location_name"],
            item["latitude"], item["longitude"], item["verification_status"],
            item["confidence_note"]
        ))
        con.commit()
        return cur.rowcount == 1

def upsert_vulnerability(item):
    with connect() as con:
        con.execute("""
        INSERT INTO vulnerabilities
        (cve_id, vendor_project, product, vulnerability_name, date_added,
         due_date, known_ransomware_use, source_url, collected_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
          vendor_project=excluded.vendor_project,
          product=excluded.product,
          vulnerability_name=excluded.vulnerability_name,
          date_added=excluded.date_added,
          due_date=excluded.due_date,
          known_ransomware_use=excluded.known_ransomware_use,
          source_url=excluded.source_url,
          collected_at=excluded.collected_at
        """, tuple(item.values()))
        con.commit()

def log_run(source, started, finished, seen, added, status, message=""):
    with connect() as con:
        con.execute("""
        INSERT INTO collection_runs
        (source, started_at, finished_at, records_seen, records_added, status, message)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (source, started, finished, seen, added, status, message))
        con.commit()
