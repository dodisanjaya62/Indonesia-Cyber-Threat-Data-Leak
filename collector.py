import hashlib
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import feedparser
import requests

from config import (
    RSS_FEEDS, CISA_KEV_URL, CITY_COORDS, SECTOR_KEYWORDS, TYPE_KEYWORDS
)
from database import init_db, insert_incident, upsert_vulnerability, log_run

HEADERS = {"User-Agent": "ICDLI-Research-Monitor/1.0 (public-source monitoring)"}

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def classify(text, mapping, default):
    value = (text or "").lower()
    for label, keywords in mapping.items():
        if any(word in value for word in keywords):
            return label
    return default

def locate(text):
    value = (text or "").lower()
    for city, coords in CITY_COORDS.items():
        if re.search(r"\b" + re.escape(city.lower()) + r"\b", value):
            return city, coords[0], coords[1]
    return "Indonesia (lokasi spesifik tidak disebut)", None, None

def parse_date(value):
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except Exception:
        return None

def collect_rss():
    total_seen = total_added = 0
    for source, url in RSS_FEEDS.items():
        started = now_iso()
        seen = added = 0
        try:
            feed = feedparser.parse(url)
            for entry in feed.entries:
                seen += 1
                title = entry.get("title", "").strip()
                summary = re.sub("<[^>]+>", " ", entry.get("summary", "")).strip()
                link = entry.get("link", "")
                published = parse_date(entry.get("published", ""))
                stable = entry.get("id") or link or (title + str(published))
                source_id = hashlib.sha256(stable.encode("utf-8")).hexdigest()
                combined = title + " " + summary
                sector = classify(combined, SECTOR_KEYWORDS, "Belum diklasifikasikan")
                incident_type = classify(combined, TYPE_KEYWORDS, "Laporan keamanan siber")
                city, lat, lon = locate(combined)
                item = {
                    "source": source,
                    "source_id": source_id,
                    "title": title or "(Tanpa judul)",
                    "summary": summary[:4000],
                    "url": link,
                    "published_at": published,
                    "collected_at": now_iso(),
                    "incident_type": incident_type,
                    "sector": sector,
                    "location_name": city,
                    "latitude": lat,
                    "longitude": lon,
                    "verification_status": "Perlu verifikasi",
                    "confidence_note": (
                        "Ditemukan dari RSS berita publik; bukan konfirmasi teknis "
                        "atau pernyataan resmi korban."
                    ),
                }
                added += int(insert_incident(item))
            log_run(source, started, now_iso(), seen, added, "success")
        except Exception as exc:
            log_run(source, started, now_iso(), seen, added, "error", str(exc)[:500])
        total_seen += seen
        total_added += added
    return total_seen, total_added

def collect_kev():
    source = "CISA Known Exploited Vulnerabilities"
    started = now_iso()
    try:
        response = requests.get(CISA_KEV_URL, headers=HEADERS, timeout=45)
        response.raise_for_status()
        payload = response.json()
        records = payload.get("vulnerabilities", [])
        for row in records:
            cve = row.get("cveID")
            if not cve:
                continue
            item = {
                "cve_id": cve,
                "vendor_project": row.get("vendorProject", ""),
                "product": row.get("product", ""),
                "vulnerability_name": row.get("vulnerabilityName", ""),
                "date_added": row.get("dateAdded", ""),
                "due_date": row.get("dueDate", ""),
                "known_ransomware_use": row.get("knownRansomwareCampaignUse", ""),
                "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                "collected_at": now_iso(),
            }
            upsert_vulnerability(item)
        log_run(source, started, now_iso(), len(records), len(records), "success")
        return len(records)
    except Exception as exc:
        log_run(source, started, now_iso(), 0, 0, "error", str(exc)[:500])
        raise

if __name__ == "__main__":
    init_db()
    seen, added = collect_rss()
    kev_count = collect_kev()
    print(f"RSS: {seen} item ditemukan, {added} baru. CISA KEV: {kev_count} CVE disimpan.")
