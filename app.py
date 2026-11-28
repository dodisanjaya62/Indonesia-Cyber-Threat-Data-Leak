import sqlite3
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from config import APP_TITLE, DB_PATH
from database import init_db

st.set_page_config(page_title=APP_TITLE, page_icon="🛡️", layout="wide")
init_db()

st.markdown("""
<style>
.block-container {padding-top: 1.4rem; padding-bottom: 2rem;}
[data-testid="stMetric"] {background: #142033; padding: 14px; border-radius: 10px;}
.small-note {color: #9aa9bd; font-size: 0.85rem;}
</style>
""", unsafe_allow_html=True)

def read_table(table):
    if not Path(DB_PATH).exists():
        return pd.DataFrame()
    with sqlite3.connect(DB_PATH) as con:
        return pd.read_sql_query(f"SELECT * FROM {table}", con)

inc = read_table("incidents")
kev = read_table("vulnerabilities")
runs = read_table("collection_runs")

st.title("🛡️ Indonesia Cybercrime & Data Leak Intelligence")
st.caption("Open-source incident monitoring · Public reporting · Vulnerability intelligence")

with st.sidebar:
    st.header("Filter monitoring")
    date_from = st.date_input("Tanggal mulai", value=None)
    date_to = st.date_input("Tanggal akhir", value=None)
    types = sorted(inc["incident_type"].dropna().unique()) if not inc.empty else []
    selected_types = st.multiselect("Jenis insiden", types, default=types)
    sectors = sorted(inc["sector"].dropna().unique()) if not inc.empty else []
    selected_sectors = st.multiselect("Sektor", sectors, default=sectors)
    statuses = sorted(inc["verification_status"].dropna().unique()) if not inc.empty else []
    selected_status = st.multiselect("Status verifikasi", statuses, default=statuses)
    st.divider()
    st.caption("Data diperbarui oleh GitHub Actions atau collector lokal.")

if inc.empty:
    filtered = inc
else:
    filtered = inc.copy()
    filtered["published_at"] = pd.to_datetime(filtered["published_at"], errors="coerce", utc=True)
    if date_from:
        filtered = filtered[filtered["published_at"].isna() | (filtered["published_at"].dt.date >= date_from)]
    if date_to:
        filtered = filtered[filtered["published_at"].isna() | (filtered["published_at"].dt.date <= date_to)]
    if selected_types:
        filtered = filtered[filtered["incident_type"].isin(selected_types)]
    if selected_sectors:
        filtered = filtered[filtered["sector"].isin(selected_sectors)]
    if selected_status:
        filtered = filtered[filtered["verification_status"].isin(selected_status)]

total = len(filtered)
breaches = int((filtered.get("incident_type", pd.Series(dtype=str)) == "Kebocoran data").sum()) if total else 0
ransomware = int((filtered.get("incident_type", pd.Series(dtype=str)) == "Ransomware").sum()) if total else 0
cves = len(kev)

m1, m2, m3, m4 = st.columns(4)
m1.metric("Laporan insiden", f"{total:,}")
m2.metric("Laporan kebocoran", f"{breaches:,}")
m3.metric("Laporan ransomware", f"{ransomware:,}")
m4.metric("CISA KEV tersimpan", f"{cves:,}")

tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Overview", "Database Insiden", "Peta Indonesia", "Kerentanan", "Kualitas & Log"
])

with tab1:
    st.subheader("Tren laporan insiden")
    if not filtered.empty:
        trend = filtered.dropna(subset=["published_at"]).copy()
        if not trend.empty:
            trend["Bulan"] = trend["published_at"].dt.strftime("%Y-%m")
            monthly = trend.groupby("Bulan").size().reset_index(name="Jumlah laporan")
            fig = px.line(monthly, x="Bulan", y="Jumlah laporan", markers=True,
                          title="Jumlah laporan berdasarkan bulan publikasi")
            st.plotly_chart(fig, use_container_width=True)
        left, right = st.columns(2)
        with left:
            counts = filtered["incident_type"].fillna("Tidak diketahui").value_counts().reset_index()
            counts.columns = ["Jenis", "Jumlah"]
            st.plotly_chart(px.bar(counts, x="Jenis", y="Jumlah", title="Jenis laporan"), use_container_width=True)
        with right:
            counts = filtered["sector"].fillna("Belum diklasifikasikan").value_counts().reset_index()
            counts.columns = ["Sektor", "Jumlah"]
            st.plotly_chart(px.bar(counts, x="Sektor", y="Jumlah", title="Sektor yang disebut dalam laporan"), use_container_width=True)
    else:
        st.info("Database masih kosong. Jalankan collector untuk mengambil data awal.")

    st.subheader("Laporan terbaru")
    if not filtered.empty:
        show = filtered.sort_values("published_at", ascending=False, na_position="last")
        st.dataframe(show[["published_at", "title", "incident_type", "sector",
                           "location_name", "verification_status", "url"]],
                     use_container_width=True, hide_index=True)

with tab2:
    st.subheader("Database insiden")
    query = st.text_input("Cari judul, ringkasan, sektor, atau lokasi")
    result = filtered.copy()
    if query and not result.empty:
        mask = result.astype(str).apply(
            lambda col: col.str.contains(query, case=False, na=False)
        ).any(axis=1)
        result = result[mask]
    st.caption(f"{len(result)} laporan ditampilkan")
    if not result.empty:
        st.dataframe(result.sort_values("published_at", ascending=False, na_position="last"),
                     use_container_width=True, hide_index=True)
        st.download_button("Unduh hasil sebagai CSV",
                           result.to_csv(index=False).encode("utf-8"),
                           file_name="icdli_incidents.csv", mime="text/csv")
    else:
        st.info("Belum ada laporan yang cocok.")

with tab3:
    st.subheader("Peta lokasi yang disebut dalam laporan")
    if not filtered.empty:
        geo = filtered.dropna(subset=["latitude", "longitude"]).copy()
        if not geo.empty:
            grouped = geo.groupby(["location_name", "latitude", "longitude"]).size().reset_index(name="Jumlah laporan")
            fig = px.scatter_map(
                grouped, lat="latitude", lon="longitude", size="Jumlah laporan",
                hover_name="location_name", hover_data={"Jumlah laporan": True},
                zoom=4, center={"lat": -2.5, "lon": 118},
                map_style="carto-positron", title="Kota yang disebut dalam laporan"
            )
            st.plotly_chart(fig, use_container_width=True)
            st.warning("Peta menunjukkan kota yang disebut dalam teks laporan, bukan lokasi server, pelaku, atau asal serangan.")
        else:
            st.info("Belum ada nama kota yang dapat dipetakan dari laporan.")
    else:
        st.info("Belum ada data untuk dipetakan.")

with tab4:
    st.subheader("CISA Known Exploited Vulnerabilities")
    st.caption("Katalog kerentanan yang diketahui telah dieksploitasi; bukan daftar serangan yang terjadi di Indonesia.")
    if not kev.empty:
        search_cve = st.text_input("Cari CVE, vendor, atau produk")
        k = kev.copy()
        if search_cve:
            mask = k.astype(str).apply(lambda col: col.str.contains(search_cve, case=False, na=False)).any(axis=1)
            k = k[mask]
        st.dataframe(k.sort_values("date_added", ascending=False),
                     use_container_width=True, hide_index=True)
        st.download_button("Unduh katalog CVE", k.to_csv(index=False).encode("utf-8"),
                           file_name="icdli_kev.csv", mime="text/csv")
    else:
        st.info("Katalog KEV belum tersedia. Jalankan collector.")

with tab5:
    st.subheader("Status pengumpulan data")
    if not runs.empty:
        st.dataframe(runs.sort_values("id", ascending=False),
                     use_container_width=True, hide_index=True)
    else:
        st.info("Belum ada riwayat pengambilan data.")
    st.markdown("""
    **Catatan kualitas data**
    - RSS adalah petunjuk awal dari pemberitaan publik, bukan bukti teknis.
    - Klasifikasi jenis insiden dan sektor dilakukan berbasis kata kunci.
    - Lokasi hanya dipetakan jika nama kota disebut eksplisit.
    - Setiap laporan perlu pemeriksaan manusia sebelum dipublikasikan sebagai fakta.
    """)

st.divider()
st.markdown(
    "<p class='small-note'>ICDLI · Sumber publik · Bukan sistem atribusi pelaku atau "
    "konfirmasi insiden resmi. Verifikasi sumber sebelum menggunakan data.</p>",
    unsafe_allow_html=True
)
