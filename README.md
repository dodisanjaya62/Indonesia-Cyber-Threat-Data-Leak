# Indonesia Cybercrime & Data Leak Intelligence (ICDLI)

Dashboard open-source untuk mengumpulkan dan menganalisis metadata laporan keamanan siber publik yang relevan dengan Indonesia.

## Fitur
- Dashboard tren laporan.
- Database insiden SQLite dan deduplikasi sumber.
- Peta kota yang disebut eksplisit dalam berita.
- Katalog CISA Known Exploited Vulnerabilities (KEV).
- Pengumpulan otomatis dengan GitHub Actions setiap 6 jam.
- Ekspor CSV.

## Batasan metodologis
- RSS berita adalah discovery feed, bukan bukti insiden.
- CVE/KEV bukan bukti serangan di Indonesia.
- Lokasi pada peta adalah kota yang disebut di teks laporan, bukan lokasi asal serangan.
- Klasifikasi kata kunci harus diverifikasi manusia.
- Tidak mengumpulkan kredensial, data pribadi bocor, atau konten ilegal.

## Menjalankan lokal
Disarankan Python 3.12.

```bash
python -m venv .venv
# Windows:
.venv\\Scripts\\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
python collector.py
streamlit run app.py
```

## Membuat repository GitHub
1. Buat repository bernama `indonesia-cybercrime-intelligence`.
2. Upload semua file proyek.
3. Pastikan workflow `.github/workflows/collect.yml` ikut terunggah.
4. Buka tab Actions dan jalankan `ICDLI Scheduled Collection` dengan `Run workflow`.
5. Periksa `data/icdli.db` sudah dibuat dan commit otomatis masuk.

GitHub Actions dapat menjalankan workflow terjadwal. Jadwal cron menggunakan UTC; `17 */6 * * *` berarti menit ke-17 setiap 6 jam UTC. Jadwal dapat tertunda saat beban GitHub tinggi.

## Deploy Streamlit Community Cloud
1. Buka https://share.streamlit.io/
2. Login dengan GitHub.
3. Pilih repository, branch `main`, file `app.py`.
4. Deploy.
5. Setiap push kode ke GitHub akan memperbarui aplikasi.

## Struktur data
- `incidents`: laporan RSS, metadata, klasifikasi, lokasi dan status verifikasi.
- `vulnerabilities`: katalog CISA KEV.
- `collection_runs`: log eksekusi collector.

## Pengembangan lanjutan
Untuk penggunaan produksi, pindahkan SQLite ke PostgreSQL/Supabase atau database terkelola. GitHub Actions runner bersifat sementara; database SQLite yang di-commit ke repository cocok untuk prototipe, bukan sistem multi-user berskala besar. Lindungi repository, batasi akses, dan buat backup.
