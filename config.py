APP_TITLE = "Indonesia Cybercrime & Data Leak Intelligence"
DB_PATH = "data/icdli.db"

# RSS pencarian berita publik. Ini adalah sumber penemuan laporan, bukan konfirmasi insiden.
RSS_FEEDS = {
    "Google News - kebocoran data": (
        "https://news.google.com/rss/search?q="
        "%22kebocoran+data%22+Indonesia&hl=id&gl=ID&ceid=ID:id"
    ),
    "Google News - serangan siber": (
        "https://news.google.com/rss/search?q="
        "%22serangan+siber%22+Indonesia&hl=id&gl=ID&ceid=ID:id"
    ),
    "Google News - ransomware": (
        "https://news.google.com/rss/search?q="
        "ransomware+Indonesia&hl=id&gl=ID&ceid=ID:id"
    ),
    "Google News - peretasan": (
        "https://news.google.com/rss/search?q="
        "peretasan+instansi+Indonesia&hl=id&gl=ID&ceid=ID:id"
    ),
}

CISA_KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)

# Koordinat kota hanya dipakai jika nama kota disebut dalam judul/deskripsi sumber.
# Jangan menafsirkan koordinat ini sebagai lokasi teknis asal serangan.
CITY_COORDS = {
    "Jakarta": (-6.2088, 106.8456),
    "Bandung": (-6.9175, 107.6191),
    "Surabaya": (-7.2575, 112.7521),
    "Yogyakarta": (-7.7956, 110.3695),
    "Semarang": (-6.9667, 110.4167),
    "Medan": (3.5952, 98.6722),
    "Makassar": (-5.1477, 119.4327),
    "Denpasar": (-8.6705, 115.2126),
    "Palembang": (-2.9761, 104.7754),
    "Balikpapan": (-1.2379, 116.8529),
    "Bogor": (-6.5971, 106.8060),
    "Depok": (-6.4025, 106.7942),
    "Tangerang": (-6.1783, 106.6319),
    "Bekasi": (-6.2383, 106.9756),
}

SECTOR_KEYWORDS = {
    "Pemerintahan": ["pemerintah", "kementerian", "pemda", "pemprov", "pemkab", "instansi", "bpjs"],
    "Keuangan": ["bank", "perbankan", "fintech", "asuransi", "bursa", "pembayaran"],
    "Kesehatan": ["rumah sakit", "rsud", "klinik", "kesehatan", "medis"],
    "Pendidikan": ["universitas", "kampus", "sekolah", "kemendikbud", "pendidikan"],
    "Telekomunikasi": ["telkom", "operator", "telekomunikasi", "seluler", "isp"],
    "Transportasi": ["kereta", "bandara", "pelabuhan", "maskapai", "transportasi"],
    "Energi": ["pln", "pertamina", "energi", "listrik", "migas"],
}

TYPE_KEYWORDS = {
    "Kebocoran data": ["kebocoran data", "data bocor", "data breach", "bocor"],
    "Ransomware": ["ransomware", "tebusan", "disandera"],
    "Defacement": ["deface", "defacement", "ubah tampilan situs"],
    "Phishing": ["phishing", "penipuan tautan", "situs palsu"],
    "Peretasan/akses ilegal": ["diretas", "peretasan", "hacker", "disusupi", "akses ilegal", "serangan siber"],
}
