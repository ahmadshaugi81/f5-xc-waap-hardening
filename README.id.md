# F5 XC WAAP Hardening

[English](README.md) | Bahasa Indonesia

Dua script interaktif untuk mengecek setting keamanan aplikasi web Anda di F5 Distributed Cloud (XC), menampilkan yang belum sesuai rekomendasi, dan membantu memperbaikinya langkah demi langkah.

| Script | Yang di-harden | Panduan |
|---|---|---|
| [`xc_app_firewall_harden.py`](xc_app_firewall_harden.py) | Policy App Firewall: signature, attack type, violation, threat campaign, bot, AI, dan enforcement mode | [App Firewall](docs/app-firewall.id.md) |
| [`xc_http_lb_harden.py`](xc_http_lb_harden.py) | HTTP load balancer: HSTS, path normalization, header, IP reputation, DDoS, malicious user, dan rate limit | [HTTP load balancer](docs/http-lb.id.md) |

> [!NOTE]
> Rekomendasi di sini berdasarkan pengalaman saya di lapangan dan **bukan best practice resmi dari F5**. Sesuaikan dengan aplikasi dan kebutuhan Anda.

## Kenapa keduanya perlu di-harden

Aplikasi di XC dilindungi di dua tempat:

- **Policy App Firewall** menentukan serangan apa yang dideteksi, dan apakah serangan itu diblokir atau hanya dilaporkan.
- **HTTP load balancer** menentukan apakah policy itu dipakai, dan menambah proteksi lain di sekitarnya, seperti IP reputation, batas DDoS, dan rate limit.

Policy yang kuat tidak berguna kalau load balancer tidak memakainya. Sebaliknya, load balancer yang sudah rapi tetap meloloskan serangan kalau policy-nya hanya memantau. Karena itu, repo ini mencakup keduanya.

## Cara kerja

Kedua script punya empat mode yang sama:

| Mode | Fungsi |
|---|---|
| Dry-run (default) | Mengecek semuanya dan membuat laporan berisi yang belum sesuai rekomendasi. Tanpa pertanyaan, tidak ada yang diubah. |
| Apply | Backup, memilih yang mau di-harden, menampilkan perubahannya, lalu update setelah Anda konfirmasi. Di akhir, dibuat laporan berisi yang masih tersisa. |
| Rollback | Mengembalikan semua item dari satu run, atau satu item saja. |
| Backup | Hanya menyimpan konfigurasi saat ini, supaya bisa dikembalikan nanti. Tidak ada yang diubah. |

- Tidak ada yang dikirim tanpa konfirmasi Anda.
- Setiap update dibaca ulang untuk memastikan hasilnya tersimpan dengan benar.
- Kalau konfigurasi diubah orang lain setelah backup, update dibatalkan.

## Mulai dari mana

Kedua script berdiri sendiri, jadi Anda bisa memakai salah satunya saja. Kalau memakai keduanya, saya sarankan urutan ini:

1. **[App Firewall](docs/app-firewall.id.md)**: harden policy-nya dulu.
2. **[HTTP load balancer](docs/http-lb.id.md)**: lalu harden load balancer-nya. Script ini juga melaporkan load balancer dan route yang belum memakai App Firewall, atau yang App Firewall-nya belum blocking.

Untuk tiap script, mulai dengan dry-run, lalu apply di satu item non-produksi sebelum lanjut ke produksi.

## Persyaratan

- macOS atau Linux dengan Python 3.9 atau lebih baru. Tidak perlu package tambahan.
- API token XC. Akses read-only cukup untuk dry-run dan backup. Izin untuk mode lainnya ada di tiap panduan.

Tiap script hanya satu file, dan keduanya bisa disimpan di folder yang sama.

## Jaga kerahasiaan hasilnya

Script menyimpan hasilnya di komputer Anda, di lokasi yang sama dengan file script:

| Folder | Dibuat oleh | Isi |
|---|---|---|
| `backup-app-firewall/` | Script App Firewall | Backup policy, dipakai untuk rollback |
| `report-app-firewall/` | Script App Firewall | Temuan dan rekomendasi |
| `backup-http-lb/` | Script HTTP load balancer | Backup load balancer, dipakai untuk rollback |
| `report-http-lb/` | Script HTTP load balancer | Temuan dan rekomendasi |

Isinya konfigurasi keamanan Anda, jadi jangan dibagikan atau disimpan di folder yang tersinkron ke cloud. API token tidak pernah disimpan.

## Disclaimer

Disediakan apa adanya, tanpa garansi. Periksa setiap perubahan sebelum menerapkannya di environment Anda.
