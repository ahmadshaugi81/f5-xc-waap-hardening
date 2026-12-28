# F5 XC WAAP Hardening

[English](README.md) | Bahasa Indonesia

Dengan AI, penyerang bisa menemukan celah dan melancarkan serangan lebih cepat, dalam skala yang jauh lebih besar. Tidak ada satu proteksi yang bisa menghentikan semuanya, jadi diperlukan beberapa lapisan yang saling melengkapi: **defense in depth**.

F5 Distributed Cloud (XC) sudah punya banyak lapisan ini, tetapi sebagian nonaktif atau belum ketat secara default. Dua script interaktif di sini mengecek setting keamanan aplikasi web Anda di XC, menampilkan yang belum sesuai rekomendasi, dan membantu memperbaikinya langkah demi langkah.

| Panduan | Yang di-harden | Script |
|---|---|---|
| **[App Firewall](docs/app-firewall.id.md)** | Policy App Firewall: signature, attack type, violation, threat campaign, bot, AI, dan enforcement mode | [`xc_app_firewall_harden.py`](xc_app_firewall_harden.py) |
| **[HTTP load balancer](docs/http-lb.id.md)** | HTTP load balancer: HSTS, path normalization, header, IP reputation, DDoS, malicious user, rate limit, dan API discovery | [`xc_http_lb_harden.py`](xc_http_lb_harden.py) |

> [!NOTE]
> Rekomendasi di sini berdasarkan pengalaman kami di lapangan dan **bukan best practice resmi dari F5**. Sesuaikan dengan aplikasi dan kebutuhan Anda.

> [!IMPORTANT]
> **Coba satu atau dua dulu, lalu harden semuanya.** Mulai dari satu atau dua policy App Firewall atau load balancer, dan pastikan perubahannya sesuai harapan. Kalau hasilnya sudah sesuai, pakai script ini untuk meng-harden semua yang lain dengan cepat dan konsisten.

## Kenapa keduanya perlu di-harden

Aplikasi di XC dilindungi di dua tempat:

- **Policy App Firewall** menentukan serangan apa yang dideteksi, dan apakah serangan itu diblokir atau hanya dilaporkan.
- **HTTP load balancer** menentukan apakah policy itu dipakai, dan berisi banyak setting keamanan lain, seperti IP reputation, batas DDoS, malicious user detection, dan rate limit.

Policy App Firewall yang kuat baru satu lapisan. Policy itu tidak berguna kalau load balancer tidak memakainya, dan memang tidak dirancang untuk menghentikan semuanya, misalnya banjir request atau client yang terus mencari celah di aplikasi Anda. Untuk itu, diperlukan setting di load balancer. Sebaliknya, load balancer yang sudah rapi tetap meloloskan serangan kalau policy App Firewall-nya hanya memantau.

**Defense in depth berarti keduanya di-harden.** Karena itu, repo ini mencakup keduanya. Beberapa lapisan tetap perlu Anda atur sendiri, terutama [Bot Defense untuk aplikasi transaksional dan API security untuk API dan aplikasi mobile](docs/http-lb.id.md#atur-secara-manual-bot-defense-dan-api-security).

## Cara kerja

Kedua script punya empat mode yang sama:

| Mode | Fungsi |
|---|---|
| Dry-run (default) | Mengecek semuanya dan membuat laporan berisi yang belum sesuai rekomendasi. Tanpa pertanyaan hardening, tidak ada yang diubah. |
| Apply | Backup, memilih yang mau di-harden, menampilkan perubahannya, lalu update setelah Anda konfirmasi. Di akhir, dibuat laporan berisi yang masih tersisa. |
| Rollback | Mengembalikan semua item dari satu run, atau satu item saja. |
| Backup | Hanya menyimpan konfigurasi saat ini, supaya bisa dikembalikan nanti. Tidak ada yang diubah. |

- Tidak ada yang dikirim tanpa konfirmasi Anda.
- Setiap update dibaca ulang untuk memastikan hasilnya tersimpan dengan benar.
- Kalau konfigurasi diubah orang lain setelah backup, update dibatalkan. Contohnya, script mem-backup sebuah policy pukul 10.00, rekan Anda mengubah policy yang sama di console pukul 10.05, lalu Anda mengonfirmasi update pukul 10.10. Script mendeteksi perbedaannya dan tidak mengirim apa pun, jadi perubahan rekan Anda tidak tertimpa.

## Mulai dari mana

Kedua script berdiri sendiri. Kami sarankan menjalankannya dengan urutan ini:

1. **[App Firewall](docs/app-firewall.id.md)**: harden policy-nya dulu.
2. **[HTTP load balancer](docs/http-lb.id.md)**: lalu harden load balancer-nya. Script ini juga melaporkan load balancer dan route yang belum memakai App Firewall, atau yang App Firewall-nya belum blocking.

Untuk tiap script, mulai dengan dry-run. Setelah itu, apply di satu atau dua item, cek apakah perubahan konfigurasinya sudah sesuai, lalu jalankan untuk semua yang lain.

## Persyaratan

- macOS atau Linux dengan Python 3.9 atau lebih baru (cek dengan `python3 --version`). Tidak perlu package tambahan.
- API token XC **dengan akses write**, karena hardening mengubah konfigurasi Anda:

  | Script | Izin yang diperlukan untuk apply dan rollback |
  |---|---|
  | App Firewall | Mengubah policy App Firewall |
  | HTTP load balancer | Mengubah HTTP load balancer. Apply juga membuat policy user identification dan malicious user mitigation. |

  Kalau sementara ini hanya mau dry-run atau backup, token read-only sudah cukup.

Untuk membuat token, buka XC Console, lalu masuk ke **Administration** > **Personal Management** > **Credentials** > **Add Credentials**, dan pilih **API Token**. Izin token sama dengan izin user Anda.

## Download

Tidak perlu Git. Download kedua script:

1. Buka [`xc_app_firewall_harden.py`](xc_app_firewall_harden.py), lalu klik **Download raw file** (ikon download di kanan atas kode).
2. Lakukan hal yang sama untuk [`xc_http_lb_harden.py`](xc_http_lb_harden.py).
3. Pindahkan kedua file ke satu folder, misalnya `xc-hardening`.

Kami sarankan menyimpan kedua script di folder yang sama, supaya semua backup dan laporan terkumpul di satu tempat. Folder terpisah juga bisa.

Setelah itu, ikuti panduan tiap script: [App Firewall](docs/app-firewall.id.md) dan [HTTP load balancer](docs/http-lb.id.md).

## Jaga kerahasiaan hasilnya

Script menyimpan hasilnya di komputer Anda, di lokasi yang sama dengan file script:

| Folder | Dibuat oleh | Isi |
|---|---|---|
| `backup-app-firewall/` | Script App Firewall | Backup policy, dipakai untuk rollback |
| `report-app-firewall/` | Script App Firewall | Temuan dan rekomendasi |
| `backup-http-lb/` | Script HTTP load balancer | Backup load balancer, dipakai untuk rollback |
| `report-http-lb/` | Script HTTP load balancer | Temuan dan rekomendasi |

> [!CAUTION]
> **FOLDER INI BERISI KONFIGURASI KEAMANAN ANDA.** Siapa pun yang membacanya bisa tahu di mana proteksi Anda masih lemah.
>
> - **JANGAN** simpan di folder yang tersinkron ke cloud, seperti iCloud Drive, OneDrive, Google Drive, atau Dropbox. Di Mac, folder Desktop dan Documents bisa tersinkron ke iCloud.
> - **JANGAN** bagikan atau upload ke repository.

API token tidak pernah disimpan.

## Versi

| Versi | Tanggal | Catatan |
|---|---|---|
| **1.1** | Desember 2026 | Perbaikan alert |
| **1.0** | Desember 2026 | Rilis pertama |

## Disclaimer

Disediakan apa adanya, tanpa garansi. Periksa setiap perubahan sebelum menerapkannya di environment Anda.

Kami sarankan mencoba satu atau dua policy App Firewall atau load balancer dulu. Setelah perubahan konfigurasinya dipastikan sesuai, jalankan script untuk semua yang lain.
