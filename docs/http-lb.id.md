# HTTP Load Balancer Hardening

[Halaman utama](../README.id.md) | [App Firewall](app-firewall.id.md) | **HTTP load balancer** | [English](http-lb.md) | Bahasa Indonesia

Cara memakai `xc_http_lb_harden.py`, script untuk mengecek HTTP load balancer (LB) dan membantu memperbaikinya satu per satu. Rekomendasinya berdasarkan pengalaman kami di lapangan, bukan best practice resmi dari F5.

## Cara kerja

```mermaid
flowchart TD
    A[Isi mode, tenant, namespace, dan API token] --> P[Baca semua LB dan trafik 7 hari terakhir]
    P --> T[Tampilkan tabel posture]
    T --> M{Mode?}
    M -- dry-run --> R[Buat laporan]
    M -- apply --> B[Backup semua LB]
    B --> D{Mulai hardening?}
    D -- tidak --> R
    D -- ya --> F{Harden LB ini?}
    F -- lewati --> H{Masih ada LB?}
    F -- semua atau satu per satu --> Q[Jawab pertanyaan tentang aplikasi]
    Q --> G[Tampilkan perubahannya]
    G --> S{Kirim update?}
    S -- tidak --> H
    S -- ya --> U[Update, lalu baca ulang untuk verifikasi]
    U --> V{Tersimpan dengan benar?}
    V -- ya --> H
    V -- tidak --> W[Tawarkan rollback kalau LB berubah]
    W --> H
    H -- ya --> F
    H -- tidak --> R
```

Kalau LB diubah orang lain setelah backup, update dibatalkan.

[Rollback](#rollback) dan [backup](#backup) adalah mode terpisah, dijelaskan di bawah.

## Apa saja yang di-harden

| Setting | Diubah kalau | Menjadi |
|---|---|---|
| HSTS* | Mati | Aktif |
| Path normalization* | Mati | Aktif |
| Server header* | Default, append, atau pass-through | `http/s` |
| Add location header | Aktif | Mati |
| IP reputation | Mati, atau ada kategori yang belum aktif | Semua kategori kecuali `SPAM_SOURCES`, yang sering memblokir user sah |
| L7 DDoS RPS threshold | Default (10.000) | 3x peak 7 hari terakhir, minimum 500. Tanpa trafik: 1.000 |
| Slow DDoS mitigation* | Default | Header 10 detik, seluruh request 60 detik (300 kalau ada upload besar) |
| User identification | IP, JA3, JA4, IP+JA3, atau IP+JA4 tanpa fallback | IP+JA4, dengan fallback IP |
| Malicious user detection | Mati | Aktif |
| Malicious user mitigation | Belum ada challenge | Web: default XC. Lainnya: blokir di threat level High saja |
| Rate limit | Mati | 30 request per detik per user, burst 5x, dibalas HTTP 429 |
| API discovery** | Mati, dan Anda menjawab bahwa LB melayani API atau aplikasi mobile | Aktif, API yang tidak aktif dihapus setelah 7 hari, tidak belajar dari trafik redirect |

\* Hanya untuk LB HTTPS.

\*\* Berdasarkan jawaban Anda di mode apply. Fitur ini mempelajari endpoint API dari trafik dan tidak memblokir apa pun.

**RPS threshold dan rate limit itu berbeda.** RPS threshold menghitung total semua user di satu LB. Rate limit menghitung tiap user: maksimal 150 request sekaligus, lalu 30 per detik.

**Peak 7 hari diambil dari metrik XC dan perilakunya seperti rata-rata beberapa menit.** Lonjakan yang lebih singkat bisa lebih tinggi, dan trafik scanner ikut terhitung. Kalau ada lonjakan seperti flash sale, ketik angka sendiri.

**Semua setting berlaku untuk seluruh domain di satu LB.** Script menampilkan daftar domainnya sebelum bertanya. Kalau aplikasinya jauh berbeda, pertimbangkan LB terpisah.

**Setting yang sudah Anda sesuaikan sendiri tidak diubah.** Script hanya mengganti default XC dan setting yang masih mati. Kalau salah satu setting ini sudah Anda isi sendiri, nilainya dibiarkan dan dicantumkan sebagai catatan di laporan:

- Server header dengan nama server Anda sendiri
- L7 DDoS RPS threshold dengan angka Anda sendiri. Laporan memberi peringatan kalau angkanya lebih rendah dari peak 7 hari.
- Slow DDoS mitigation dengan timeout Anda sendiri
- User identification berdasarkan hal lain, misalnya cookie, header, ASN, atau negara
- Malicious user detection yang diatur lewat App Type
- Challenge JavaScript, captcha, atau policy-based yang sudah ada
- Rate limit atau API rate limit yang sudah ada
- API discovery yang sudah aktif

**User identification tidak diubah kalau ada rule yang bergantung padanya.** Rule trusted client, client blocking, dan service policy bisa mencocokkan nilai user identifier, dan nilai itu ikut berubah kalau policy-nya diganti. Laporan menyebutkan rule mana yang perlu diperbaiki dulu. Selama belum diperbaiki, rate limit dan malicious user tidak diaktifkan kalau satu identifier dipakai banyak orang, misalnya JA4 atau negara.

### Dicek, tetapi tidak pernah diubah

- TLS di bawah level High, dengan saran berdasarkan client yang terlihat 7 hari terakhir
- WAF di LB dan di tiap route, termasuk apakah sudah blocking
- Service policy dan Client-Side Defense
- Bot Defense, API definition, dan setting API security lainnya. Lihat [di bawah](#atur-secara-manual-bot-defense-dan-api-security).
- Pengecualian: trusted client, WAF exclusion, trusted client IP header, dan rule service policy yang melewati proteksi
- Pengingat untuk mengecek halaman login dan OTP secara manual. Malicious user detection menghitung login gagal hanya kalau aplikasi membalas HTTP 401, jadi path itu perlu rate limit sendiri.

### Atur secara manual: Bot Defense dan API security

Defense in depth tidak berhenti di script ini. Setting di bawah bergantung pada cara kerja aplikasi Anda, jadi script hanya melaporkannya. **Atur sendiri kalau sesuai dengan aplikasi Anda.**

**Bot Defense: untuk aplikasi transaksional.** Penyerang memakai bot yang terlihat seperti browser asli untuk credential stuffing, membuat akun palsu, mencoba kartu curian, dan memborong stok. App Firewall dan rate limit tidak menangkap semuanya. Bot Defense tidak perlu dipasang di seluruh situs. Lindungi endpoint yang menyangkut transaksi atau akun:

- Login, registrasi, reset password, dan OTP
- Checkout, pembayaran, dan transfer
- Voucher, poin, dan stok terbatas seperti tiket

**API security: mendesak kalau Anda melayani API atau aplikasi mobile.** Aplikasi mobile juga memakai API. API membuka logika bisnis dan data secara langsung, dan endpoint yang tidak diketahui tidak bisa dilindungi. Kerjakan dengan urutan ini:

| Langkah | Yang dilakukan | Alasannya |
|---|---|---|
| 1 | API discovery | Menemukan endpoint yang benar-benar dipakai, termasuk yang terlupakan. **Bisa diaktifkan lewat script ini.** |
| 2 | API definition | Memberi tahu XC endpoint mana yang valid, dari file OpenAPI atau dari API yang ditemukan |
| 3 | Validasi OpenAPI | Menemukan atau memblokir request yang tidak sesuai definition. Mulai dari report, lalu block. |
| 4 | API protection rules | Memblokir atau membatasi akses ke endpoint sensitif, misalnya admin atau internal |
| 5 | API rate limit | Memberi batas lebih ketat untuk endpoint seperti login, OTP, dan pencarian |
| 6 | JWT validation | Menolak token yang tidak valid atau kedaluwarsa, kalau API Anda memakai JWT |
| 7 | Sensitive data policy | Menunjukkan endpoint yang mengembalikan data pribadi atau pembayaran |

## Cara pakai

[Download script-nya](../README.id.md#download) dulu. Setelah itu, buka terminal di folder tersebut, lalu jalankan:

```bash
python3 xc_http_lb_harden.py --lang id
```

| Mode | Fungsi |
|---|---|
| 1. Dry-run (default) | Mengecek semua LB dan membuat laporan. Tidak ada yang diubah. |
| 2. Apply | Backup, lalu meng-harden tiap LB setelah Anda konfirmasi. |
| 3. Rollback | Mengembalikan semua LB dari satu run, atau satu LB saja. |
| 4. Backup | Hanya mem-backup semua LB. Tidak ada yang diubah. |

### Opsi command line

Semua opsi boleh dikosongkan.

| Opsi | Nilai | Kalau dikosongkan |
|---|---|---|
| `--mode` | `dry-run`, `apply`, `rollback`, atau `backup` | Ditanya |
| `--tenant` | Nama, hostname, atau URL | Ditanya |
| `-n`, `--namespace` | Satu, beberapa dipisah koma, atau `all` | Ditanya |
| `--rollback` | Path folder run atau file `*.before.json`. Tidak perlu ditambah `--mode`. | Ditanya di mode rollback |
| `--lang` | `en` atau `id` | Bahasa Inggris |
| `-h`, `--help` | Menampilkan bantuan | |

Nilai opsi ditulis dengan spasi atau `=`, misalnya `--mode apply` atau `--mode=apply`.

**API token:** selalu ditanyakan. Token tidak tampil saat diketik dan tidak pernah disimpan.

```bash
python3 xc_http_lb_harden.py --lang id --mode dry-run --tenant mytenant -n app1,app2
python3 xc_http_lb_harden.py --lang id --mode apply --tenant mytenant -n all
python3 xc_http_lb_harden.py --lang id --mode backup --tenant mytenant -n all
```

### Tabel posture

```
+---------------+--------------------+---------------------------+------------------------+-----------------------------------------+
| Load balancer | HTTPS              | WAF / IP                  | DDoS                   | User                                    |
+===============+====================+===========================+========================+=========================================+
| api           | HSTS: ON           | WAF: waf-block (BLOCKING) | RPS: 1000              | UID: IP+JA4 > IP (auto-create-uid-ha... |
| ns: app1      | Path norm: ON      | IPI: 11 kategori          | Slow: 10s / 60s        | MUD: ON                                 |
| 1 domain      | Server: http/s     | Location: OFF             | Rate: 30/second        | MUM: auto-create-mum-hardening          |
| HARDENED      | TLS: HIGH          |                           |                        |                                         |
| 6 catatan     |                    |                           |                        |                                         |
+---------------+--------------------+---------------------------+------------------------+-----------------------------------------+
| web-portal    | HSTS: OFF *        | WAF: waf-block (BLOCKING) | RPS: default (10000) * | UID: IP *                               |
| ns: app1      | Path norm: OFF *   | IPI: OFF *                | Slow: default *        | MUD: OFF *                              |
| 1 domain      | Server: volt-adc * | Location: ON *            | Rate: OFF *            | MUM: OFF *                              |
| 11 gap        | TLS: HIGH          |                           |                        |                                         |
| 6 catatan     |                    |                           |                        |                                         |
+---------------+--------------------+---------------------------+------------------------+-----------------------------------------+
  * = belum sesuai rekomendasi    ! = ada catatan, lihat laporan
```

### Pertanyaan di mode apply

Untuk tiap LB, pilih `a` (semua), `p` (satu per satu), `n` (lewati), atau `q` (keluar). Setelah itu, script hanya menanyakan hal yang diperlukan:

- **Jenis aplikasi:** web, API, mobile, web & API, atau tidak yakin. Client API dan mobile tidak bisa menjawab challenge JavaScript atau captcha, jadi user berbahaya hanya diblokir di level High. Untuk API, mobile, dan web & API, script juga mengaktifkan API discovery kalau masih mati. Kalau Anda memilih setting satu per satu, script bertanya dulu. Tekan Enter kalau tidak yakin.
- **Upload besar:** ya, tidak, atau tidak tahu. Request yang lebih lama dari batas akan dihentikan dengan HTTP 408.
- **RPS threshold:** tekan Enter untuk memakai angka rekomendasi, atau ketik angka lain. Peak 7 hari yang menjadi dasarnya ikut ditampilkan.

Semua perubahan ditampilkan sebelum dikirim. Kalau LB diubah orang lain setelah backup, update dibatalkan.

### Laporan

Dry-run dan apply membuat `recommendations.txt` dan `recommendations.csv` di `report-http-lb/<tenant>_<waktu>/`. Di mode apply, folder backup dari run yang sama memakai nama yang sama. Isinya apa saja yang belum di-harden di tiap LB, alasannya, dan langkah berikutnya.

### Backup

Mode backup menyimpan semua LB di namespace yang dipilih ke `backup-http-lb/<tenant>_<waktu>_backup/`. Kalau ada satu LB yang tidak bisa dibaca, yang lain tetap disimpan. Pakai mode ini sebelum mengubah sesuatu secara manual, atau untuk menyimpan salinan.

Yang disimpan hanya konfigurasi LB. Objek yang dirujuk, seperti origin pool, sertifikat, dan service policy, tidak ikut.

### Rollback

Kami sarankan memakai menu, karena semua backup langsung ditampilkan:

1. Jalankan `python3 xc_http_lb_harden.py --lang id`, lalu pilih mode `3`.
2. Pilih `1` untuk mengembalikan semua LB dari satu run, atau `2` untuk satu LB saja.
3. Script menampilkan daftar backup, dari yang terbaru, lengkap dengan tanggal dan jamnya. Ketik nomor yang Anda pilih.
4. Periksa perbedaannya, lalu konfirmasi.

Kalau sudah tahu path-nya, Anda juga bisa memakai opsi:

```bash
# semua LB dari satu run
python3 xc_http_lb_harden.py --lang id --rollback backup-http-lb/<run>

# satu LB
python3 xc_http_lb_harden.py --lang id --rollback backup-http-lb/<run>/<namespace>/<lb>.before.json
```

Rollback mengembalikan seluruh konfigurasi LB, jadi perubahan yang dibuat setelah backup ikut hilang. Sebelum rollback, script menampilkan perbedaannya dan menyimpan kondisi terakhir.

Untuk run dari mode backup, LB yang masih sama dilewati, dan sisanya ditanyakan satu per satu. LB yang dikelola objek lain tidak ikut, karena sebaiknya diubah di objek tersebut. LB yang sudah dihapus dari tenant tidak bisa dikembalikan, karena rollback hanya meng-update LB yang masih ada.

## Sebelum dipakai di produksi

1. Mulai dengan dry-run dan baca laporannya. Setelah itu, apply ke satu atau dua LB, cek apakah perubahan konfigurasinya sudah sesuai, lalu lanjutkan ke yang lain secara bertahap.
2. **HSTS tidak bisa langsung dibatalkan.** Browser tetap mengingatnya walau sudah rollback. Pastikan domainnya tidak lagi butuh HTTP biasa.
3. **Kalau ada user sah yang terblokir, lakukan fine-tuning. Jangan matikan proteksinya.** IP reputation, rate limit, dan malicious user mitigation bisa memblokir user sah, jadi pantau security event setelah tiap perubahan. Tujuannya hardening: false positive yang lalu disesuaikan lebih baik daripada serangan yang lolos.

   | Diblokir oleh | Cara fine-tuning |
   |---|---|
   | IP reputation | Tambahkan trusted client rule untuk alamat IP itu, yang hanya melewati IP reputation |
   | Rate limit | Tambahkan alamat IP itu ke IP allowed list di rate limit, atau naikkan batasnya kalau banyak user yang terkena |
   | Malicious user mitigation | Tambahkan trusted client rule untuk alamat IP itu, yang hanya melewati malicious user mitigation |

4. Mode apply bisa membuat dua objek bersama di tiap namespace: `auto-create-uid-hardening` dan `auto-create-mum-hardening`. Rollback tidak menghapusnya, karena bisa saja dipakai LB lain.
5. Kalau LB dikelola dengan Terraform atau tool sejenis, ubah juga kodenya. Kalau tidak, perubahan ini bisa tertimpa.

---

[Halaman utama](../README.id.md) | [App Firewall](app-firewall.id.md) | **HTTP load balancer** | [English](http-lb.md) | Bahasa Indonesia
