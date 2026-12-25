# App Firewall Hardening

[Halaman utama](../README.id.md) | [English](app-firewall.md) | Bahasa Indonesia

Cara memakai `xc_app_firewall_harden.py`, script untuk mengecek policy App Firewall dan membantu memperbaikinya satu per satu. Rekomendasinya adalah hardening minimal yang saya sarankan, bukan best practice resmi dari F5.

## Cara kerja

Dry-run mengecek semua policy, menampilkan tabel posture, dan membuat laporan. Alur mode apply:

```mermaid
flowchart TD
    A[Isi tenant, namespace, dan API token] --> B[Backup semua policy ke JSON]
    B --> C[Tampilkan tabel posture saat ini]
    C --> D{Lanjutkan?}
    D -- tidak --> Z[Selesai, tidak ada yang berubah]
    D -- ya --> E[Policy berikutnya: pilih yang mau di-harden]
    E --> F[Tampilkan sebelum dan sesudah]
    F --> G{Kirim update?}
    G -- tidak --> H
    G -- ya --> I[Update, lalu baca ulang untuk verifikasi]
    I --> H{Masih ada policy?}
    H -- ya --> E
    H -- tidak --> J[Buat laporan]
```

Kalau policy diubah orang lain setelah backup, update dibatalkan. Kalau update gagal dan kondisi policy tidak lagi sama seperti sebelumnya, script menawarkan rollback.

## Apa saja yang dicek

| Setting | Rekomendasi |
|---|---|
| Signature high, medium, dan low accuracy | Block |
| Attack types | Semua enabled |
| Violations | Minimum, atau semua (lihat di bawah) |
| Threat campaigns | Enabled |
| Signature staging | Disabled |
| Automatic signature tuning | Enabled |
| Bot malicious dan suspicious | Block |
| Bot good | Report |
| Enhance with AI | Enabled, untuk risk High & Medium |
| Enforcement mode | Blocking |

**Violations:** Di XC, ada enam violation yang nonaktif secara default. Kalau diaktifkan, trafik yang sah bisa ikut terblokir. Pilihan *minimum* mengaktifkan semua violation yang aktif secara default, ditambah *Failed to convert character*. Lima sisanya opsional.

**Bot suspicious:** Memblokirnya kadang menimbulkan false positive, misalnya pada crawler atau monitoring tool yang sah. Kalau terjadi, Anda tidak perlu melonggarkan seluruh policy. Cukup izinkan bot tersebut lewat WAF exclusion rule di load balancer. Kalau nama bot yang terdeteksi adalah `UNKNOWN`, pakai service policy yang mencocokkan User-Agent spesifiknya dan bot name `UNKNOWN`, supaya bot `UNKNOWN` lainnya tetap diblokir.

## Persyaratan

- macOS atau Linux dengan Python 3.9 atau lebih baru (cek dengan `python3 --version`). Tidak perlu package tambahan.
- API token XC. Akses read-only cukup untuk dry-run dan backup. Apply dan rollback perlu izin mengubah policy App Firewall.

## Download

Script ini hanya satu file, jadi tidak perlu Git:

1. Buka [`xc_app_firewall_harden.py`](../xc_app_firewall_harden.py).
2. Klik **Download raw file** (ikon download di kanan atas kode).
3. Pindahkan ke sebuah folder, misalnya `xc-hardening`. Backup dan laporan disimpan di sana, di dalam `backup-app-firewall/` dan `report-app-firewall/`.

## Cara pakai

Buka terminal di folder itu, lalu jalankan:

```bash
python3 xc_app_firewall_harden.py --lang id
```

Tanpa `--lang id`, script memakai bahasa Inggris.

Script akan menanyakan mode, tenant, namespace, dan token. Token tidak tampil saat diketik dan tidak pernah disimpan.

| Mode | Fungsi |
|---|---|
| 1. Dry-run (default) | Mengecek semua policy dan membuat laporan. Tidak ada yang diubah. |
| 2. Apply | Backup, lalu meng-harden tiap policy setelah Anda konfirmasi. |
| 3. Rollback | Mengembalikan semua policy dari satu run, atau satu policy saja. |
| 4. Backup | Hanya mem-backup semua policy. Tidak ada yang diubah. |

Dry-run dan apply lebih dulu menampilkan tabel posture saat ini. Tanda `*` berarti setting belum sesuai rekomendasi:

```
+----------+--------------+---------------+---------------------------+--------------------+----------------------+---------------------+
| Policy   | Mode         | Signature     | Violations / Attack types | Proteksi lain      | Bot                  | AI                  |
+==========+==============+===============+===========================+====================+======================+=====================+
| web-waf  | MONITORING * | High: BLOCK   | Viol: 6 disabled *        | Threat: ENABLED    | Malicious: BLOCK     | NOT SET *           |
| ns: app1 |              | Medium: BLOCK | Attack: semua enabled     | Staging: NOT SET * | Suspicious: REPORT * | Risk: - *           |
| 7 gap    |              | Low: IGNORE * |                           | Tuning: ENABLED    | Good: REPORT         |                     |
+----------+--------------+---------------+---------------------------+--------------------+----------------------+---------------------+
| api-waf  | BLOCKING     | High: BLOCK   | Viol: semua enabled       | Threat: ENABLED    | Malicious: BLOCK     | ENABLED             |
| ns: app1 |              | Medium: BLOCK | Attack: semua enabled     | Staging: DISABLED  | Suspicious: BLOCK    | Risk: High & Medium |
| HARDENED |              | Low: BLOCK    |                           | Tuning: ENABLED    | Good: REPORT         |                     |
+----------+--------------+---------------+---------------------------+--------------------+----------------------+---------------------+
  * = belum sesuai rekomendasi
```

Di mode apply, setelah itu pilih cara hardening untuk tiap policy:

| Pilihan | Arti |
|---|---|
| `a` | Terapkan semua rekomendasi |
| `m` | Terapkan semua, tapi enforcement mode tidak diubah |
| `p` | Pilih satu per satu |
| `q` | Keluar |

### Opsi command line

Semua opsi boleh dikosongkan. Kalau ada yang diperlukan tetapi belum diisi, script akan menanyakannya.

| Opsi | Nilai | Keterangan |
|---|---|---|
| `--mode` | `dry-run`, `apply`, `rollback`, atau `backup` | Mode yang dijalankan. Lihat tabel mode di atas. |
| `--tenant` | Nama, hostname, atau URL | Misalnya `mytenant` |
| `-n`, `--namespace` | Satu, beberapa dipisah koma, atau `all` | Misalnya `app1,app2` |
| `--rollback` | Path folder run atau file `*.before.json` | Backup yang mau dikembalikan. Tidak perlu ditambah `--mode`. |
| `--lang` | `en` (default) atau `id` | Bahasa |
| `-h`, `--help` | | Menampilkan bantuan |

Nilai opsi ditulis dengan spasi atau `=`, misalnya `--mode apply` atau `--mode=apply`.

```bash
python3 xc_app_firewall_harden.py --lang id --mode dry-run --tenant mytenant -n app1,app2
python3 xc_app_firewall_harden.py --lang id --mode apply --tenant mytenant -n all
python3 xc_app_firewall_harden.py --lang id --mode backup --tenant mytenant -n all
```

Di mode apply, script tetap menanyakan apa yang mau di-harden dan meminta konfirmasi sebelum setiap update.

**API token:** Tidak ada opsi untuk token, supaya token tidak tersimpan di history terminal. Kalau tidak mau mengetiknya setiap kali, simpan di variabel `XC_API_TOKEN`. Dengan perintah ini, token tidak tampil saat di-paste, dan variabelnya hilang saat terminal ditutup:

```bash
read -rs XC_API_TOKEN && export XC_API_TOKEN
```

### Laporan

Dry-run dan apply membuat `recommendations.txt` dan `recommendations.csv` di `report-app-firewall/<tenant>_<waktu>/`. Di mode apply, folder backup dari run yang sama memakai nama yang sama. Isinya apa saja yang belum di-harden di tiap policy, alasannya, dan langkah berikutnya. Setting yang Anda tolak dan update yang gagal ikut ditandai.

### Backup

Mode backup menyimpan semua policy di namespace yang dipilih ke `backup-app-firewall/<tenant>_<waktu>_backup/`. Kalau ada satu policy yang tidak bisa dibaca, yang lain tetap disimpan. Pakai mode ini sebelum mengubah sesuatu secara manual, atau untuk menyimpan salinan.

### Rollback

```bash
# semua policy dari satu run
python3 xc_app_firewall_harden.py --lang id --rollback backup-app-firewall/<run>

# satu policy
python3 xc_app_firewall_harden.py --lang id --rollback backup-app-firewall/<run>/<namespace>/<policy>.before.json
```

Rollback mengembalikan seluruh isi policy, jadi perubahan yang dibuat setelah backup ikut hilang. Sebelum rollback, script menampilkan perbedaannya dan menyimpan kondisi terakhir.

Untuk run dari mode backup, policy yang masih sama dilewati, dan sisanya ditanyakan satu per satu. Policy yang sudah dihapus dari tenant tidak bisa dikembalikan, karena rollback hanya meng-update policy yang masih ada.

## Sebelum dipakai di produksi

1. Mulai dengan dry-run, lalu coba di satu policy non-produksi.
2. Policy di namespace `shared` bisa berdampak ke banyak aplikasi. Script meminta Anda mengetik nama policy sebelum mengubahnya.
