# App Firewall Hardening

[Halaman utama](../README.id.md) | **App Firewall** | [HTTP load balancer](http-lb.id.md) | [English](app-firewall.md) | Bahasa Indonesia

Cara memakai `xc_app_firewall_harden.py`, script untuk mengecek policy App Firewall dan membantu memperbaikinya satu per satu. Rekomendasinya adalah hardening minimal yang kami sarankan, bukan best practice resmi dari F5.

## Cara kerja

```mermaid
flowchart TD
    A[Isi mode, tenant, namespace, dan API token] --> M{Mode?}
    M -- dry-run --> P[Baca semua policy dan tampilkan tabel posture]
    P --> R[Buat laporan]
    M -- apply --> B[Backup semua policy dan tampilkan tabel posture]
    B --> D{Mulai hardening?}
    D -- tidak --> R
    D -- ya --> E{Harden policy ini?}
    E -- tidak --> H{Masih ada policy?}
    E -- ya --> F[Pilih yang mau di-harden]
    F --> G[Tampilkan sebelum dan sesudah]
    G --> S{Kirim update?}
    S -- tidak --> H
    S -- ya --> U[Update, lalu baca ulang untuk verifikasi]
    U --> V{Tersimpan dengan benar?}
    V -- ya --> H
    V -- tidak --> W[Tawarkan rollback kalau policy berubah]
    W --> H
    H -- ya --> E
    H -- tidak --> R
```

Kalau policy diubah orang lain setelah backup, update dibatalkan. Script lalu menawarkan untuk mem-backup versi terbaru dan mengulangi pertanyaannya.

[Rollback](#rollback) dan [backup](#backup) adalah mode terpisah, dijelaskan di bawah.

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

**Violations:** Di XC, ada enam violation yang nonaktif secara default karena bisa ikut mendeteksi trafik yang sah. Pilihan *minimum* mengaktifkan semua violation yang aktif secara default, ditambah satu dari enam itu: *Failed to convert character*. Lima sisanya opsional.

Lima violation itu kami biarkan nonaktif karena bisa memblokir banyak trafik yang sah. *Failed to convert character* juga bisa menimbulkan false positive, terutama kalau aplikasi Anda memakai character encoding yang berbeda ([K7921](https://my.f5.com/manage/s/article/K7921)), tetapi manfaatnya sepadan: karakter dengan encoding yang rusak sering dipakai untuk menyembunyikan serangan dari firewall. Salah satu contohnya adalah dua celah PHP yang mitigasinya disarankan F5 dengan violation ini di produk WAF lainnya ([K000164643](https://my.f5.com/manage/s/article/K000164643)).

Kalau ada request sah yang terblokir, kecualikan violation ini hanya untuk domain dan path tersebut lewat WAF exclusion rule, dan biarkan tetap aktif untuk yang lain.

**Bot suspicious:** Blokir. Banyak penyerang tidak memakai tool yang mudah dikenali. Mereka mengirim serangan lewat tool dan library sehari-hari, atau mengganti User-Agent tool serangannya supaya terlihat seperti itu:

| Kategori di XC | Contoh | Default XC |
|---|---|---|
| Malicious | `sqlmap`, `nikto`, Nmap | Block |
| **Suspicious** | `curl`, `wget`, `python-requests`, `Go-http-client`, `Scrapy`, Headless Chromium | **Hanya report** |

Dengan setting default, penyerang yang memakai `curl` atau script Python hanya dicatat. Karena itu, kami sarankan bot suspicious diblokir dari sekarang. Daftar lengkapnya ada di [referensi bot signature F5](https://docs.f5.com/distributed-cloud/reference/bots-signatures/), dan di sana bot suspicious ditulis sebagai *Untrusted*.

False positive bisa ditemukan dan diizinkan dalam hitungan menit, sedangkan serangan yang lolos bisa berdampak panjang. Jadi mulai dari yang ketat, lalu izinkan hanya yang Anda tahu memang sah, misalnya aplikasi mobile Anda sendiri atau integrasi dengan partner:

| Nama bot di security event | Cara mengizinkannya |
|---|---|
| Nama spesifik, misalnya `okhttp` atau `dart io` | WAF exclusion rule di load balancer, untuk nama bot itu dan hanya di domain dan path yang memerlukannya |
| `UNKNOWN` | Service policy yang mencocokkan domain dan User-Agent persisnya. Jangan mengecualikan `UNKNOWN` lewat WAF exclusion rule: rule itu tidak bisa mencocokkan User-Agent, jadi semua bot tak dikenal di domain dan path tersebut ikut diizinkan. |

### Mengizinkan bot UNKNOWN dengan service policy

> [!TIP]
> **Contoh JSON siap pakai ada di bawah.** Klik barisnya untuk membuka, lalu pakai tombol copy di kanan atas kode. Satu policy cukup untuk semua aplikasi, dengan satu rule per domain.

<details>
<summary><b>Contoh JSON: service policy untuk bot UNKNOWN (klik untuk membuka)</b></summary>

```json
{
  "metadata": {
    "name": "allowed-unknown-suspicious-bot",
    "namespace": "default",
    "description": "Allow known clients that are detected as a bot with the name UNKNOWN",
    "disable": false
  },
  "spec": {
    "any_server": {},
    "rule_list": {
      "rules": [
        {
          "metadata": {
            "name": "app1-example-com",
            "description": "UNKNOWN bot allowed on app1.example.com"
          },
          "spec": {
            "action": "NEXT_POLICY",
            "any_client": {},
            "any_ip": {},
            "any_asn": {},
            "domain_matcher": {
              "exact_values": [
                "app1.example.com"
              ]
            },
            "headers": [
              {
                "name": "User-Agent",
                "item": {
                  "exact_values": [
                    "replace-with-user-agent-1"
                  ]
                }
              }
            ],
            "waf_action": {
              "app_firewall_detection_control": {
                "exclude_bot_name_contexts": [
                  {
                    "bot_name": "UNKNOWN"
                  }
                ]
              }
            },
            "bot_action": {
              "none": {}
            },
            "mum_action": {
              "default": {}
            }
          }
        },
        {
          "metadata": {
            "name": "app2-example-com",
            "description": "UNKNOWN bot allowed on app2.example.com"
          },
          "spec": {
            "action": "NEXT_POLICY",
            "any_client": {},
            "any_ip": {},
            "any_asn": {},
            "domain_matcher": {
              "exact_values": [
                "app2.example.com"
              ]
            },
            "headers": [
              {
                "name": "User-Agent",
                "item": {
                  "exact_values": [
                    "replace-with-user-agent-2"
                  ]
                }
              }
            ],
            "waf_action": {
              "app_firewall_detection_control": {
                "exclude_bot_name_contexts": [
                  {
                    "bot_name": "UNKNOWN"
                  }
                ]
              }
            },
            "bot_action": {
              "none": {}
            },
            "mum_action": {
              "default": {}
            }
          }
        },
        {
          "metadata": {
            "name": "next-policy",
            "description": "All other traffic: continue to the next service policy"
          },
          "spec": {
            "action": "NEXT_POLICY",
            "any_client": {},
            "any_ip": {},
            "any_asn": {},
            "waf_action": {
              "none": {}
            },
            "bot_action": {
              "none": {}
            },
            "mum_action": {
              "default": {}
            }
          }
        }
      ]
    }
  }
}
```

</details>

**Sesuaikan dulu nilai berikut:**

| Field | Ganti dengan |
|---|---|
| `metadata.namespace` | Namespace tempat policy dibuat. `default` hanya contoh. |
| `domain_matcher.exact_values` | Domain aplikasi Anda |
| `headers` > `User-Agent` > `exact_values` | User-Agent lengkap, disalin dari security event |
| `name` dan `description` tiap rule | Bebas. Nama tiap rule harus unik. |

Untuk aplikasi lain, salin salah satu rule domain dan letakkan di atas `next-policy`. Nama tenant tidak perlu diisi. Kalau Anda menyalin JSON dari policy lain yang memuat nama tenant, nama tenant Anda bisa dilihat di **Administration** > **Tenant Settings** > **Tenant Overview**.

User-Agent mudah dipalsukan. Kalau Anda tahu alamat IP client atau path yang dipakainya, tambahkan ke rule.

**Buat policy-nya:** Di XC Console, buka **Web App & API Protection**, lalu masuk ke **Manage** > **Service Policies** > **Service Policies** > **Add Service Policy**. Pindah ke **JSON**, ganti isinya dengan contoh di atas, lalu simpan.

**Pasang di load balancer:** Edit HTTP load balancer, lalu masuk ke **Common Security Controls** > **Service Policies** > **Apply Specified Service Policies**. Policy dicek dari atas ke bawah, jadi urutannya penting:

| Load balancer Anda | Urutan |
|---|---|
| Sudah punya service policy | Letakkan policy ini **paling atas**, atau minimal di atas policy yang mengizinkan client ini. Yang lain tidak perlu diubah. |
| Belum punya service policy | 1. Policy ini<br>2. `ves-io-allow-all`, bawaan XC |

> [!WARNING]
> **Tanpa allow di urutan akhir, semua trafik diblokir.** Begitu load balancer punya service policy, XC menolak setiap request yang tidak diizinkan oleh policy mana pun. Kalau ini satu-satunya policy, selalu tambahkan `ves-io-allow-all` di bawahnya.

**Yang dilakukan rule ini:** hanya deteksi bot `UNKNOWN` yang dikecualikan untuk client ini. Attack signature, violation, threat campaign, dan service policy Anda yang lain tetap berlaku, jadi request berbahaya dari client yang sama tetap bisa diblokir.

Action-nya **Next Policy**, bukan **Allow**. Pengecualiannya tetap melekat pada request, lalu XC melanjutkan ke service policy berikutnya, yang menentukan keputusan akhir. Dengan **Allow**, service policy di bawahnya, misalnya blokir negara atau IP, akan dilewati untuk client ini. F5 mendokumentasikan action yang sama untuk pengecualian App Firewall pada file upload ([K000150789](https://my.f5.com/manage/s/article/K000150789)).

**Uji dulu sebelum diandalkan.** Tunggu beberapa menit setelah menyimpan, kirim request berikut, lalu cek hasilnya di security event. App Firewall harus dalam mode blocking, dengan bot suspicious di-set ke Block:

| Request | Hasil yang diharapkan |
|---|---|
| Client Anda, request normal | Diizinkan |
| Client Anda, berisi serangan, misalnya `?id=<script>alert(1)</script>` | **Diblokir** App Firewall |
| Bot tak dikenal dengan User-Agent lain | **Diblokir** sebagai bot suspicious |
| Client Anda, dari negara atau IP yang diblokir service policy lain | **Diblokir** service policy tersebut |

```bash
curl -i -A "replace-with-user-agent-1" "https://app1.example.com/"
curl -i -A "replace-with-user-agent-1" "https://app1.example.com/?id=%3Cscript%3Ealert(1)%3C/script%3E"
curl -i -A "client-lain-yang-tidak-dikenal" "https://app1.example.com/"
```

Request yang diblokir juga bisa mengembalikan HTTP 200, dengan halaman "Request Rejected". Cek isi halamannya, jangan hanya status code-nya.

Kalau request pertama masih diblokir, pastikan User-Agent di rule sama persis dengan yang ada di security event, termasuk huruf besar dan kecilnya.

Kalau load balancer memakai **Apply Namespace Service Policies**, atur urutannya di **Active Service Policies** milik namespace. Urutan itu berlaku untuk semua load balancer yang memakai daftar tersebut.

## Cara pakai

[Download script-nya](../README.id.md#download) dulu. Setelah itu, buka terminal di folder tersebut, lalu jalankan:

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
| `m` | Terapkan semua, tetapi tetap di mode monitoring dulu. Hanya muncul kalau policy belum blocking, dan script meminta konfirmasi. |
| `p` | Pilih satu per satu |
| `q` | Keluar |

> [!WARNING]
> **Kami sangat menyarankan mode blocking.** Di mode monitoring, serangan hanya dicatat dan tetap sampai ke aplikasi Anda. Kalau memilih `m`, tinjau security event, lalu segera ubah ke blocking.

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

**API token:** Script menanyakannya setiap kali dijalankan. Tidak ada opsi untuk token, supaya token tidak tersimpan di history terminal. Kalau tidak mau mengetiknya setiap kali, simpan di variabel bernama `XC_API_TOKEN`:

1. Jalankan perintah ini. Perintahnya menunggu input dan tidak menampilkan apa pun:

   ```bash
   read -rs XC_API_TOKEN && export XC_API_TOKEN
   ```

2. Paste token Anda, lalu tekan Enter. Layar tetap kosong, dan itu normal.
3. Pastikan variabelnya sudah terisi. Perintah ini menampilkan `token sudah terisi` tanpa memperlihatkan isinya:

   ```bash
   [ -n "$XC_API_TOKEN" ] && echo "token sudah terisi"
   ```

4. Jalankan script di terminal yang sama. Token tidak akan ditanyakan lagi.

Variabel ini hilang saat terminal ditutup. Untuk menghapusnya lebih awal, jalankan `unset XC_API_TOKEN`.

### Laporan

Dry-run dan apply membuat `recommendations.txt` dan `recommendations.csv` di `report-app-firewall/<tenant>_<waktu>/`. Di mode apply, folder backup dari run yang sama memakai nama yang sama. Isinya apa saja yang belum di-harden di tiap policy, alasannya, dan langkah berikutnya. Setting yang Anda tolak dan update yang gagal ikut ditandai.

### Backup

Mode backup menyimpan semua policy di namespace yang dipilih ke `backup-app-firewall/<tenant>_<waktu>_backup/`. Kalau ada satu policy yang tidak bisa dibaca, yang lain tetap disimpan. Pakai mode ini sebelum mengubah sesuatu secara manual, atau untuk menyimpan salinan.

### Rollback

Kami sarankan memakai menu, karena semua backup langsung ditampilkan:

1. Jalankan `python3 xc_app_firewall_harden.py --lang id`, lalu pilih mode `3`.
2. Pilih `1` untuk mengembalikan semua policy dari satu run, atau `2` untuk satu policy saja.
3. Script menampilkan daftar backup, dari yang terbaru, lengkap dengan tanggal dan jamnya. Ketik nomor yang Anda pilih.
4. Periksa perbedaannya, lalu konfirmasi.

Kalau sudah tahu path-nya, Anda juga bisa memakai opsi:

```bash
# semua policy dari satu run
python3 xc_app_firewall_harden.py --lang id --rollback backup-app-firewall/<run>

# satu policy
python3 xc_app_firewall_harden.py --lang id --rollback backup-app-firewall/<run>/<namespace>/<policy>.before.json
```

Rollback mengembalikan seluruh isi policy, jadi perubahan yang dibuat setelah backup ikut hilang. Sebelum rollback, script menampilkan perbedaannya dan menyimpan kondisi terakhir.

Untuk run dari mode backup, policy yang masih sama dilewati, dan sisanya ditanyakan satu per satu. Policy yang sudah dihapus dari tenant tidak bisa dikembalikan, karena rollback hanya meng-update policy yang masih ada.

## Sebelum dipakai di produksi

1. Mulai dengan dry-run dan baca laporannya.
2. Apply ke satu atau dua policy dulu. Cek apakah perubahan konfigurasinya sudah sesuai, lalu lanjutkan ke yang lain secara bertahap.
3. Kalau ada trafik sah yang terblokir, izinkan trafik itu saja. Jangan mematikan proteksinya.
4. Policy di namespace `shared` bisa berdampak ke banyak aplikasi. Script meminta Anda mengetik nama policy sebelum mengubahnya.

---

[Halaman utama](../README.id.md) | **App Firewall** | [HTTP load balancer](http-lb.id.md) | [English](app-firewall.md) | Bahasa Indonesia
