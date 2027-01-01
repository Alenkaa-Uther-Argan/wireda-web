# Web & REST API Brute-Force IDS & IPS (`web_ids_ips.py`)

[![CI](https://github.com/Alenkaa-Uther-Argan/web-api-bruteforce-ids-ips/actions/workflows/ci.yml/badge.svg)](https://github.com/Alenkaa-Uther-Argan/web-api-bruteforce-ids-ips/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Dependencies: Zero](https://img.shields.io/badge/dependencies-zero%20(stdlib)-brightgreen.svg)
![Platform: Windows | Linux](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-informational.svg)

Sistem **Intrusion Detection System (IDS)** dan **Intrusion Prevention System (IPS)** mandiri berbasis Python (100% *Python Standard Library*, tanpa dependensi pihak ketiga) untuk mendeteksi dan memblokir serangan *brute force* pada lapisan Aplikasi Web dan REST API (Layer 7).

---

## Daftar Isi
- [Arsitektur & Cara Kerja](#arsitektur--cara-kerja)
- [Aturan Deteksi (IDS)](#aturan-deteksi-ids)
- [Mekanisme Pencegahan Aktif (IPS) & Keamanan](#mekanisme-pencegahan-aktif-ips--keamanan)
- [Instalasi & Persyaratan](#instalasi--persyaratan)
- [Panduan Penggunaan CLI](#panduan-penggunaan-cli)
- [Integrasi dengan Nginx](#integrasi-dengan-nginx)
- [Format Output Alert (JSONL)](#format-output-alert-jsonl)
- [Pengujian & Simulasi Serangan](#pengujian--simulasi-serangan)

---

## Arsitektur & Cara Kerja

Modul ini dapat dijalankan dalam **dua mode akuisisi trafik**:
1. **Mode Real-Time Log Tailer (`--log-file`):** Memantau file `access.log` (format *Nginx/Apache Combined* maupun *JSON Auth Log*) secara *streaming*, tahan terhadap rotasi file (`logrotate` via pelacakan `inode`) dan baris yang belum selesai ditulis (*partial line safe*).
2. **Mode Inline HTTP Reverse-Proxy Auth Guard (`--guard-port`):** Berdiri di depan backend aplikasi web untuk memfilter permintaan login secara langsung, menerapkan *Tarpit Delay*, atau memutus serangan dengan `HTTP 429 Too Many Requests` sebelum membebani database autentikasi.

```mermaid
flowchart LR
    A["Client / Attacker"] --> B["HTTP Auth Guard / Nginx Log"]
    B --> C["Normalisasi Path & Validasi XFF (Right-to-Left)"]
    C --> D["Multi-Horizon Engine (Fast 60s & Slow 1800s)"]
    D --> E["IDS: Console + alerts_web.jsonl (0600)"]
    D --> F["IPS: HTTP 429 + Tarpit + Atomic Nginx Deny + OS Firewall"]
```

Detail keputusan arsitektur dan mitigasi keamanan dijelaskan lebih lanjut di [docs/ARCHITECTURE_AND_SECURITY.md](./docs/ARCHITECTURE_AND_SECURITY.md).

---

## Aturan Deteksi (IDS)

Mesin menggunakan **Exponentially Decaying Score** ($S_{\text{new}} = S_{\text{old}} \cdot e^{-\Delta t / \tau} + w$) sehingga bebas dari celah *fixed-window boundary burst* dan hemat memori ($O(1)$ per entitas, dibatasi dengan kapasitas *LRU*).

| Nama Rule | Severity | Skenario Serangan yang Dideteksi | Aksi Rekomendasi / IPS |
| :--- | :---: | :--- | :--- |
| `WEB_SINGLE_IP_BRUTE_FORCE` | `MEDIUM` / `HIGH` | Kecepatan gagal login tinggi (`400/401/403/422`) dari satu IP, diperkuat deteksi *robotic cadence* ($CV < 0.15$) dan `User-Agent` tool ofensif (`Hydra`, `FFUF`, `WFuzz`, `Medusa`, `SQLMap`). | Tarpit Delay / Blokir IP (`Exponential Backoff`) |
| `WEB_PASSWORD_SPRAYING` | `HIGH` | Satu IP mencoba login ke banyak akun unik (`>= 5` akun dalam jendela lambat 30 menit) untuk menghindari *account lockout*. | Blokir IP (`Exponential Backoff`) |
| `WEB_USERNAME_ENUMERATION` | `HIGH` | Satu IP memindai banyak akun yang tidak terdaftar (`404` atau `user_exists=false`). | Blokir IP (`Exponential Backoff`) |
| `WEB_DISTRIBUTED_ACCOUNT_ATTACK` | `HIGH` | Banyak IP berbeda (*botnet* / *rotating proxy*) menyerang satu akun target yang sama. | Wajibkan *Step-Up MFA / CAPTCHA* (**tidak** mengunci akun agar terhindar dari *Self-DoS*) |
| `WEB_COMPROMISE_FAIL_THEN_SUCCESS` | `CRITICAL` | Login **sukses** (`200`/`201`/`204`/`302`) terjadi sesaat setelah rentetan percobaan *brute force* pada IP atau akun tersebut. | Peringatan Kritis & Rekomendasi Pencabutan Sesi |

---

## Mekanisme Pencegahan Aktif (IPS) & Keamanan

- **Anti-XFF-Spoofing (Right-to-Left Hop Walking):** Header `X-Forwarded-For` hanya dipercaya jika koneksi langsung berasal dari `--trusted-proxies`, dan dievaluasi dari **kanan ke kiri** sehingga penyerang tidak dapat memalsukan `X-Forwarded-For: 127.0.0.1` di sisi kiri untuk menembus *whitelist*.
- **Kanonikalisasi IPv4/IPv6 & Anti-Config-Injection:** Menolak IPv6 *Zone/Scope ID* (`%`) yang dapat disalahgunakan untuk menginjeksi direktif Nginx, mengonversi `::ffff:x.x.x.x` ke IPv4 murni, dan menyamakan format kompresi IPv6.
- **Anti-Path-Bypass & Anti-SSRF:** Mendekode *percent-encoding* ganda (`/%6cogin`), menghapus parameter matriks (`;jsessionid=...`), menormalisasi *dot-segments* (`/api/./login`), menolak target SSRF (`@host`, `//host`), serta meneruskan respons redirect login `302` beserta header `Set-Cookie` secara utuh.
- **Penulisan Atomik Daftar Blokir Nginx:** Pembaruan `blocked_ips_nginx.conf` ditulis ke file sementara (`.tmp`) dengan `fsync` lalu dipindahkan secara atomik via `os.replace()` agar `nginx -s reload` tidak pernah membaca file setengah jadi.
- **Exponential Backoff & Auto-Unban:** Durasi blokir meningkat otomatis bagi pelanggar berulang (`base_ban_seconds * 2^(offenses - 1)`, maksimal 24 jam) dan dicabut otomatis saat masa blokir habis.

---

## Instalasi & Persyaratan

- **Python:** Versi `3.10` atau lebih baru (tidak memerlukan `pip install` paket apa pun).
- **Sistem Operasi:** Cross-platform (**Windows** & **Linux**). Hak akses *Administrator* / `root` hanya diperlukan bila mengaktifkan flag `--enable-os-firewall`.

---

## Panduan Penggunaan CLI

| Argumen CLI | Default | Deskripsi |
| :--- | :--- | :--- |
| `--mode {ids,ips}` | `ids` | `ids` hanya mendeteksi & mencatat log; `ips` mengaktifkan pemblokiran aktif. |
| `--log-file PATH` | — | Memantau file log akses Nginx/Apache Combined atau JSON secara *real-time*. |
| `--guard-port PORT` | — | Menjalankan server *HTTP Reverse-Proxy Auth Guard* pada port tersebut. |
| `--guard-host HOST` | `127.0.0.1` | Alamat IP bind untuk *HTTP Auth Guard*. |
| `--upstream URL` | `http://127.0.0.1:5000` | URL server aplikasi backend yang dilindungi oleh *HTTP Auth Guard*. |
| `--ban-seconds SEC` | `300` | Durasi blokir awal dalam detik sebelum penggandaan *Exponential Backoff*. |
| `--whitelist LIST` | `127.0.0.0/8,::1` | Daftar IP atau subnet CIDR yang tidak boleh diblokir (pisahkan dengan koma). |
| `--trusted-proxies LIST` | `""` | Daftar IP/CIDR *load balancer* atau *reverse proxy* resmi milik Anda. |
| `--alert-log PATH` | `alerts_web.jsonl` | Lokasi penyimpanan file log peringatan berformat JSON Lines (`0600`). |
| `--nginx-blocklist PATH` | `blocked_ips_nginx.conf` | Lokasi file daftar `deny <ip>;` untuk di-*include* ke konfigurasi Nginx. |
| `--enable-os-firewall` | `False` | Ikut memblokir IP penyerang di Windows Firewall (`netsh`) atau Linux (`iptables`/`ip6tables`). |

### Contoh Perintah

```bash
# 1. Mode IDS (Hanya Deteksi) pada access.log Nginx
python web_ids_ips.py --mode ids --log-file /var/log/nginx/access.log

# 2. Mode IPS pada log di belakang Load Balancer internal 10.0.0.0/24
python web_ids_ips.py --mode ips \
  --log-file /var/log/nginx/access.log \
  --trusted-proxies 10.0.0.0/24 \
  --nginx-blocklist /etc/nginx/snippets/blocked_ips_nginx.conf \
  --ban-seconds 300

# 3. Mode IPS Inline sebagai HTTP Auth Guard di depan aplikasi backend (port 8080 -> 5000)
python web_ids_ips.py --mode ips \
  --guard-port 8080 \
  --guard-host 0.0.0.0 \
  --upstream http://127.0.0.1:5000 \
  --whitelist 127.0.0.0/8,::1,192.168.1.10
```

---

## Integrasi dengan Nginx

Tambahkan baris `include` berikut di dalam blok `http` atau `server` pada konfigurasi Nginx Anda:

```nginx
server {
    listen 80;
    server_name app.example.com;

    include /etc/nginx/snippets/blocked_ips_nginx.conf;

    location / {
        proxy_pass http://127.0.0.1:5000;
    }
}
```

Gunakan watcher ringan (misalnya `systemd.path` atau `inotifywait`) untuk menjalankan `nginx -t && nginx -s reload` saat `blocked_ips_nginx.conf` diperbarui.

---

## Format Output Alert (JSONL)

Setiap peringatan disimpan satu objek JSON per baris di `alerts_web.jsonl`:

```json
{
  "timestamp": 1798775863.0,
  "severity": "HIGH",
  "rule_name": "WEB_SINGLE_IP_BRUTE_FORCE",
  "source_ip": "203.0.113.55",
  "target_user": "admin",
  "path": "/api/login?username=admin",
  "risk_score": 84.5,
  "action_taken": "BLOCKED_IP_120S",
  "message": "Brute force Web/API dari IP 203.0.113.55 ke /api/login?username=admin (skor=4.88, bot_cadence=False, tool_ua=True)",
  "metadata": {
    "fast_score": 4.88,
    "robotic": false,
    "scanner_ua": true
  }
}
```

---

## Pengujian & Simulasi Serangan

```bash
# Menjalankan 14 unit, integration, & adversarial security tests
python -m unittest discover -s . -p "test_*.py" -v

# Menjalankan simulasi 4 skenario serangan Web/API (Hydra, Spraying, Botnet, Account Takeover)
python simulate_web_attack.py
```
