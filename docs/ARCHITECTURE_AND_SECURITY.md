# Arsitektur Internal & Keamanan: Modul Web/API IDS & IPS

Dokumen ini menjelaskan keputusan rekayasa (*engineering decisions*) dan mekanisme pertahanan internal di dalam `web_ids_ips.py`.

## 1. Model Peluruhan Eksponensial Dua Horizon (*Dual-Horizon Exponential Decay*)

Penghitung berbasis *fixed window* (misalnya reset setiap menit pada detik `:00`) rentan terhadap serangan *boundary burst* (penyerang mengirim $N-1$ percobaan di detik `:59` dan $N-1$ percobaan di detik `:01`). Sementara itu, menyimpan seluruh *timestamp* di memori membutuhkan ruang $O(N)$ yang mudah diserang dengan *memory exhaustion*.

Modul ini menggunakan peluruhan eksponensial $O(1)$ pada dua konstanta waktu sekaligus:
- **Fast Horizon ($\tau_1 = 60\text{s}$):** Menangkap serangan *high-velocity dictionary brute force*.
- **Slow Horizon ($\tau_2 = 1800\text{s}$):** Menangkap *low-and-slow attack*, *password spraying*, dan korelasi *Account Takeover* (`Fail-then-Success`).

Jika baris log datang tidak berurutan (*out-of-order* dari beberapa worker aplikasi), peristiwa lama tetap dihitung dengan bobot yang telah meluruh $w \cdot e^{-(t_{\text{last}} - t_{\text{event}})/\tau}$ tanpa memundurkan penunjuk waktu `last_ts`.

## 2. Mitigasi Serangan Terhadap IDS/IPS (*Self-Protection*)

1. **Penanganan `X-Forwarded-For` Kanan-ke-Kiri:**
   Reverse proxy standar selalu menambahkan (*append*) alamat IP soket pengirim di ujung paling kanan header `X-Forwarded-For`. Mengambil elemen paling kiri (`xff.split(",")[0]`) memungkinkan penyerang mengirim `X-Forwarded-For: 127.0.0.1` agar dianggap localhost. Fungsi `extract_safe_client_ip()` menelusuri daftar IP dari kanan ke kiri, melewati jaringan yang termasuk dalam `trusted_proxies`, dan berhenti pada IP eksternal pertama.
2. **Penolakan IPv6 `%scope_id`:**
   Pustaka `ipaddress.ip_address()` pada Python 3.9+ mengizinkan *Zone ID* setelah karakter `%` tanpa validasi karakter ketat. Fungsi `canonicalize_ip()` menolak setiap input yang mengandung `%` sehingga mustahil menyuntikkan karakter `;` atau baris baru ke dalam `blocked_ips_nginx.conf`.
3. **Perlindungan HTTP Auth Guard terhadap SSRF & Slowloris:**
   - Menolak request target yang tidak diawali `/` tunggal (menutup celah SSRF `GET @169.254.169.254/...`).
   - Menghapus `X-Forwarded-For`, `X-Real-IP`, dan `Forwarded` mentah dari klien sebelum meneruskan request ke backend lokal.
   - Menggunakan `_NoRedirectHandler` agar status `302 Found` dan header `Set-Cookie` milik aplikasi web tidak ditelan oleh proxy.
   - Membatasi timeout soket (`10s`), ukuran body (`1 MiB`), jumlah koneksi paralel (`BoundedSemaphore(128)`), serta jumlah thread *tarpit* (`BoundedSemaphore(32)`).
4. **Isolasi Lock & Operasi I/O:**
   Pemanggilan `subprocess.run` untuk firewall OS dan penulisan disk (`alerts_web.jsonl` dengan izin `0600` tanpa mengikuti *symlink*, serta `os.replace()` atomik untuk konfigurasi Nginx) selalu dieksekusi **di luar** `self._lock` agar tidak memblokir pembacaan request HTTP paralel.

## 3. Keputusan Desain: Mengapa Serangan Terdistribusi Tidak Mengunci Akun?

Ketika ribuan IP botnet menyerang satu akun target (`WEB_DISTRIBUTED_ACCOUNT_ATTACK`), memblokir atau mengunci akun tersebut secara otomatis justru membantu penyerang melumpuhkan pengguna sah (*Account Lockout Denial of Service*). Oleh sebab itu, modul ini merekomendasikan aksi `REQUIRE_STEP_UP_MFA_OR_CAPTCHA` pada akun target sambil tetap memblokir IP penyerang yang melewati ambang per-IP.
