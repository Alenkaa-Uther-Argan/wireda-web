# Changelog — Web & REST API Brute-Force IDS/IPS

## [2.0.0] - 2027-01-01
### Security
- Menambahkan kanonikalisasi IPv4/IPv6 penuh, konversi `::ffff:` IPv4-mapped, dan penolakan IPv6 `%scope_id` untuk mencegah injeksi konfigurasi Nginx.
- Mengubah ekstraksi `X-Forwarded-For` menjadi penelusuran kanan-ke-kiri dengan dukungan subnet CIDR `trusted_proxies`.
- Menambahkan proteksi SSRF (`@authority` / `//`), pembersihan header XFF upstream, batas ukuran body `413`, penolakan `Transfer-Encoding` chunked `501`, timeout soket, dan kuota semaphore pada `AuthGuardHandler`.
- Menambahkan normalisasi URL path anti-bypass (double percent-decode, penghapusan parameter matriks `;`, dan `posixpath.normpath`).
- Menambahkan sanitasi karakter kontrol/ANSI pada output terminal serta penguncian izin file log `0600` anti-symlink.

### Fixed
- Mempertahankan respons redirect `302` beserta `Set-Cookie` pada mode HTTP Auth Guard dan mendukung method `OPTIONS`, `PUT`, `PATCH`, `DELETE`, dan `HEAD`.
- Menambahkan pelacakan `inode` pada `tail_log_file` untuk menangani `logrotate` serta mencegah pemotongan baris log parsial.
- Menambahkan dukungan `ip6tables` untuk pemblokiran IPv6 di Linux, penulisan atomik `blocked_ips_nginx.conf`, *alert cooldown*, dan kedaluwarsa per-item pada deteksi *Password Spraying*.

## [1.0.0] - 2026-12-31
### Added
- Rilis awal mesin IDS & IPS Brute Force Web/API mandiri (Nginx/Apache Combined & JSON Log Tailer + HTTP Reverse-Proxy Guard).
