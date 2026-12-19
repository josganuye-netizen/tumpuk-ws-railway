# tumpuk-ws-railway

Stack **Xray-core + SSH Dropbear + WebSocket Proxy Wrapper + Cloudflared Tunnel + BadVPN UDPGW (7300) + Web Panel** siap deploy ke **Railway** menggunakan Docker.

## Fitur
- Single subdomain routing (WebSocket SSH/Xray & Web Panel jadi satu via `proxy_wrapper.py`)
- Web Panel tanpa login password *(akses di `https://domain-kamu/panel`)*
- `badvpn-udpgw` aktif otomatis di port `127.0.0.1:7300`
- `watchdog.sh` otomatis me-restart layanan yang mati
- Mendukung persistensi via Railway Volume (`/data`) atau Environment Variables (Base64)

> **Catatan Keamanan:** Web panel ini dikonfigurasi **tanpa password admin**. Disarankan menambahkan proteksi seperti **Cloudflare Access** di dashboard Cloudflare sebelum digunakan secara luas.

## Cara Deploy ke Railway
1. Fork atau hubungkan repository ini ke project **Railway** (pilih branch `main`, Railway otomatis mendeteksi `Dockerfile`).
2. Tambahkan **Environment Variables** di tab **Variables**:
   - `CF_TOKEN` *(wajib)* — Token Cloudflare Tunnel.
   - `XRAY_CONFIG_B64` *(wajib)* — Isi `/etc/xray/config.json` dalam format Base64 (`base64 -w 0 config.json`).
   - `DOMAIN` *(opsional)* — Domain utama kamu (default jika `PANEL_CFG_B64` kosong).
   - `SSH_PW_B64` *(opsional)* — Isi `/etc/xray/ssh_pw.json` dalam format Base64.
   - `PANEL_CFG_B64` *(opsional)* — Isi `/etc/panel_cfg.json` dalam format Base64.
   - `ROOT_PASS` *(opsional)* — Password root untuk login SSH via TCP Proxy Railway (port `22`).
3. *(Opsional)* Tambahkan **Volume** dengan Mount Path `/data` agar akun SSH/Xray baru tidak hilang saat redeploy.
4. Di Cloudflare Tunnel, arahkan Public Hostname/Route ke `http://127.0.0.1:8080`.
5. Deploy!

## Akses Panel
Buka `https://<domain-kamu>/panel`
