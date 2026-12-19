#!/bin/bash
set -euo pipefail

mkdir -p /etc/xray /etc/dropbear /var/log
touch /var/log/xray.log /var/log/proxy_wrapper.log /var/log/panel.log \
      /var/log/udpgw.log /var/log/watchdog.log /var/log/cloudflared.log

grep -qxF '/bin/false' /etc/shells || echo '/bin/false' >> /etc/shells

if [ -d /data ]; then
  mkdir -p /data/xray /data/dropbear
  if [ ! -L /etc/xray ]; then
    cp -rn /etc/xray/* /data/xray/ 2>/dev/null || true
    rm -rf /etc/xray
    ln -s /data/xray /etc/xray
  fi
  if [ ! -L /etc/dropbear ]; then
    cp -rn /etc/dropbear/* /data/dropbear/ 2>/dev/null || true
    rm -rf /etc/dropbear
    ln -s /data/dropbear /etc/dropbear
  fi
  if [ ! -L /etc/panel_cfg.json ]; then
    [ -f /etc/panel_cfg.json ] && [ ! -f /data/panel_cfg.json ] && cp /etc/panel_cfg.json /data/panel_cfg.json
    rm -f /etc/panel_cfg.json
    ln -s /data/panel_cfg.json /etc/panel_cfg.json
  fi
fi

if [ -n "${XRAY_CONFIG_B64:-}" ] && [ ! -s /etc/xray/config.json ]; then
  printf '%s' "$XRAY_CONFIG_B64" | tr -d ' \t\r\n' | base64 -d > /etc/xray/config.json
  echo "[entrypoint] /etc/xray/config.json dipulihkan dari XRAY_CONFIG_B64."
fi

if [ -n "${PANEL_CFG_B64:-}" ] && [ ! -s /etc/panel_cfg.json ]; then
  printf '%s' "$PANEL_CFG_B64" | tr -d ' \t\r\n' | base64 -d > /etc/panel_cfg.json
  echo "[entrypoint] /etc/panel_cfg.json dipulihkan dari PANEL_CFG_B64."
elif [ ! -s /etc/panel_cfg.json ]; then
  echo '{"domain":"'${DOMAIN:-example.com}'","port":"443"}' > /etc/panel_cfg.json
  echo "[entrypoint] /etc/panel_cfg.json diinisialisasi default."
fi

if [ -n "${SSH_PW_B64:-}" ] && [ ! -s /etc/xray/ssh_pw.json ]; then
  printf '%s' "$SSH_PW_B64" | tr -d ' \t\r\n' | base64 -d > /etc/xray/ssh_pw.json
  echo "[entrypoint] /etc/xray/ssh_pw.json dipulihkan dari SSH_PW_B64."
fi

if [ ! -s /etc/xray/config.json ]; then
  echo "[entrypoint] PERINGATAN: /etc/xray/config.json kosong. Set XRAY_CONFIG_B64 di Railway Variables." >&2
fi

if [ -n "${ROOT_PASS:-}" ]; then
  printf '%s\n%s\n' "$ROOT_PASS" "$ROOT_PASS" | /usr/bin/passwd root >/dev/null 2>&1 || true
  echo "[entrypoint] Password root diperbarui dari ROOT_PASS."
fi

python3 - << 'PY'
import json, os, pwd, re, shutil, subprocess

pw_file = "/etc/xray/ssh_pw.json"
if not os.path.isfile(pw_file):
    raise SystemExit(0)

useradd = shutil.which("useradd") or "/usr/sbin/useradd"
passwd = shutil.which("passwd") or "/usr/bin/passwd"

try:
    with open(pw_file) as f:
        data = json.load(f)
except Exception as e:
    print("[entrypoint] Gagal membaca ssh_pw.json:", e)
    raise SystemExit(0)

for u, p in data.items():
    if not isinstance(u, str) or not isinstance(p, str):
        continue
    if u == "root" or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", u):
        continue
    try:
        pwd.getpwnam(u)
    except KeyError:
        subprocess.run([useradd, "-M", "-s", "/bin/false", u], check=False)
    r = subprocess.run([passwd, u], input=f"{p}\n{p}\n", text=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if r.returncode == 0:
        print(f"[entrypoint] Akun SSH dipulihkan: {u}")
    else:
        print(f"[entrypoint] Gagal set password akun SSH: {u}")
PY

nohup /usr/local/bin/watchdog.sh >/dev/null 2>&1 &
exec /usr/sbin/dropbear -R -F -E -K 15 -p 22
