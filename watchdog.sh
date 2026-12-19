#!/bin/bash
while true; do
  if [ -s /etc/xray/config.json ] && ! pgrep -f "[x]ray run" > /dev/null; then
    echo "[$(date)] Xray mati! Menyalakan ulang..." >> /var/log/watchdog.log
    nohup /usr/local/bin/xray run -config /etc/xray/config.json >> /var/log/xray.log 2>&1 &
  fi

  if ! pgrep -f "/usr/local/bin/[p]roxy_wrapper.py" > /dev/null; then
    echo "[$(date)] Proxy wrapper mati! Menyalakan ulang..." >> /var/log/watchdog.log
    nohup python3 /usr/local/bin/proxy_wrapper.py >> /var/log/proxy_wrapper.log 2>&1 &
  fi

  if ! pgrep -f "/usr/local/bin/[p]anel.py" > /dev/null; then
    echo "[$(date)] Panel mati! Menyalakan ulang..." >> /var/log/watchdog.log
    nohup python3 /usr/local/bin/panel.py >> /var/log/panel.log 2>&1 &
  fi

  if ! pgrep -f "[b]advpn-udpgw" > /dev/null; then
    echo "[$(date)] UDPGW mati! Menyalakan ulang..." >> /var/log/watchdog.log
    nohup /usr/local/bin/badvpn-udpgw --listen-addr 127.0.0.1:7300 --max-clients 500 --max-connections-for-client 10 >> /var/log/udpgw.log 2>&1 &
  fi

  if [ -n "${CF_TOKEN:-}" ] && ! pgrep -f "[c]loudflared tunnel" > /dev/null; then
    echo "[$(date)] Cloudflared mati! Menyalakan ulang..." >> /var/log/watchdog.log
    nohup /usr/local/bin/cloudflared tunnel --no-autoupdate run --token "$CF_TOKEN" >> /var/log/cloudflared.log 2>&1 &
  fi

  sleep 3
done
