FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    TZ=Asia/Jakarta

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl dropbear passwd procps python3 tzdata unzip \
    && rm -rf /var/lib/apt/lists/*

RUN grep -qxF '/bin/false' /etc/shells || echo '/bin/false' >> /etc/shells

RUN mkdir -p /tmp/xray_ext /usr/local/share/xray \
    && curl -fSL https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip -o /tmp/xray.zip \
    && unzip -oq /tmp/xray.zip -d /tmp/xray_ext \
    && mv /tmp/xray_ext/xray /usr/local/bin/xray \
    && chmod +x /usr/local/bin/xray \
    && (mv /tmp/xray_ext/*.dat /usr/local/share/xray/ || true) \
    && rm -rf /tmp/xray.zip /tmp/xray_ext \
    && curl -fSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o /usr/local/bin/cloudflared \
    && chmod +x /usr/local/bin/cloudflared

RUN mkdir -p /etc/xray /etc/dropbear /var/log \
    && touch /var/log/xray.log /var/log/proxy_wrapper.log /var/log/panel.log \
             /var/log/udpgw.log /var/log/watchdog.log /var/log/cloudflared.log

COPY panel.py /usr/local/bin/panel.py
COPY panel_tpl.html /usr/local/bin/panel_tpl.html
COPY proxy_wrapper.py /usr/local/bin/proxy_wrapper.py
COPY watchdog.sh /usr/local/bin/watchdog.sh
COPY badvpn-udpgw /usr/local/bin/badvpn-udpgw
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod +x /usr/local/bin/watchdog.sh /usr/local/bin/badvpn-udpgw /usr/local/bin/entrypoint.sh \
    && chmod 644 /usr/local/bin/panel_tpl.html \
    && python3 -m py_compile /usr/local/bin/panel.py /usr/local/bin/proxy_wrapper.py \
    && bash -n /usr/local/bin/watchdog.sh /usr/local/bin/entrypoint.sh

EXPOSE 22 8080 8090

CMD ["/usr/local/bin/entrypoint.sh"]
