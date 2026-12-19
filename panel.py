#!/usr/bin/env python3
import base64, datetime, html, json, os, subprocess, time, urllib.parse, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT, USER, PASS = 8090, "admin", "josgan"
XRAY_CFG, CFG_FILE = "/etc/xray/config.json", "/etc/panel_cfg.json"
last = {"t": time.time(), "rx": 0, "tx": 0}

def get_cfg():
    try: return json.load(open(CFG_FILE))
    except: return {"domain": os.environ.get("DOMAIN", "example.com"), "port": "443"}

def net():
    rx = tx = 0
    for l in open("/proc/net/dev").readlines()[2:]:
        p = l.split()
        if not p[0].startswith("lo:"): rx += int(p[1]); tx += int(p[9])
    now = time.time(); dt = max(now - last["t"], 0.1)
    rm = max((rx - last["rx"]) * 8 / dt / 1e6, 0) if last["rx"] else 0
    tm = max((tx - last["tx"]) * 8 / dt / 1e6, 0) if last["tx"] else 0
    last.update({"t": now, "rx": rx, "tx": tx})
    g = lambda b: f"{b/(1024**3):.2f} GB"
    return g(rx+tx), g(rx), g(tx), f"{rm:.2f}", f"{tm:.2f}"

def load_x():
    try: return json.load(open(XRAY_CFG))
    except: return {"inbounds": []}

def list_x():
    return [{"p": ib["protocol"], "u": c.get("email", c.get("id", "u")), "s": c.get("password", c.get("id", ""))}
            for ib in load_x().get("inbounds", []) if ib.get("protocol") in ("vless", "vmess", "trojan")
            for c in ib.get("settings", {}).get("clients", [])]

def list_s():
    return [p[0] for l in open("/etc/passwd") for p in [l.strip().split(":")] if len(p)>=7 and p[6]=="/bin/false" and int(p[2])>=1000]


def sys_info():
    # RAM
    mi = {}
    try:
        for l in open("/proc/meminfo"):
            p = l.split()
            if len(p) >= 2: mi[p[0].rstrip(":")] = int(p[1])
        mt = mi.get("MemTotal", 1)
        ma = mi.get("MemAvailable", mi.get("MemFree", 0))
        mu = mt - ma
        ram_p = int(mu * 100 / mt)
        ram_t = f"{mu/1024:.0f} MB / {mt/1024:.0f} MB ({ram_p}%)"
    except:
        ram_p, ram_t = 0, "-"
    # Disk
    try:
        dp = subprocess.getoutput("df -h / | tail -n 1").split()
        disk_p = int(dp[4].rstrip("%")) if len(dp) >= 5 else 0
        disk_t = f"{dp[2]} / {dp[1]} ({dp[4]})" if len(dp) >= 5 else "-"
    except:
        disk_p, disk_t = 0, "-"
    # CPU Load
    try:
        ld = open("/proc/loadavg").read().split()[0]
    except:
        ld = "-"
    # Status Service
    svcs = [("Xray", "xray run"), ("Proxy Wrapper", "proxy_wrapper.py"), ("Dropbear", "dropbear"), ("Cloudflared", "cloudflared")]
    st_html = ""
    for name, pat in svcs:
        ok = subprocess.run(["pgrep", "-f", pat], capture_output=True).returncode == 0
        col = "#22c55e" if ok else "#ef4444"
        lbl = "ONLINE" if ok else "OFFLINE"
        st_html += f'<div style="display:flex;justify-content:space-between;padding:8px 10px;background:var(--bg);border-radius:10px;margin-bottom:6px;font-size:13px"><b>{name}</b><span style="color:{col};font-weight:800">● {lbl}</span></div>'
    bar = lambda pct, col: f'<div style="background:var(--soft);border-radius:99px;height:8px;overflow:hidden;margin:4px 0 10px"><div style="width:{min(pct,100)}%;height:100%;background:{col}"></div></div>'
    res = f'<div style="font-size:12px"><b>CPU Load:</b> {ld}</div><div style="height:8px"></div>'
    res += f'<div style="font-size:12px"><b>RAM:</b> {ram_t}</div>{bar(ram_p, "#38bdf8")}'
    res += f'<div style="font-size:12px"><b>Disk:</b> {disk_t}</div>{bar(disk_p, "#a855f7")}'
    return res + '<div style="margin-top:10px">' + st_html + '</div>'

def rlog(p):
    try: return "".join(open(p, errors="ignore").readlines()[-15:])
    except: return "-"

def mk_link(p, u, s, dom, prt):
    tls = "tls" if str(prt) == "443" else "none"
    sni = f"&sni={dom}" if tls == "tls" else ""
    if p == "vless": return f"vless://{s}@{dom}:{prt}?encryption=none&security={tls}{sni}&type=ws&host={dom}&path=%2Fvless#{u}"
    if p == "trojan": return f"trojan://{s}@{dom}:{prt}?security={tls}{sni}&type=ws&host={dom}&path=%2Ftrojan#{u}"
    o = {"v":"2","ps":u,"add":dom,"port":str(prt),"id":s,"aid":"0","scy":"auto","net":"ws","type":"none","host":dom,"path":"/vmess","tls":("tls" if tls=="tls" else ""),"sni":(dom if tls=="tls" else "")}
    return "vmess://" + base64.b64encode(json.dumps(o).encode()).decode()

def page(msg=""):
    c = get_cfg(); dom, prt = c["domain"], c["port"]
    xs, ss = list_x(), list_s()
    nt, nrx, ntx, rm, tm = net()
    acc = ""
    for x in xs:
        lk = mk_link(x["p"], x["u"], x["s"], dom, "443") + "\n" + mk_link(x["p"], x["u"], x["s"], dom, "80")
        acc += f'<div class="ai" data-s="{x["p"]}" data-u="{html.escape(x["u"].lower())}"><div class="ah"><b>{html.escape(x["u"])}</b><span class="bd">{x["p"].upper()}</span></div><pre>{html.escape(lk)}</pre><div class="acts"><button type="button" class="cpy" onclick="cp(this)">Salin</button><form method="POST" action="/del_xray" onsubmit="return confirm(\'Hapus {html.escape(x["u"])}?\')"><input type="hidden" name="proto" value="{x["p"]}"><input type="hidden" name="user" value="{html.escape(x["u"])}"><button class="del">Hapus</button></form></div></div>'
    for u in ss:
        acc += f'<div class="ai" data-s="ssh" data-u="{html.escape(u.lower())}"><div class="ah"><b>{html.escape(u)}</b><span class="bd">SSH</span></div><pre>Host: {dom}:{prt}\nPath: /ssh\nUser: {html.escape(u)}\nPass: {html.escape(get_ssh_pw(u))}</pre><div class="acts"><button type="button" class="cpy" onclick="cp(this)">Salin</button><form method="POST" action="/del_ssh" onsubmit="return confirm(\'Hapus SSH {html.escape(u)}?\')"><input type="hidden" name="user" value="{html.escape(u)}"><button class="del">Hapus</button></form></div></div>'
    t = open("/usr/local/bin/panel_tpl.html").read()
    reps = {"{{DOMAIN}}": html.escape(dom), "{{DPORT}}": html.escape(str(prt)),
            "{{MSG}}": f'<div class="msg">{html.escape(msg)}</div>' if msg else "",
            "{{TOTAL}}": str(len(xs)+len(ss)), "{{NX}}": str(len(xs)), "{{NS}}": str(len(ss)),
            "{{NET_T}}": nt, "{{NET_RX}}": nrx, "{{NET_TX}}": ntx, "{{RX_M}}": rm, "{{TX_M}}": tm,
            "{{ACC}}": acc or "<p style='text-align:center'>Belum ada akun.</p>",
            "{{LOG}}": html.escape(rlog("/var/log/proxy_wrapper.log") + "\n" + rlog("/var/log/panel.log")),
            "{{SYS}}": sys_info()}
    for k, v in reps.items(): t = t.replace(k, v)
    return t

import os
import re
import shutil
import signal
import time

SSH_PW_FILE = "/etc/xray/ssh_pw.json"

def load_ssh_pw():
    try:
        with open(SSH_PW_FILE) as _f:
            return json.load(_f)
    except Exception:
        return {}

def save_ssh_pw(data):
    os.makedirs(os.path.dirname(SSH_PW_FILE), exist_ok=True)
    with open(SSH_PW_FILE, "w") as _f:
        json.dump(data, _f, indent=2)

def get_ssh_pw(u):
    return load_ssh_pw().get(u, "(belum tersimpan)")

def _find_bin(name, candidates=()):
    w = shutil.which(name)
    if w:
        return w
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None

def _restart_bg(pkill_pat, cmd, log_path):
    subprocess.run(["pkill", "-f", pkill_pat], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    with open(log_path, "ab") as _lf:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=_lf,
            stderr=_lf,
            start_new_session=True,
        )

def _watchdog_running():
    return subprocess.run(
        ["pgrep", "-f", "/usr/local/bin/[w]atchdog.sh"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0

def _restart_xray():
    if _watchdog_running():
        subprocess.run(["pkill", "-f", "[x]ray run"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    xray_cfg = globals().get("XRAY_CFG", "/etc/xray/config.json")
    xray_bin = _find_bin("xray", ["/usr/local/bin/xray", "/usr/bin/xray"]) or "xray"
    _restart_bg("[x]ray run", [xray_bin, "run", "-config", xray_cfg], "/var/log/xray.log")

def _restart_wrapper():
    if _watchdog_running():
        subprocess.run(["pkill", "-f", "/usr/local/bin/[p]roxy_wrapper.py"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return
    py_bin = _find_bin("python3", ["/usr/bin/python3", "/usr/local/bin/python3"]) or "python3"
    _restart_bg("/usr/local/bin/[p]roxy_wrapper.py", [py_bin, "/usr/local/bin/proxy_wrapper.py"], "/var/log/proxy_wrapper.log")

def _restart_panel():
    pid = os.getpid()
    py_bin = _find_bin("python3", ["/usr/bin/python3", "/usr/local/bin/python3"]) or "python3"
    if _watchdog_running():
        code = (
            "import os, signal, time\n"
            "time.sleep(0.6)\n"
            f"try:\n    os.kill({pid}, signal.SIGTERM)\nexcept OSError:\n    pass\n"
        )
    else:
        code = (
            "import os, signal, subprocess, time\n"
            "time.sleep(1)\n"
            f"try:\n    os.kill({pid}, signal.SIGTERM)\nexcept OSError:\n    pass\n"
            "time.sleep(0.8)\n"
            "with open('/var/log/panel.log', 'ab') as f:\n"
            f"    subprocess.Popen([{py_bin!r}, '/usr/local/bin/panel.py'], stdin=subprocess.DEVNULL, stdout=f, stderr=f, start_new_session=True)\n"
        )
    subprocess.Popen(
        [py_bin, "-c", code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )

class H(BaseHTTPRequestHandler):
    def auth(self):
        return True
    def out(self, b):
        d = b.encode(); self.send_response(200); self.send_header("Content-Type", "text/html;charset=utf-8")
        self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)
    def do_GET(self):
        from urllib.parse import urlparse as _up, parse_qs as _pq
        _msg = _pq(_up(self.path).query).get("msg", [""])[0]
        if self.auth(): self.out(page(_msg))
    def do_POST(self):
        if not self.auth(): return
        f = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        msg = ""
        if self.path == "/create_xray":
            pr, u = f["proto"][0], f["user"][0].strip()
            s = f.get("secret", [""])[0].strip() or str(uuid.uuid4())
            if not u:
                msg = "Gagal: nama user Xray tidak boleh kosong."
            else:
                cfg = load_x()
                found = False
                for it in cfg.get("inbounds", []):
                    if it.get("protocol") == pr:
                        clients = it.setdefault("settings", {}).setdefault("clients", [])
                        if any(c.get("email") == u for c in clients):
                            msg = f"Gagal: {pr.upper()} {u} sudah ada."
                            found = None
                            break
                        c = {"password": s, "email": u} if pr == "trojan" else {"id": s, "email": u}
                        if pr == "vmess":
                            c["alterId"] = 0
                        clients.append(c)
                        found = True
                if found is True:
                    with open(XRAY_CFG, "w") as _xf:
                        json.dump(cfg, _xf, indent=2)
                    _restart_xray()
                    msg = f"{pr.upper()} {u} berhasil dibuat."
                elif found is False:
                    msg = f"Gagal: inbound {pr} tidak ditemukan."
        elif self.path == "/del_xray":
            pr, u = f["proto"][0], f["user"][0].strip()
            cfg = load_x()
            removed = 0
            for it in cfg.get("inbounds", []):
                if it.get("protocol") == pr:
                    old_clients = it.setdefault("settings", {}).get("clients", [])
                    new_clients = [c for c in old_clients if c.get("email") != u]
                    removed += len(old_clients) - len(new_clients)
                    it["settings"]["clients"] = new_clients
            if removed > 0:
                with open(XRAY_CFG, "w") as _xf:
                    json.dump(cfg, _xf, indent=2)
                _restart_xray()
                msg = f"{pr.upper()} {u} dihapus ({removed} entri)."
            else:
                msg = f"Gagal: {pr.upper()} {u} tidak ditemukan."
        elif self.path == "/create_ssh":
            u, p = f["user"][0].strip(), f["pass"][0].strip()
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", u):
                msg = "Gagal: username tidak valid (huruf kecil, angka, _, -)."
            elif not p:
                msg = "Gagal: password tidak boleh kosong."
            else:
                try:
                    d = max(1, int(f.get("days", ["30"])[0] or 30))
                except ValueError:
                    d = None
                if d is None:
                    msg = "Gagal: masa aktif (days) harus angka."
                else:
                    exp = (datetime.date.today() + datetime.timedelta(days=d)).isoformat()
                    ua = _find_bin("useradd", ["/usr/sbin/useradd", "/sbin/useradd"])
                    aa = _find_bin("adduser", ["/usr/sbin/adduser", "/usr/bin/adduser"])
                    pw = _find_bin("passwd", ["/usr/bin/passwd", "/bin/passwd"])
                    if not pw:
                        msg = "Gagal: binary passwd tidak ditemukan."
                    elif ua:
                        r = subprocess.run([ua, "-M", "-s", "/bin/false", "-e", exp, u], capture_output=True, text=True)
                    elif aa:
                        r = subprocess.run([aa, "-D", "-H", "-s", "/bin/false", u], capture_output=True, text=True)
                    else:
                        r = None
                        msg = "Gagal: binary useradd/adduser tidak ditemukan di container."
                    if pw and (ua or aa) and r is not None:
                        if r.returncode == 0:
                            with open("/etc/shells", "a+") as _sf:
                                _sf.seek(0)
                                _sc = _sf.read()
                                if "/bin/false" not in _sc.splitlines():
                                    _sf.write(("\n" if _sc and not _sc.endswith("\n") else "") + "/bin/false\n")
                            rp = subprocess.run([pw, u], input=f"{p}\n{p}\n", capture_output=True, text=True)
                            if rp.returncode == 0:
                                _pws = load_ssh_pw(); _pws[u] = p; save_ssh_pw(_pws)
                                msg = f"SSH {u} dibuat (exp: {exp})." if ua else f"SSH {u} dibuat (adduser tanpa masa aktif)."
                            else:
                                msg = f"User {u} dibuat, tapi gagal set password: {(rp.stderr or rp.stdout).strip()}"
                        else:
                            msg = f"Gagal: {(r.stderr or r.stdout).strip()}"
        elif self.path == "/del_ssh":
            u = f["user"][0].strip()
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", u) or u == "root":
                msg = "Gagal: username tidak valid atau tidak boleh menghapus root."
            else:
                ud = _find_bin("userdel", ["/usr/sbin/userdel", "/sbin/userdel"])
                du = _find_bin("deluser", ["/usr/sbin/deluser", "/usr/bin/deluser"])
                if ud:
                    r = subprocess.run([ud, "-f", u], capture_output=True, text=True)
                elif du:
                    r = subprocess.run([du, u], capture_output=True, text=True)
                else:
                    r = None
                    msg = "Gagal: binary userdel/deluser tidak ditemukan di container."
                if r is not None:
                    if r.returncode == 0: _pws = load_ssh_pw(); _pws.pop(u, None); save_ssh_pw(_pws)
                    msg = f"SSH {u} dihapus." if r.returncode == 0 else f"Gagal hapus {u}: {(r.stderr or r.stdout).strip()}"
        elif self.path == "/save_cfg":
            with open(CFG_FILE, "w") as _cf:
                json.dump({"domain": f["domain"][0].strip(), "port": f["port"][0].strip()}, _cf)
            msg = "Domain & port disimpan."
        elif self.path == "/clear_logs":
            for _lf in ("/var/log/proxy_wrapper.log", "/var/log/xray.log", "/var/log/panel.log"):
                if os.path.exists(_lf):
                    with open(_lf, "w"):
                        pass
            msg = "Semua log berhasil dibersihkan."
        elif self.path == "/restart":
            svc = f["svc"][0]
            if svc == "xray":
                _restart_xray()
                msg = "Layanan xray sedang di-restart."
            elif svc == "wrapper":
                _restart_wrapper()
                msg = "Layanan wrapper sedang di-restart."
            elif svc == "panel":
                _restart_panel()
                msg = "Layanan panel sedang di-restart."
            else:
                msg = f"Layanan tidak dikenal: {svc}"
        from urllib.parse import quote as _uq
        self.send_response(303)
        self.send_header("Location", "/panel?msg=" + _uq(msg))
        self.end_headers()
    def log_message(self, *a): pass

HTTPServer(("0.0.0.0", PORT), H).serve_forever()
