#!/usr/bin/env python3
import socket
import threading

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 8080
TARGETS = {
    "/ssh": ("127.0.0.1", 22),
    "/vless": ("127.0.0.1", 10001),
    "/vmess": ("127.0.0.1", 10002),
    "/trojan": ("127.0.0.1", 10003),
    "/xray": ("127.0.0.1", 10001),
}
BUF_SIZE = 4096

RESP_101 = (
    b"HTTP/1.1 101 Switching Protocols\r\n"
    b"Upgrade: websocket\r\n"
    b"Connection: Upgrade\r\n\r\n"
)

def pipe(src, dst):
    try:
        while True:
            data = src.recv(BUF_SIZE)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def read_http_block(conn):
    buf = b""
    conn.settimeout(10)
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(BUF_SIZE)
        if not chunk:
            return None, b""
        buf += chunk
        if len(buf) > 65536:
            return None, b""
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head + b"\r\n\r\n", rest

import os
DEBUG = os.getenv("PROXY_DEBUG", "0") == "1"

def dlog(*args, **kwargs):
    if DEBUG:
        kwargs.setdefault("flush", True)
        print(*args, **kwargs)

def pipe_ssh_in(src, dst, initial=b""):
    buf = initial
    synced = False
    try:
        while True:
            if not synced:
                idx = buf.find(b"SSH-2.0-")
                if idx != -1:
                    synced = True
                    if idx > 0:
                        dlog("SKIP_PRE_SSH:", repr(buf[:min(idx, 120)]), flush=True)
                    out = buf[idx:]
                    buf = b""
                    if out:
                        dst.sendall(out)
                else:
                    if len(buf) > 7:
                        dlog("SKIP_GARBAGE:", repr(buf[:-7][:80]), flush=True)
                        buf = buf[-7:]
            data = src.recv(65536)
            if not data:
                break
            if synced:
                dst.sendall(data)
            else:
                buf += data
    except Exception:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass

import base64
import os

HTTP_PREFIXES = (
    b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ",
    b"OPTIONS ", b"CONNECT ", b"TRACE ", b"MKCOL ", b"PROPFIND ",
    b"PROPPATCH ", b"COPY ", b"MOVE ", b"LOCK ", b"UNLOCK ",
    b"REPORT ", b"SEARCH ", b"ACL ", b"SUBSCRIBE ", b"UNSUBSCRIBE ",
    b"HTTP/",
)

def _check_http_state(data):
    if not data:
        return "partial"
    # Frame WebSocket client (RFC 6455): byte 0 >= 0x80 atau <= 0x0F, byte 1 selalu MASK=1 (>= 0x80)
    if data[0] >= 0x80 or data[0] <= 0x0F:
        return "no"
    if len(data) >= 2 and data[1] >= 0x80:
        return "no"
    for pfx in HTTP_PREFIXES:
        if data.startswith(pfx):
            return "match"
        if pfx.startswith(data):
            return "partial"
    if 0x41 <= data[0] <= 0x5A:
        first = data.split(b"\r\n", 1)[0]
        if b"HTTP/" in first:
            return "match"
        if len(first) < 32 and all(0x20 <= b <= 0x7E for b in first):
            return "partial"
    return "no"

def pipe_ws_in(src, dst, initial=b""):
    buf = initial
    synced = False
    try:
        while True:
            if not synced and buf:
                while buf and not synced:
                    stripped = buf.lstrip(b"\r\n \t")
                    if not stripped:
                        buf = b""
                        break
                    buf = stripped
                    state = _check_http_state(buf)
                    if state == "match":
                        if b"\r\n\r\n" in buf:
                            skipped, buf = buf.split(b"\r\n\r\n", 1)
                            dlog("SKIP_WS_HTTP:", repr(skipped[:80]))
                            continue
                        if len(buf) > 65536:
                            synced = True
                            dst.sendall(buf)
                            buf = b""
                        break
                    elif state == "partial":
                        if len(buf) > 65536:
                            synced = True
                            dst.sendall(buf)
                            buf = b""
                        break
                    else:
                        synced = True
                        dst.sendall(buf)
                        buf = b""
                        break
            data = src.recv(65536)
            if not data:
                break
            if synced:
                dst.sendall(data)
            else:
                buf += data
    except Exception:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass

def normalize_ws_request(raw_req, override_path=None):
    head = raw_req.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    if not lines:
        return raw_req
    parts = lines[0].decode("utf-8", errors="ignore").split()
    path = override_path or (parts[1] if len(parts) >= 2 else "/vless")
    req_line = f"GET {path} HTTP/1.1".encode("utf-8")

    new_headers = []
    has_host = has_upgrade = has_conn = has_key = has_ver = False

    for h in lines[1:]:
        if b":" not in h:
            continue
        k, v = h.split(b":", 1)
        kl = k.strip().lower()
        vs = v.strip()
        if kl == b"host":
            has_host = True
            new_headers.append(h)
        elif kl == b"upgrade":
            has_upgrade = True
            new_headers.append(b"Upgrade: websocket")
        elif kl == b"connection":
            has_conn = True
            if b"upgrade" not in vs.lower():
                new_headers.append(b"Connection: Upgrade")
            else:
                new_headers.append(h)
        elif kl == b"sec-websocket-key":
            has_key = True
            new_headers.append(h)
        elif kl == b"sec-websocket-version":
            has_ver = True
            new_headers.append(h)
        elif kl in (b"content-length", b"transfer-encoding"):
            continue
        else:
            new_headers.append(h)

    if not has_host:
        new_headers.append(b"Host: localhost")
    if not has_upgrade:
        new_headers.append(b"Upgrade: websocket")
    if not has_conn:
        new_headers.append(b"Connection: Upgrade")
    if not has_ver:
        new_headers.append(b"Sec-WebSocket-Version: 13")
    if not has_key:
        new_headers.append(b"Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)))

    return req_line + b"\r\n" + b"\r\n".join(new_headers) + b"\r\n\r\n"

def handle_client(client):
    remote = None
    try:
        raw_req, leftover = read_http_block(client)
        if not raw_req:
            client.close()
            return

        first_line = raw_req.split(b"\r\n", 1)[0].decode("utf-8", errors="ignore")
        parts = first_line.split()
        path = parts[1] if len(parts) >= 2 else "/"
        is_ws = b"upgrade: websocket" in raw_req.lower()
        dlog("IN:", repr(first_line), "WS:", is_ws, "LEFT:", repr(leftover[:60]))

        PANEL_PATHS = ("/panel", "/create_xray", "/del_xray", "/create_ssh", "/del_ssh", "/save_cfg", "/clear_logs", "/restart")
        path_only = path.split("?", 1)[0]
        if (not is_ws) and any(path_only == pp or path_only.startswith(pp + "/") for pp in PANEL_PATHS):
            remote = socket.create_connection(("127.0.0.1", 8090), timeout=10)
            remote.settimeout(None)
            client.settimeout(None)
            remote.sendall(raw_req + leftover)
            t1 = threading.Thread(target=pipe, args=(client, remote), daemon=True)
            t2 = threading.Thread(target=pipe, args=(remote, client), daemon=True)
            t1.start()
            t2.start()
            t2.join()
            return

        def find_target(p_str):
            return next(((p, t) for p, t in TARGETS.items() if p_str.startswith(p)), None)

        matched_entry = find_target(path)
        fallback_path = None
        if not matched_entry:
            if is_ws:
                if leftover:
                    for line in leftover.split(b"\r\n"):
                        ls = line.decode("utf-8", errors="ignore").split()
                        if len(ls) >= 3 and ls[2].startswith("HTTP/"):
                            m2 = find_target(ls[1])
                            if m2 and m2[1] != TARGETS["/ssh"]:
                                matched_entry = m2
                                fallback_path = ls[1]
                                break
                if not matched_entry:
                    matched_entry = ("/ssh", TARGETS["/ssh"])
            else:
                client.sendall(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n")
                if b"\r\n\r\n" in leftover:
                    raw_req, leftover = leftover.split(b"\r\n\r\n", 1)
                    raw_req += b"\r\n\r\n"
                else:
                    raw_req2, leftover2 = read_http_block(client)
                    if not raw_req2:
                        client.close()
                        return
                    raw_req, leftover = raw_req2, leftover2
                first_line = raw_req.split(b"\r\n", 1)[0].decode("utf-8", errors="ignore")
                parts = first_line.split()
                path = parts[1] if len(parts) >= 2 else "/"
                matched_entry = find_target(path) or ("/ssh", TARGETS["/ssh"])

        matched = matched_entry[1]
        remote = socket.create_connection(matched, timeout=10)
        remote.settimeout(None)
        client.settimeout(None)

        dlog("REQ:", repr(first_line), "MATCH:", matched, "OVR:", fallback_path, "LEFT:", repr(leftover[:60]))
        if matched == TARGETS["/ssh"]:
            client.sendall(RESP_101)
            t1 = threading.Thread(target=pipe_ssh_in, args=(client, remote, leftover), daemon=True)
        else:
            clean_req = normalize_ws_request(raw_req, override_path=fallback_path)
            remote.sendall(clean_req)
            t1 = threading.Thread(target=pipe_ws_in, args=(client, remote, leftover), daemon=True)

        t2 = threading.Thread(target=pipe, args=(remote, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except Exception as e:
        if not isinstance(e, (BrokenPipeError, ConnectionResetError, TimeoutError)):
            print("ERR:", e, flush=True)
        else:
            dlog("DISC:", e)
        pass
    finally:
        for s in (client, remote):
            if s:
                try:
                    s.close()
                except OSError:
                    pass

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(256)
    print(f"proxy_wrapper aktif di {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle_client, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
