#!/usr/bin/env python3
# Xingchi HTTPS stream helper.
# Why: api.xingchiapi.com returns 403 client_tls_fingerprint_mismatch to Bun's BoringSSL
# TLS ClientHello, while Python (OpenSSL / Schannel stack) ClientHello passes.
# This helper makes a real outbound HTTPS request with Python's standard http.client,
# streams the SSE response to stdout as it arrives, and exits with code 0.
# Invoked with args: <url> <headers_json_file> <body_file> <timeout_secs>
# Writes response status line to stderr as: __HTTP_STATUS__ <code>
# Streams response body bytes verbatim to stdout.
import sys, os, ssl, http.client
from urllib.parse import urlsplit

def main():
    import json, base64
    if sys.argv[2] == "-":
        url = sys.argv[1]
        timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 300.0
        raw_in = sys.stdin.buffer.read()
        payload = json.loads(raw_in.decode("utf-8"))
        hdrs = payload.get("headers") or {}
        body = base64.b64decode(payload.get("body_b64") or "")
    else:
        url, hdr_file, body_file = sys.argv[1], sys.argv[2], sys.argv[3]
        timeout = float(sys.argv[4]) if len(sys.argv) > 4 else 300.0
        with open(hdr_file, "r", encoding="utf-8") as f:
            hdrs = json.load(f)
        with open(body_file, "rb") as f:
            body = f.read()
    u = urlsplit(url)
    host = u.hostname
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")

    # Clean hop-by-hop / proxy headers; force exact headers we need
    clean = {}
    for k, v in hdrs.items():
        kl = k.lower()
        if kl in ("host", "content-length", "connection", "accept-encoding", "proxy-connection", "keep-alive"):
            continue
        clean[k] = v
    clean["Accept-Encoding"] = "identity"
    clean["Connection"] = "close"

    if u.scheme == "http":
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    else:
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    try:
        conn.request("POST", path, body=body, headers=clean)
        resp = conn.getresponse()
        sys.stderr.write(f"__HTTP_STATUS__ {resp.status}\n")
        sys.stderr.flush()
        while True:
            chunk = resp.read(4096)
            if not chunk:
                break
            sys.stdout.buffer.write(chunk)
            sys.stdout.buffer.flush()
    except Exception as e:
        sys.stderr.write(f"__BRIDGE_ERR__ {type(e).__name__}: {e}\n")
        sys.stderr.flush()
        sys.exit(2)
    finally:
        try:
            conn.close()
        except Exception:
            pass

if __name__ == "__main__":
    main()
