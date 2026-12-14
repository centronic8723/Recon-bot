#!/usr/bin/env python3
"""
Recon OSINT Telegram Bot
========================
Bot recon LEGAL untuk cyber security — hanya data publik atau aset yang
kamu punya izin untuk diuji. TIDAK ada fitur pencarian identitas pribadi
(NIK/KK/nama pemilik) dan TIDAK ada face-recognition ke database orang;
itu ilegal dan tidak didukung.

Dependency:  pip install requests phonenumbers
Jalankan:    BOT_TOKEN=xxxx python3 recon_bot.py

Perintah boleh tanpa garis miring (mis. "scan example.com"); kirim
domain/IP/nomor/email polos pun bot menebak sendiri.
"""

import os
import re
import ssl
import json
import time
import html
import socket
import datetime
import threading
import concurrent.futures as cf
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

try:
    import phonenumbers
    from phonenumbers import geocoder, carrier
    HAS_PHONE = True
except ImportError:
    HAS_PHONE = False

BOT_TOKEN = os.environ.get("BOT_TOKEN", "").strip()
API = f"https://api.telegram.org/bot{BOT_TOKEN}"
UA = {"User-Agent": "recon-bot/2.0 (+security-osint)"}
TIMEOUT = 15

# ---------------------------------------------------------------------------
# Sanitasi input
# ---------------------------------------------------------------------------
DOMAIN_RE = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
IP_RE = re.compile(r"^[0-9a-fA-F:.]{3,45}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def clean_domain(s: str) -> str:
    s = s.strip().lower()
    s = re.sub(r"^https?://", "", s)
    return s.split("/")[0].split(":")[0]


def norm_url(u: str) -> str:
    return u if u.startswith("http") else "https://" + u


# ---------------------------------------------------------------------------
# Recon: domain & DNS
# ---------------------------------------------------------------------------
def dns_lookup(domain: str) -> str:
    out = [f"🧭 DNS — {domain}"]
    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            r = requests.get("https://dns.google/resolve",
                             params={"name": domain, "type": rtype},
                             headers=UA, timeout=TIMEOUT)
            vals = [a.get("data", "") for a in r.json().get("Answer", []) if a.get("data")]
            if vals:
                out.append(f"  {rtype}: " + ", ".join(vals[:8]))
        except Exception:
            out.append(f"  {rtype}: (error)")
    return "\n".join(out) if len(out) > 1 else out[0] + "\n  (tidak ada record)"


def rdap_domain(domain: str) -> str:
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", headers=UA, timeout=TIMEOUT)
        if r.status_code != 200:
            return f"📄 WHOIS — {domain}\n  Tidak ditemukan (HTTP {r.status_code})"
        d = r.json()
        out = [f"📄 WHOIS — {domain}"]
        if d.get("ldhName"):
            out.append(f"  Nama: {d['ldhName']}")
        for ev in d.get("events", []):
            if ev.get("eventAction") in ("registration", "expiration", "last changed"):
                out.append(f"  {ev['eventAction']}: {ev.get('eventDate','')[:10]}")
        ns = [n.get("ldhName", "") for n in d.get("nameservers", [])]
        if ns:
            out.append("  NS: " + ", ".join(ns[:6]))
        return "\n".join(out)
    except Exception as e:
        return f"📄 WHOIS — {domain}\n  Error: {e}"


def ssl_cert(host: str) -> str:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert()
        subj = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after = cert.get("notAfter", "")
        out = [f"🔒 SSL — {host}",
               f"  CN: {subj.get('commonName', '-')}",
               f"  Issuer: {issuer.get('organizationName', '-')}",
               f"  Berlaku sampai: {not_after}"]
        try:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            out.append(f"  Sisa: {(exp - datetime.datetime.utcnow()).days} hari")
        except Exception:
            pass
        alts = [v for (k, v) in cert.get("subjectAltName", []) if k == "DNS"]
        if alts:
            out.append(f"  SAN: {len(alts)} domain")
        return "\n".join(out)
    except Exception as e:
        return f"🔒 SSL — {host}\n  Error: {e}"


def crtsh_subdomains(domain: str) -> str:
    try:
        r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                         headers=UA, timeout=25)
        subs = set()
        for row in r.json():
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    subs.add(name)
        subs = sorted(subs)
        head = f"🌐 Subdomain — {domain}  ({len(subs)} ditemukan)"
        if not subs:
            return head + "\n  (kosong)"
        body = "\n".join("  " + s for s in subs[:40])
        if len(subs) > 40:
            body += f"\n  … +{len(subs) - 40} lagi"
        return head + "\n" + body
    except Exception as e:
        return f"🌐 Subdomain — {domain}\n  Error: {e}"


# ---------------------------------------------------------------------------
# Recon: IP / ASN
# ---------------------------------------------------------------------------
def ip_info(ip: str) -> str:
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}",
                         params={"fields": "status,message,country,regionName,city,"
                                           "isp,org,as,reverse,query"},
                         headers=UA, timeout=TIMEOUT)
        d = r.json()
        if d.get("status") != "success":
            return f"📍 IP — {ip}\n  {d.get('message', 'gagal')}"
        out = [f"📍 IP — {d.get('query', ip)}",
               f"  Lokasi: {d.get('city','-')}, {d.get('regionName','-')}, {d.get('country','-')}",
               f"  ISP: {d.get('isp','-')}",
               f"  Org: {d.get('org','-')}",
               f"  ASN: {d.get('as','-')}"]
        if d.get("reverse"):
            out.append(f"  rDNS: {d['reverse']}")
        return "\n".join(out)
    except Exception as e:
        return f"📍 IP — {ip}\n  Error: {e}"


def rdap_ip(ip: str) -> str:
    try:
        r = requests.get(f"https://rdap.org/ip/{ip}", headers=UA, timeout=TIMEOUT)
        if r.status_code != 200:
            return f"🧩 IP WHOIS — {ip}\n  Tidak ditemukan (HTTP {r.status_code})"
        d = r.json()
        out = [f"🧩 IP WHOIS — {ip}"]
        if d.get("name"):
            out.append(f"  Nama blok: {d['name']}")
        if d.get("startAddress") and d.get("endAddress"):
            out.append(f"  Range: {d['startAddress']} – {d['endAddress']}")
        for c in d.get("cidr0_cidrs", [])[:4]:
            pref = c.get("v4prefix") or c.get("v6prefix")
            if pref:
                out.append(f"  CIDR: {pref}/{c.get('length')}")
        if d.get("country"):
            out.append(f"  Negara: {d['country']}")
        return "\n".join(out)
    except Exception as e:
        return f"🧩 IP WHOIS — {ip}\n  Error: {e}"


def rdap_asn(asn: str) -> str:
    num = asn.strip().upper().lstrip("AS").strip()
    if not num.isdigit():
        return f"🛰️ ASN — {asn}\n  Format salah. Contoh: asn 15169"
    try:
        r = requests.get(f"https://rdap.org/autnum/{num}", headers=UA, timeout=TIMEOUT)
        if r.status_code != 200:
            return f"🛰️ ASN — AS{num}\n  Tidak ditemukan (HTTP {r.status_code})"
        d = r.json()
        out = [f"🛰️ ASN — AS{num}"]
        if d.get("name"):
            out.append(f"  Nama: {d['name']}")
        if d.get("country"):
            out.append(f"  Negara: {d['country']}")
        return "\n".join(out)
    except Exception as e:
        return f"🛰️ ASN — {asn}\n  Error: {e}"


# ---------------------------------------------------------------------------
# Recon: HTTP / web
# ---------------------------------------------------------------------------
def http_headers(url: str) -> str:
    url = norm_url(url)
    try:
        r = requests.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=True)
        h = {k.lower(): v for k, v in r.headers.items()}
        out = [f"🧱 Headers — {r.url}", f"  Status: {r.status_code}"]
        if h.get("server"):
            out.append(f"  Server: {h['server']}")
        if h.get("x-powered-by"):
            out.append(f"  X-Powered-By: {h['x-powered-by']}")
        checks = {"strict-transport-security": "HSTS",
                  "content-security-policy": "CSP",
                  "x-frame-options": "X-Frame-Options",
                  "x-content-type-options": "X-Content-Type-Options",
                  "referrer-policy": "Referrer-Policy",
                  "permissions-policy": "Permissions-Policy"}
        out.append("  Security headers:")
        for key, label in checks.items():
            out.append(f"    {'✅' if key in h else '❌'} {label}")
        return "\n".join(out)
    except Exception as e:
        return f"🧱 Headers\n  Error: {e}"


TECH_SIGNS = {
    "wp-content": "WordPress", "/_next/": "Next.js", "drupal": "Drupal",
    "joomla": "Joomla", "shopify": "Shopify", "wix.com": "Wix",
    "laravel_session": "Laravel", "csrftoken": "Django",
    "__cfduid": "Cloudflare", "x-vercel": "Vercel", "x-amz": "AWS",
    "gatsby": "Gatsby", "react": "React", "vue": "Vue.js",
}


def tech_fingerprint(url: str) -> str:
    url = norm_url(url)
    try:
        r = requests.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=True)
        blob = (r.text[:200000] + " " + json.dumps(dict(r.headers)) + " " +
                " ".join(r.cookies.keys())).lower()
        found = sorted({name for sig, name in TECH_SIGNS.items() if sig in blob})
        out = [f"🧬 Tech — {r.url}"]
        h = {k.lower(): v for k, v in r.headers.items()}
        if h.get("server"):
            out.append(f"  Server: {h['server']}")
        if h.get("x-powered-by"):
            out.append(f"  Powered-By: {h['x-powered-by']}")
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
                      r.text[:200000], re.I)
        if m:
            out.append(f"  Generator: {m.group(1)}")
        title = re.search(r"<title[^>]*>(.*?)</title>", r.text[:200000], re.I | re.S)
        if title:
            out.append(f"  Title: {html.unescape(title.group(1).strip())[:80]}")
        out.append("  Terdeteksi: " + (", ".join(found) if found else "-"))
        return "\n".join(out)
    except Exception as e:
        return f"🧬 Tech\n  Error: {e}"


def cors_check(url: str) -> str:
    url = norm_url(url)
    probe = "https://evil.example.com"
    try:
        r = requests.get(url, headers={**UA, "Origin": probe},
                         timeout=TIMEOUT, allow_redirects=True)
        h = {k.lower(): v for k, v in r.headers.items()}
        acao = h.get("access-control-allow-origin")
        acac = h.get("access-control-allow-credentials")
        out = [f"🔁 CORS — {r.url}"]
        if not acao:
            out.append("  Tidak ada header CORS (default, aman).")
        else:
            out.append(f"  Allow-Origin: {acao}")
            if acac:
                out.append(f"  Allow-Credentials: {acac}")
            if acao == probe:
                out.append("  ⚠️ Origin direfleksikan — cek potensi misconfig.")
            elif acao == "*" and str(acac).lower() == "true":
                out.append("  ⚠️ Wildcard + credentials — berbahaya.")
        return "\n".join(out)
    except Exception as e:
        return f"🔁 CORS\n  Error: {e}"


def wayback(domain: str) -> str:
    try:
        r = requests.get("http://web.archive.org/cdx/search/cdx",
                         params={"url": f"{domain}/*", "output": "json",
                                 "fl": "original", "collapse": "urlkey", "limit": "60"},
                         headers=UA, timeout=25)
        rows = r.json()
        urls = [row[0] for row in rows[1:]] if len(rows) > 1 else []
        head = f"🕰️ Wayback — {domain}  ({len(urls)} URL arsip, sampel)"
        if not urls:
            return head + "\n  (kosong)"
        return head + "\n" + "\n".join("  " + u for u in urls[:25])
    except Exception as e:
        return f"🕰️ Wayback — {domain}\n  Error: {e}"


COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP", 5432: "Postgres", 6379: "Redis", 8080: "HTTP-alt",
    8443: "HTTPS-alt", 27017: "MongoDB",
}


def port_scan(host: str) -> str:
    host = clean_domain(host)

    def check(port):
        try:
            with socket.create_connection((host, port), timeout=2):
                return port
        except Exception:
            return None

    try:
        socket.gethostbyname(host)
    except Exception:
        return f"🔌 Ports — {host}\n  Host tidak resolve."
    open_ports = []
    with cf.ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(check, COMMON_PORTS):
            if res:
                open_ports.append(res)
    out = [f"🔌 Ports — {host}  ({len(open_ports)} terbuka dari {len(COMMON_PORTS)})"]
    for p in sorted(open_ports):
        out.append(f"  ✅ {p} {COMMON_PORTS[p]}")
    out.append("\n  ⚠️ Scan hanya aset milikmu / yang kamu punya izin.")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Breach exposure (defensif) — cek email muncul di breach mana
# ---------------------------------------------------------------------------
def breach_check(email: str) -> str:
    email = email.strip()
    if not EMAIL_RE.match(email):
        return "🛟 Breach — masukkan email valid. Contoh: breach kamu@mail.com"
    try:
        r = requests.get(f"https://api.xposedornot.com/v1/check-email/{email}",
                         headers=UA, timeout=TIMEOUT)
        data = r.json() if r.content else {}
        breaches = []
        if isinstance(data, dict):
            raw = data.get("breaches")
            if raw and isinstance(raw, list) and raw and isinstance(raw[0], list):
                breaches = raw[0]
        out = [f"🛟 Breach — {email}"]
        if breaches:
            out.append(f"  Muncul di {len(breaches)} kebocoran:")
            for b in breaches[:30]:
                out.append(f"  • {b}")
            out.append("\n  Saran: ganti password akun2 terkait & aktifkan 2FA.")
        else:
            out.append("  Tidak ditemukan di database breach yang dicek. 👍")
        out.append("\n  Hanya info keanggotaan breach, bukan isi data. "
                   "Pakai untuk cek eksposur dirimu/aset sendiri.")
        return "\n".join(out)
    except Exception as e:
        return f"🛟 Breach — {email}\n  Error: {e}"


# ---------------------------------------------------------------------------
# Metadata nomor & username
# ---------------------------------------------------------------------------
def phone_info(number: str) -> str:
    if not HAS_PHONE:
        return "☎️ Modul 'phonenumbers' belum terpasang."
    try:
        num = phonenumbers.parse(number, None)
        types = {0: "fixed line", 1: "mobile", 2: "fixed/mobile", 3: "toll free",
                 4: "premium", 10: "VoIP"}
        out = [f"☎️ Nomor — {number}",
               f"  Valid: {'ya' if phonenumbers.is_valid_number(num) else 'tidak'}",
               f"  Negara: {geocoder.description_for_number(num, 'id') or '-'}",
               f"  Operator: {carrier.name_for_number(num, 'id') or '-'}",
               f"  Tipe: {types.get(phonenumbers.number_type(num), 'unknown')}",
               f"  Format: {phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}",
               "\n  ⚠️ Hanya metadata publik — tidak ada nama/pemilik."]
        return "\n".join(out)
    except Exception as e:
        return f"☎️ Nomor — {number}\n  Error: {e} (pakai format +62...)"


USERNAME_SITES = {
    "GitHub": "https://github.com/{}", "Instagram": "https://www.instagram.com/{}/",
    "Twitter/X": "https://x.com/{}", "TikTok": "https://www.tiktok.com/@{}",
    "Reddit": "https://www.reddit.com/user/{}", "Telegram": "https://t.me/{}",
    "GitLab": "https://gitlab.com/{}", "Medium": "https://medium.com/@{}",
}


def username_check(username: str) -> str:
    username = username.lstrip("@").strip()
    out = [f"👤 Username — @{username}"]

    def check(item):
        site, tpl = item
        url = tpl.format(username)
        try:
            r = requests.get(url, headers=UA, timeout=10, allow_redirects=True)
            return site, url, r.status_code == 200
        except Exception:
            return site, url, None

    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(check, USERNAME_SITES.items()))
    for site, url, found in results:
        mark = "✅" if found else ("❓" if found is None else "⬜")
        out.append(f"  {mark} {site}: {url if found else '-'}")
    out.append("\n  Catatan: berbasis status halaman, bisa false positive.")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
COMMANDS = {"scan", "dns", "whois", "ssl", "subs", "headers", "tech", "cors",
            "wayback", "ports", "ip", "ipwhois", "asn", "phone", "user",
            "breach", "start", "help"}

HELP = (
    "🛡️ Recon OSINT Bot\n\n"
    "Garis miring opsional. Kirim domain/IP/nomor/email polos pun bot nebak sendiri.\n\n"
    "— Domain —\n"
    "scan <domain> — DNS+WHOIS+SSL+subdomain\n"
    "dns / whois / ssl / subs <domain>\n"
    "— Web —\n"
    "headers <url> — security header\n"
    "tech <url> — fingerprint teknologi\n"
    "cors <url> — cek CORS misconfig\n"
    "wayback <domain> — URL arsip\n"
    "ports <host> — scan port umum\n"
    "— Jaringan —\n"
    "ip <ip> — geo + ISP + ASN\n"
    "ipwhois <ip> — netblock pemilik\n"
    "asn <nomor> — WHOIS ASN\n"
    "— Lain —\n"
    "breach <email> — cek eksposur kebocoran\n"
    "phone <+62...> — metadata nomor\n"
    "user <username> — cek lintas platform\n\n"
    "⚠️ Hanya data publik / aset yang kamu punya izin. "
    "Tidak ada pencarian identitas pribadi."
)


def infer_command(token: str) -> str:
    t = token.strip()
    if EMAIL_RE.match(t):
        return "breach"
    if IP_RE.match(t) and (":" in t or t.count(".") == 3):
        return "ip"
    if re.match(r"^\+?\d[\d\s-]{6,}$", t):
        return "phone"
    if re.match(r"^as\d+$", t, re.I):
        return "asn"
    if "." in clean_domain(t) and DOMAIN_RE.match(clean_domain(t)):
        return "scan"
    return "user"


# command -> (fungsi, butuh_domain_cleaning, pesan_tunggu)
SIMPLE = {
    "dns": (lambda a: dns_lookup(clean_domain(a)), None),
    "whois": (lambda a: rdap_domain(clean_domain(a)), None),
    "ssl": (lambda a: ssl_cert(clean_domain(a)), None),
    "subs": (lambda a: crtsh_subdomains(clean_domain(a)), "⏳ Mengumpulkan subdomain …"),
    "headers": (lambda a: http_headers(a), None),
    "tech": (lambda a: tech_fingerprint(a), "⏳ Fingerprint …"),
    "cors": (lambda a: cors_check(a), None),
    "wayback": (lambda a: wayback(clean_domain(a)), "⏳ Cek arsip …"),
    "ports": (lambda a: port_scan(a), "⏳ Scan port …"),
    "ipwhois": (lambda a: rdap_ip(a.strip()), None),
    "asn": (lambda a: rdap_asn(a), None),
    "phone": (lambda a: phone_info(a), None),
    "breach": (lambda a: breach_check(a), "⏳ Cek breach …"),
    "user": (lambda a: username_check(a), "⏳ Cek username …"),
}


def handle(chat_id: int, text: str):
    text = text.strip()
    if not text:
        return
    parts = text.split(maxsplit=1)
    cmd = parts[0].lstrip("/").lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    if cmd not in COMMANDS:
        cmd, arg = infer_command(parts[0]), text

    if cmd in ("start", "help"):
        send(chat_id, HELP); return
    if not arg:
        send(chat_id, f"Butuh argumen. Contoh: {cmd} example.com"); return

    if cmd == "scan":
        d = clean_domain(arg)
        if not DOMAIN_RE.match(d):
            send(chat_id, "Domain tidak valid."); return
        send(chat_id, "⏳ Scanning " + d + " …")
        for fn in (dns_lookup, rdap_domain, ssl_cert, crtsh_subdomains):
            send(chat_id, fn(d))
    elif cmd == "ip":
        ip = arg.strip()
        if not IP_RE.match(ip):
            send(chat_id, "IP tidak valid."); return
        send(chat_id, ip_info(ip))
    elif cmd == "ipwhois":
        if not IP_RE.match(arg.strip()):
            send(chat_id, "IP tidak valid."); return
        send(chat_id, rdap_ip(arg.strip()))
    elif cmd in SIMPLE:
        fn, wait = SIMPLE[cmd]
        if wait:
            send(chat_id, wait)
        send(chat_id, fn(arg))
    else:
        send(chat_id, "Perintah tidak dikenal. Ketik 'help'.")


# ---------------------------------------------------------------------------
# Telegram plumbing (long polling)
# ---------------------------------------------------------------------------
def send(chat_id: int, text: str):
    for i in range(0, len(text), 3900):
        try:
            requests.post(f"{API}/sendMessage",
                          data={"chat_id": chat_id, "text": text[i:i + 3900],
                                "disable_web_page_preview": True}, timeout=TIMEOUT)
        except Exception as e:
            print("send error:", e)


def _health_server():
    """Server HTTP kecil untuk health-check (dibutuhkan Koyeb/Render)."""
    port = int(os.environ.get("PORT", "8000"))

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"recon-bot ok")

        def log_message(self, *args):
            pass

    try:
        HTTPServer(("0.0.0.0", port), H).serve_forever()
    except Exception as e:
        print("health server error:", e)


def main():
    if not BOT_TOKEN:
        raise SystemExit("Set environment variable BOT_TOKEN dulu.")
    threading.Thread(target=_health_server, daemon=True).start()
    print("Bot jalan… (Ctrl+C untuk stop)")
    offset = None
    while True:
        try:
            r = requests.get(f"{API}/getUpdates",
                             params={"timeout": 30, "offset": offset}, timeout=40)
            for upd in r.json().get("result", []):
                offset = upd["update_id"] + 1
                msg = upd.get("message") or upd.get("edited_message")
                if msg and "text" in msg:
                    handle(msg["chat"]["id"], msg["text"])
        except requests.exceptions.ReadTimeout:
            continue
        except Exception as e:
            print("loop error:", e)
            time.sleep(3)


if __name__ == "__main__":
    main()
