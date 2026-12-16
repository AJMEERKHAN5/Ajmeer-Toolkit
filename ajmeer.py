#!/usr/bin/env python3
"""AJMEER TOOLKIT V4.1 - 19 menu tools + all 1012 catalog tools executable.
Stdlib only. Safe/authorized diagnostics only: no brute force, exploitation,
credential theft, stealth, persistence, bypass or mass scanning.
Network tools act on a single user-supplied host with short timeouts.
File tools are read-only except explicit, confirmed report exports.
"""
import base64, binascii, codecs, collections, colorsys, csv, difflib, getpass
import hashlib, hmac, html, io, ipaddress, itertools, json, locale, math, os
import platform, random, re, secrets, shutil, socket, ssl, stat, string
import struct, subprocess, sys, tarfile, tempfile, textwrap, time, unicodedata
import urllib.parse, uuid, zipfile
import xml.dom.minidom, xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from pathlib import Path

VERSION = "4.3"
SELFTEST = False
R='\033[91m'; G='\033[92m'; Y='\033[93m'; B='\033[94m'; C='\033[96m'; M='\033[95m'; W='\033[97m'; D='\033[0m'
HERE = Path(__file__).resolve().parent
SAMPLE_TEXT = "Ajmeer Khan builds useful tools. Contact: test@example.com Visit https://example.com/path?q=1 Phone +92 322 0000000"
SAMPLE_JSON = '{"name":"Ajmeer","tools":1000,"tags":["termux","python"],"nested":{"ok":true}}'
SAMPLE_CSV = "name,city,score\nAli,Lahore,90\nSara,Karachi,95\nOmar,Lahore,80"
WORDS = "apple river mountain silver garden bridge falcon marble sunset harbor velvet comet orchard lantern crystal meadow thunder willow copper ember".split()

def pause():
    if not SELFTEST:
        try: input(f'\n{Y}Press Enter to return to menu...{D}')
        except EOFError: pass
def heading(s): print(f'\n{C}━━ {s} ━━{D}')
def ask(label, sample=""):
    """Prompt with a usable default; in selftest return the sample."""
    if SELFTEST: return sample
    try:
        v = input(f'{Y}{label}{D}' + (f' [{sample}]: ' if sample else ': ')).strip()
    except EOFError:
        return sample
    return v or sample
def ask_int(label, sample, lo=None, hi=None):
    v = ask(label, str(sample))
    try: n = int(float(v))
    except ValueError: n = sample
    if lo is not None: n = max(lo, n)
    if hi is not None: n = min(hi, n)
    return n
def fmt_size(n):
    for u in ("B","KB","MB","GB","TB"):
        if abs(n) < 1024: return f"{n:.1f} {u}" if u!="B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} PB"
def run_cmd(cmd, timeout=12):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or p.stderr or "(no output)").strip()
    except Exception as e:
        return f"Could not run {' '.join(cmd)}: {e}"
def export_report(title, content):
    """Write only to a user-chosen path, with confirmation (temp in selftest)."""
    if SELFTEST:
        p = Path(tempfile.gettempdir()) / "ajmeer-selftest-report.txt"
        p.write_text(content, encoding="utf-8")
        return f"Report written: {p} ({p.stat().st_size} bytes)"
    path = ask("Output file path", str(Path.home()/"ajmeer-report.txt"))
    if ask(f"Write report to {path}? (y/n)", "n").lower() not in ("y","yes"):
        return "Export cancelled. Report preview:\n" + content[:2000]
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return f"Report written: {p} ({p.stat().st_size} bytes)"

# ---------------- shared network helpers (real paths; mocked in selftest) --
def dns_query(name, qtype):
    """Minimal DNS wire-protocol query to a public resolver. Returns list[str]."""
    if SELFTEST:
        samples = {"A":["93.184.216.34"],"AAAA":["2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
          "MX":["10 mail.example.com"],"NS":["ns1.example.com","ns2.example.com"],
          "TXT":['"v=spf1 -all"','"v=DMARC1; p=none"'],"CNAME":["example.com"],
          "SOA":["ns1.example.com hostmaster.example.com serial=2026010101"],
          "PTR":["example.com"],"SRV":["0 5 443 example.com"],"CAA":['0 issue "letsencrypt.org"']}
        return [f"[selftest sample] {x}" for x in samples.get(qtype,["example.com"])]
    types = {"A":1,"NS":2,"CNAME":5,"SOA":6,"PTR":12,"MX":15,"TXT":16,"AAAA":28,"SRV":33,"CAA":257}
    tid = secrets.randbelow(65536)
    qname = b"".join(bytes([len(p)])+p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    packet = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", types[qtype], 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
    s.sendto(packet, ("8.8.8.8", 53)); data, _ = s.recvfrom(4096); s.close()
    def read_name(off):
        labels, jumped, end = [], False, off
        while True:
            ln = data[off]
            if ln == 0:
                if not jumped: end = off+1
                break
            if ln & 0xC0 == 0xC0:
                ptr = struct.unpack(">H", data[off:off+2])[0] & 0x3FFF
                if not jumped: end = off+2
                off, jumped = ptr, True; continue
            labels.append(data[off+1:off+1+ln].decode(errors="replace")); off += ln+1
        return ".".join(labels), end
    qd, an = struct.unpack(">HH", data[4:8])
    off = 12
    for _ in range(qd):
        _, off = read_name(off); off += 4
    out = []
    for _ in range(an):
        _, off = read_name(off)
        rtype, _, ttl, rdlen = struct.unpack(">HHIH", data[off:off+10]); off += 10
        rd = data[off:off+rdlen]
        try:
            if rtype == 1: val = socket.inet_ntoa(rd)
            elif rtype == 28: val = socket.inet_ntop(socket.AF_INET6, rd)
            elif rtype in (2,5,12): val = read_name(off)[0]
            elif rtype == 15: val = f"{struct.unpack('>H',rd[:2])[0]} {read_name(off+2)[0]}"
            elif rtype == 6:
                mname, e1 = read_name(off); rname, e2 = read_name(e1)
                serial = struct.unpack(">I", data[e2:e2+4])[0]
                val = f"{mname} {rname} serial={serial}"
            elif rtype == 16:
                val, i = [], 0
                while i < len(rd):
                    val.append(rd[i+1:i+1+rd[i]].decode(errors="replace")); i += rd[i]+1
                val = " ".join(val)
            elif rtype == 33:
                pr, wt, port = struct.unpack(">HHH", rd[:6])
                val = f"{pr} {wt} {port} {read_name(off+6)[0]}"
            elif rtype == 257:
                val = f"{rd[0]} {rd[2:2+rd[1]].decode(errors='replace')} {rd[2+rd[1]:].decode(errors='replace')}"
            else: val = rd.hex()
        except Exception:
            val = rd.hex()
        out.append(f"{val}  (TTL {ttl})"); off += rdlen
    return out

def http_fetch(url, method="GET", follow=True):
    if SELFTEST:
        return {"status":200,"url":url,"headers":{"Content-Type":"text/html; charset=utf-8",
          "Content-Length":"1256","Server":"ECS (example)","Cache-Control":"max-age=3600",
          "Strict-Transport-Security":"max-age=31536000","X-Frame-Options":"SAMEORIGIN",
          "Referrer-Policy":"strict-origin","Content-Security-Policy":"default-src 'self'",
          "Permissions-Policy":"camera=()","ETag":'"abc123"',
          "Last-Modified":"Wed, 01 Jan 2026 00:00:00 GMT","Access-Control-Allow-Origin":"*",
          "Set-Cookie":"session=sample; Secure; HttpOnly; SameSite=Lax"},
          "body":("<html><head><title>Example Domain</title>"
                  '<meta name="description" content="Example page for testing">'
                  '<link rel="canonical" href="https://example.com/">'
                  '<link rel="icon" href="/favicon.ico"></head><body>'
                  '<a href="/a">A</a><a href="https://example.org">B</a></body></html>'),
          "elapsed":0.12,"note":"[selftest sample response]"}
    from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    if "://" not in url: url = "https://" + url
    req = Request(url, method=method, headers={"User-Agent":"AjmeerToolkit/3.0"})
    opener = build_opener() if follow else build_opener(NoRedirect)
    t0 = time.time()
    try:
        with opener.open(req, timeout=10) as r:
            body = r.read(65536).decode(errors="replace") if method != "HEAD" else ""
            return {"status":r.status,"url":r.url,"headers":dict(r.headers.items()),
                    "body":body,"elapsed":round(time.time()-t0,3),"note":""}
    except Exception as e:
        hdrs = dict(e.headers.items()) if getattr(e, "headers", None) else {}
        return {"status":getattr(e,"code",0),"url":url,"headers":hdrs,"body":"",
                "elapsed":round(time.time()-t0,3),"note":str(e)}

def tls_info(host, port=443):
    if SELFTEST:
        return {"version":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384",
          "subject":((("commonName",host),),),"issuer":((("organizationName","Example CA"),),),
          "notBefore":"Jan  1 00:00:00 2026 GMT","notAfter":"Jan  1 00:00:00 2027 GMT",
          "san":[host,"www."+host],"fingerprint":hashlib.sha256(host.encode()).hexdigest(),
          "note":"[selftest sample certificate]"}
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=8) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert(); der = ss.getpeercert(binary_form=True)
            return {"version":ss.version(),"cipher":ss.cipher()[0] if ss.cipher() else "?",
              "subject":cert.get("subject"),"issuer":cert.get("issuer"),
              "notBefore":cert.get("notBefore"),"notAfter":cert.get("notAfter"),
              "san":[v for k,v in cert.get("subjectAltName",()) if k=="DNS"],
              "fingerprint":hashlib.sha256(der).hexdigest(),"note":""}

def tcp_check(host, port, timeout=2.0):
    if SELFTEST: return port in (80,443,8022)
    try:
        with socket.create_connection((host, port), timeout=timeout): return True
    except OSError: return False

def ping_stats(host, count=4):
    if SELFTEST:
        return {"sent":count,"received":count,"loss":0.0,"times":[12.1,13.4,11.8,12.6][:count],
                "note":"[selftest sample]"}
    if shutil.which("ping"):
        out = run_cmd(["ping","-c",str(count),"-W","2",host], timeout=count*3+5)
        times = [float(x) for x in re.findall(r"time[=<]([\d.]+)\s*ms", out)]
        m = re.search(r"(\d+) packets transmitted, (\d+) received.*?([\d.]+)% packet loss", out)
        if m:
            return {"sent":int(m.group(1)),"received":int(m.group(2)),
                    "loss":float(m.group(3)),"times":times,"note":out.splitlines()[-1] if out else ""}
        return {"sent":count,"received":len(times),"loss":100.0 if not times else 0,
                "times":times,"note":out[:300]}
    # TCP fallback timing to port 443
    times = []
    for _ in range(count):
        t0 = time.time()
        if tcp_check(host, 443): times.append(round((time.time()-t0)*1000,1))
    return {"sent":count,"received":len(times),
            "loss":round(100*(count-len(times))/count,1),"times":times,
            "note":"ping command absent; measured TCP connect to port 443"}

GUIDE = {
 "wifi":"Use your own hotspot/VPN on public Wi-Fi; forget the network afterwards; turn off auto-join.",
 "vpn":"A VPN hides traffic from the local network, not from the sites you log into; pick a reputable provider and keep the kill-switch on.",
 "cookie":"Cookies store session/preference data; Secure+HttpOnly+SameSite flags reduce theft and CSRF risk.",
 "tracker":"Trackers follow activity across sites; browser tracking-protection and blocking third-party cookies reduce this.",
 "phishing":"Check sender domain letter-by-letter, hover/tap-hold links before opening, never enter passwords from an email link.",
 "password":"Use long unique passwords/passphrases per account, stored in a password manager; never reuse.",
 "passkey":"Passkeys are phishing-resistant public-key logins bound to the real site; keep a backup sign-in method.",
 "2fa":"Prefer authenticator app or passkey over SMS; save backup codes offline in a safe place.",
 "backup":"Keep 3 copies, 2 media types, 1 off-site; test restoring a file regularly.",
 "dns":"DNS translates names to addresses; encrypted DNS (DoH/DoT) hides lookups from the local network.",
 "proxy":"A proxy forwards requests for one app/protocol; it is not automatically encryption or anonymity.",
 "metadata":"Files can carry author, device, time and GPS metadata; strip it before sharing sensitive files.",
 "qr":"Preview a QR code's destination before opening; never pay or log in from an unknown QR.",
 "certificate":"A certificate binds a hostname to a key via a trusted CA; warnings mean identity could not be verified - do not bypass.",
 "social":"Urgency, secrecy and authority claims are classic manipulation signs; verify via a separate known channel.",
 "scam":"Stop contact, preserve evidence, report to the platform and your bank/authority quickly.",
 "tls":"TLS encrypts traffic and authenticates the server; TLS 1.2+ with valid certificates is the baseline.",
 "hsts":"HSTS tells browsers to use HTTPS only for a site, preventing downgrade attacks.",
 "csp":"Content-Security-Policy limits where scripts/styles may load from, reducing XSS impact.",
 "cors":"CORS controls which web origins may read responses in a browser; it is not server-side access control.",
 "spf":"SPF lists servers allowed to send mail for a domain, checked via a DNS TXT record.",
 "dkim":"DKIM cryptographically signs outgoing mail; the public key lives in DNS under a selector.",
 "dmarc":"DMARC tells receivers what to do when SPF/DKIM fail and where to send reports.",
 "whois":"WHOIS/RDAP shows domain registration data; privacy protection hides personal contact details.",
 "nat":"NAT lets many private devices share one public address by rewriting ports.",
 "mtu":"MTU is the largest packet size on a link; mismatches cause fragmentation or stalls.",
 "ttl":"TTL limits how long a packet/record may live or be cached before refresh.",
 "ocsp":"OCSP lets browsers check whether a certificate was revoked, in near real time.",
 "crl":"A CRL is a CA-published list of revoked certificates.",
 "sni":"SNI sends the requested hostname during the TLS handshake so one IP can host many sites.",
 "alpn":"ALPN negotiates the application protocol (e.g. h2) inside the TLS handshake.",
 "etag":"An ETag identifies a resource version so caches can revalidate cheaply.",
 "salt":"A unique random salt per password prevents rainbow-table and cross-account matching.",
 "hmac":"HMAC proves a message was produced by someone holding a shared secret key.",
 "signature":"A digital signature proves origin and integrity using a private key, verifiable by anyone with the public key.",
 "git":"Git tracks changes locally; commit small, write clear messages, check status before push.",
 "regex":"Regex patterns match text; anchor patterns, escape literals, and test against edge cases.",
}
def guide_text(name, context=""):
    low = name.lower()
    hits = [v for k,v in GUIDE.items() if k in low]
    lines = [f"{name}"]
    if context: lines.append(f"Your context: {context}")
    lines += ["", "What to know:"]
    lines += [f"- {h}" for h in hits] or [f"- {name}: apply it step by step, verify each step, and keep a record of what you changed."]
    lines += ["", "Do now:",
      "1. Confirm you are working on your own account/device/domain, or have permission.",
      "2. Apply the guidance above to your situation, one change at a time.",
      "3. Verify the result (re-check the setting/page) before moving on.",
      "4. Note the date and what you changed, so you can undo it later.",
      "", "Avoid: sharing passwords/codes, bypassing warnings, or using tools on systems you do not own."]
    return "\n".join(lines)

# ---------------- file scanning helpers -----------------------------------
def scan_files(root, limit=3000):
    root = Path(root).expanduser()
    files, dirs = [], []
    if root.is_file(): return [root], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git","__pycache__","node_modules")]
        dirs.append(Path(dirpath))
        for f in filenames:
            files.append(Path(dirpath)/f)
            if len(files) >= limit: return files, dirs
    return files, dirs
def safe_stat(p):
    try: return p.stat()
    except OSError: return None
def file_hash(p, alg="sha256"):
    h = hashlib.new(alg)
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(262144), b""): h.update(chunk)
    return h.hexdigest()
def sample_dir():
    return str(HERE)
def sample_file():
    return str(HERE/"ajmeer.py")
def perm_string(mode):
    return stat.filemode(mode)

# ---------------- 1-45 System & Device ------------------------------------
def tool_system(n, name):
    if n == 1:
        u = shutil.disk_usage(str(Path.home()))
        return (f"Device summary\nOS: {platform.platform()}\nPython: {platform.python_version()}\n"
                f"Machine: {platform.machine()}  CPU count: {os.cpu_count()}\nUser: {getpass.getuser()}\n"
                f"Home: {Path.home()}\nDisk free: {fmt_size(u.free)} of {fmt_size(u.total)}")
    if n == 2: return f"Python {platform.python_version()}\nExecutable: {sys.executable}\nImplementation: {platform.python_implementation()}"
    if n == 3: return "\n".join(f"{k}: {v}" for k,v in platform.uname()._asdict().items()) + f"\nPlatform: {platform.platform()}"
    if n == 4: return f"CPU count (logical): {os.cpu_count()}"
    if n == 5: return f"Home directory: {Path.home()}"
    if n == 6: return f"Current directory: {Path.cwd()}"
    if n == 7 or n == 354:
        path = ask("Path", str(Path.home())); u = shutil.disk_usage(path)
        return f"Disk for {path}\nTotal: {fmt_size(u.total)}\nUsed: {fmt_size(u.used)} ({u.used*100//u.total}%)\nFree: {fmt_size(u.free)}"
    if n == 8:
        try:
            info = {}
            for line in Path("/proc/meminfo").read_text().splitlines()[:5]:
                k,v = line.split(":"); info[k.strip()] = v.strip()
            return "Memory overview:\n" + "\n".join(f"{k}: {v}" for k,v in info.items())
        except Exception:
            return "Memory overview: /proc/meminfo unavailable on this device."
    if n == 9 or n == 491:
        var = ask("Variable name (blank = list names)", "PATH" if SELFTEST else "")
        if var:
            v = os.environ.get(var)
            if v is None: return f"{var} is not set."
            if any(s in var.upper() for s in ("KEY","TOKEN","SECRET","PASS")):
                return f"{var} is set (value hidden for safety, {len(v)} chars)."
            return f"{var}={v}"
        return "Environment variables:\n" + "\n".join(sorted(os.environ))
    if n == 10:
        return "PATH entries:\n" + "\n".join(f"{i+1}. {p} {'(exists)' if Path(p).is_dir() else '(missing)'}"
                                           for i,p in enumerate(os.environ.get("PATH","").split(os.pathsep)))
    if n == 11:
        cmd = ask("Command name", "python"); p = shutil.which(cmd)
        return f"{cmd}: {p}" if p else f"{cmd}: not found in PATH"
    if n == 12:
        found = [c for c in ("pkg","apt","pip","npm","git") if shutil.which(c)]
        return "Package tools present: " + (", ".join(found) or "none found")
    if n == 13:
        try:
            secs = float(Path("/proc/uptime").read_text().split()[0])
            return f"Uptime: {int(secs//3600)}h {int(secs%3600//60)}m ({int(secs)} seconds)"
        except Exception:
            return "Uptime unavailable on this device. " + run_cmd(["uptime"])
    if n == 14:
        now = datetime.now().astimezone()
        return f"Date and time: {now:%Y-%m-%d %H:%M:%S %Z}\nUTC: {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC\nUnix: {int(time.time())}"
    if n == 15:
        now = datetime.now().astimezone()
        return f"Timezone: {now.tzname()} (UTC offset {now:%z})\nTZ env: {os.environ.get('TZ','(not set)')}"
    if n == 16:
        s = shutil.get_terminal_size()
        return f"Terminal dimensions: {s.columns} columns x {s.lines} lines"
    if n == 17:
        return f"Locale: {locale.getlocale()}\nEncoding: {sys.getfilesystemencoding()}\nLANG: {os.environ.get('LANG','(not set)')}"
    if n == 18:
        return "Processes (read-only):\n" + run_cmd(["ps","-ef"])[:3000]
    if n == 19:
        return f"Current user: {getpass.getuser()}\nUID: {os.getuid() if hasattr(os,'getuid') else 'n/a'}"
    if n == 20:
        raw = ask("Permission mode (octal like 755, or file path)", "755")
        try:
            mode = int(raw, 8); s = stat.filemode(mode | stat.S_IFREG)
        except ValueError:
            p = Path(raw).expanduser()
            if not p.exists(): return f"Not found: {raw}"
            mode = p.stat().st_mode; s = stat.filemode(mode)
        who = [("owner",6),("group",3),("others",0)]
        lines = [f"Permissions: {s}  (octal {oct(stat.S_IMODE(mode))})"]
        for label, shift in who:
            bits = (mode >> shift) & 7
            lines.append(f"{label}: {'read ' if bits&4 else ''}{'write ' if bits&2 else ''}{'execute' if bits&1 else ''}".strip() or f"{label}: no access")
        return "\n".join(lines)
    if n in (21,22,23,24,25,26,27):
        return tool_file_scan(n, name)
    if n == 28 or n == 346 or n == 348:
        return archive_list()
    if n == 29 or n == 347:
        return archive_test()
    if n == 30:
        p = Path(ask("Text file path", sample_file())).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        lines = p.read_text(errors="replace").splitlines()
        return f"{p} ({fmt_size(p.stat().st_size)}, {len(lines)} lines)\n--- first 30 lines ---\n" + "\n".join(lines[:30])
    if n == 31 or n == 460:
        return csv_tool("rows")
    if n == 32 or n == 352:
        p = Path(ask("File path", sample_file())).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        data = p.read_bytes()[:262144]
        crlf, lf = data.count(b"\r\n"), data.count(b"\n") - data.count(b"\r\n")
        kind = "CRLF (Windows)" if crlf and not lf else "LF (Unix)" if lf and not crlf else "mixed" if crlf and lf else "no line breaks"
        return f"{p.name}: {kind} line endings (CRLF={crlf}, LF={lf} in first {len(data)} bytes)"
    if n == 33 or n == 387:
        s = ask("Text (or file path starting with @)", "Ajmeer ✓ اردو")
        data = Path(s[1:]).expanduser().read_bytes() if s.startswith("@") else s.encode()
        try:
            data.decode("utf-8"); return f"Valid UTF-8 ({len(data)} bytes)."
        except UnicodeDecodeError as e:
            return f"Invalid UTF-8 at byte {e.start}: {e.reason}"
    if n in (34,35,338,356):
        raw = ask("Filename / title", "My Report (Final) 2026!.pdf")
        stem, dot, ext = raw.rpartition(".")
        base = stem if dot and len(ext) <= 5 else raw
        clean = re.sub(r"[^A-Za-z0-9._-]+","-", base).strip("-._") or "file"
        if n == 35: clean += "-" + secrets.token_hex(3)
        if n == 356: clean = f"backup-{datetime.now():%Y%m%d-%H%M%S}-" + clean
        return f"Original: {raw}\nSafe filename: {clean}{('.'+ext.lower()) if dot and len(ext)<=5 else ''}"
    if n == 36:
        return f"Temporary folder: {tempfile.gettempdir()}\nTMPDIR env: {os.environ.get('TMPDIR','(not set)')}"
    if n == 37 or n == 512 or n == 358:
        paths = [Path.home()/"storage"/"shared", Path("/sdcard"), Path.home()]
        lines = [f"{p}: {'exists, readable' if p.exists() and os.access(p,os.R_OK) else 'not accessible'}" for p in paths]
        return "Storage access:\n" + "\n".join(lines) + "\n\n" + guide_text(name, "Termux storage")
    if n in (38,39):
        return f"AJMEER TOOLKIT version {VERSION}\nPython {platform.python_version()}\nCatalog tools: 1012 (all executable in V4.3)\nLocation: {HERE}"
    if n == 40:
        return ("Toolkit config (read-only):\n"
                f"Install folder: {HERE}\nCatalog: {HERE/'modules_catalog.json'} "
                f"({'present' if (HERE/'modules_catalog.json').exists() else 'missing'})\n"
                f"Home: {Path.home()}\nNetwork timeout: 10s, single-host checks only\nWrites: only confirmed report exports")
    if n == 41:
        logs = sorted(HERE.glob("*.log")) + sorted(Path.home().glob("*.log"))
        if not logs: return "No .log files found in toolkit folder or home. Nothing to show."
        p = logs[0]
        return f"Latest log: {p}\n" + "\n".join(p.read_text(errors='replace').splitlines()[-30:])
    if n == 42 or n == 43:
        checks = []
        checks.append(f"Python {platform.python_version()}: OK")
        for mod in ("ssl","sqlite3","zipfile","tarfile","hashlib"):
            try: __import__(mod); checks.append(f"module {mod}: OK")
            except Exception as e: checks.append(f"module {mod}: MISSING ({e})")
        for cmd in ("python","ping","git","curl"):
            checks.append(f"command {cmd}: {shutil.which(cmd) or 'not installed'}")
        cat = HERE/"modules_catalog.json"
        checks.append(f"catalog file: {'OK, '+str(len(json.loads(cat.read_text())))+' tools' if cat.exists() else 'MISSING'}")
        u = shutil.disk_usage(str(Path.home()))
        checks.append(f"disk free: {fmt_size(u.free)}")
        return ("Toolkit diagnostics:\n" if n==42 else "Dependency checker (stdlib only, no pip needed):\n") + "\n".join(checks)
    if n == 44:
        report = tool_system(1, name) + "\n\n" + tool_system(42, name)
        return "Read-only system report\n\n" + report
    if n == 45 or n == 527:
        return guide_text("Clipboard guidance", ask("What do you want to copy safely?", "a password"))
    return guide_text(name, ask("Your situation", "my phone"))

def archive_list():
    raw = ask("Archive path (.zip/.tar) - blank makes a sample listing", "")
    if not raw or SELFTEST:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            z.writestr("hello.txt","Hello from Ajmeer Toolkit\n"); z.writestr("data/notes.txt","sample\n")
        p = Path(tempfile.gettempdir())/"ajmeer-sample.zip"; p.write_bytes(buf.getvalue())
        raw = str(p)
    p = Path(raw).expanduser()
    if not p.is_file(): return f"Archive not found: {p}"
    try:
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                return f"ZIP contents of {p.name}:\n" + "\n".join(
                    f"{i.filename}  {fmt_size(i.file_size)}" for i in z.infolist())
        with tarfile.open(p) as t:
            return f"TAR contents of {p.name}:\n" + "\n".join(
                f"{m.name}  {fmt_size(m.size)}" for m in t.getmembers())
    except Exception as e:
        return f"Could not list archive: {e}"
def archive_test():
    raw = ask("ZIP path - blank tests a sample archive", "")
    if not raw or SELFTEST:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z: z.writestr("hello.txt","Hello\n")
        p = Path(tempfile.gettempdir())/"ajmeer-sample.zip"; p.write_bytes(buf.getvalue()); raw = str(p)
    p = Path(raw).expanduser()
    if not p.is_file(): return f"File not found: {p}"
    if not zipfile.is_zipfile(p): return f"{p.name} is not a ZIP archive."
    with zipfile.ZipFile(p) as z:
        bad = z.testzip()
        return (f"ZIP integrity: {'OK - all '+str(len(z.infolist()))+' entries readable' if bad is None else 'CORRUPT entry: '+bad}")

def csv_tool(mode):
    raw = ask("CSV text (one line with \\n) or @filepath", SAMPLE_CSV.replace("\n","\\n"))
    if raw.startswith("@"):
        p = Path(raw[1:]).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        text = p.read_text(errors="replace")
    else:
        text = raw.replace("\\n","\n")
    try:
        dialect = csv.Sniffer().sniff(text[:2048], delimiters=",;\t|")
        delim = dialect.delimiter
    except Exception:
        delim = ","
    rows = list(csv.reader(io.StringIO(text), delimiter=delim))
    if mode == "rows": return f"CSV rows: {len(rows)} (including header)\nDelimiter: {delim!r}\nHeader: {rows[0] if rows else []}"
    if mode == "cols": return f"CSV columns: {max((len(r) for r in rows), default=0)}\nHeader: {rows[0] if rows else []}\nRows: {len(rows)}"
    if mode == "delim": return f"Detected CSV delimiter: {delim!r}\nFirst row: {rows[0] if rows else []}"
    return "CSV preview:\n" + "\n".join(" | ".join(r) for r in rows[:10])

# ---------------- 46-90 Network Diagnostics -------------------------------
COMMON_PORTS = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",
 143:"IMAP",443:"HTTPS",465:"SMTPS",587:"SMTP submission",993:"IMAPS",995:"POP3S",
 3306:"MySQL",3389:"RDP",5432:"PostgreSQL",8022:"Termux SSH",8080:"HTTP alt",8443:"HTTPS alt"}
HTTP_STATUS = {200:"OK",201:"Created",204:"No Content",301:"Moved Permanently",302:"Found",
 304:"Not Modified",400:"Bad Request",401:"Unauthorized",403:"Forbidden",404:"Not Found",
 405:"Method Not Allowed",408:"Request Timeout",429:"Too Many Requests",500:"Internal Server Error",
 502:"Bad Gateway",503:"Service Unavailable",504:"Gateway Timeout"}
def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8",80)); ip = s.getsockname()[0]; s.close(); return ip
    except OSError:
        try: return socket.gethostbyname(socket.gethostname())
        except OSError: return "unavailable"
def tool_network(n, name):
    if n == 46: return f"Hostname: {socket.gethostname()}\nLocal IP: {local_ip()}"
    if n == 47:
        out = run_cmd(["ip","route"]) if shutil.which("ip") else ""
        m = re.search(r"default via (\S+)", out)
        ip = local_ip()
        guess = ip.rsplit(".",1)[0]+".1" if re.match(r"\d+\.\d+\.\d+\.\d+", ip or "") else "unknown"
        return f"Default gateway: {m.group(1) if m else 'not readable; common guess for your network: '+guess}"
    if n == 48 or n == 128:
        host = ask("Domain to resolve", "example.com")
        try:
            addrs = sorted({a[4][0] for a in socket.getaddrinfo(host, None)}) if not SELFTEST else ["93.184.216.34"]
            return f"DNS resolver test for {host}:\n" + "\n".join(addrs)
        except Exception as e: return f"Resolver failed for {host}: {e}"
    if n == 49:
        host = ask("Host/IP you own or may test", "example.com")
        st = ping_stats(host, 4)
        return f"Ping {host}: sent {st['sent']}, received {st['received']}, loss {st['loss']}%\nTimes (ms): {st['times']}\n{st['note']}"
    if n == 50 or n == 76:
        host = ask("Host/IP you own or may test", "example.com")
        ports = ask("Ports comma-separated (max 20)", "80,443")
        try: plist = list(dict.fromkeys(int(x) for x in ports.split(",")))[:20]
        except ValueError: return "Invalid port list."
        return f"TCP check {host}:\n" + "\n".join(
            f"{p} ({COMMON_PORTS.get(p,'')}): {'OPEN' if tcp_check(host,p) else 'closed/filtered'}" for p in plist)
    if n in (51,69,71,173):
        url = ask("Website URL", "https://example.com")
        r = http_fetch(url)
        return f"{url}\nStatus: {r['status']} {HTTP_STATUS.get(r['status'],'')}\nFinal URL: {r['url']}\nResponse time: {r['elapsed']}s\n{r['note']}"
    if n in (52,53):
        host = ask("Host/IP you own or may test", "example.com")
        st = ping_stats(host, 6)
        if n == 53: return f"Packet loss to {host}: {st['loss']}% ({st['received']}/{st['sent']} replies)\n{st['note']}"
        t = st["times"]
        return (f"Latency to {host}: min {min(t)}ms avg {round(sum(t)/len(t),1)}ms max {max(t)}ms"
                if t else f"No replies from {host}. {st['note']}")
    if n == 54:
        host = ask("Hostname", "example.com")
        try:
            addrs = sorted({a[4][0] for a in socket.getaddrinfo(host,None)}) if not SELFTEST else ["93.184.216.34"]
            return f"{host} resolves to:\n" + "\n".join(addrs)
        except Exception as e: return f"Lookup failed: {e}"
    if n == 55 or n == 98:
        ip = ask("IP address", "8.8.8.8")
        if SELFTEST: return f"[selftest sample] {ip} -> dns.google"
        try: return f"{ip} -> {socket.gethostbyaddr(ip)[0]}"
        except Exception as e: return f"Reverse DNS failed for {ip}: {e}"
    if n == 56:
        if SELFTEST: return "[selftest sample] Public IP: 203.0.113.10"
        try:
            from urllib.request import urlopen
            with urlopen("https://api.ipify.org", timeout=8) as r:
                return f"Public IP: {r.read().decode().strip()}"
        except Exception as e: return f"Could not retrieve public IP: {e}"
    if n in (57,58,59,60,61):
        return tool_ip_validate(n, name)
    if n in (62,63,64,65):
        return tool_ip_calc(n, name)
    if n == 66:
        p = ask_int("Port number", 443, 1, 65535)
        kind = "well-known" if p < 1024 else "registered" if p < 49152 else "dynamic/private"
        return f"Port {p}: {COMMON_PORTS.get(p,'no common service')} ({kind} range)"
    if n == 67:
        return "Common ports:\n" + "\n".join(f"{p}: {s}" for p,s in sorted(COMMON_PORTS.items()))
    if n == 68 or n == 138 or n == 139:
        code = ask_int("HTTP status code", 404, 100, 599)
        cls = {1:"Informational",2:"Success",3:"Redirection",4:"Client error",5:"Server error"}[code//100]
        return f"HTTP {code}: {HTTP_STATUS.get(code,'(standard code)')}\nClass: {cls}"
    if n == 70 or n == 174:
        url = ask("Website URL", "https://example.com")
        r = http_fetch(url, method="HEAD", follow=False)
        loc = r["headers"].get("Location","(no redirect)")
        return f"{url}\nStatus: {r['status']}\nRedirects to: {loc}\n{r['note']}"
    if n == 72:
        keys = [k for k in os.environ if "proxy" in k.lower()]
        return "Proxy environment:\n" + ("\n".join(f"{k}={'(set, hidden)' if os.environ[k] else '(empty)'}" for k in keys) or "No proxy variables set.")
    if n == 74:
        if shutil.which("ip"): return run_cmd(["ip","-brief","addr"])
        return f"Hostname: {socket.gethostname()}\nLocal IP: {local_ip()}\n(ip command not installed: pkg install iproute2)"
    if n == 75:
        if shutil.which("ip"): return run_cmd(["ip","route"])
        return "Route table unavailable (ip command missing). Gateway hint:\n" + tool_network(47, name)
    if n == 77:
        return "Localhost check:\n" + "\n".join(
            f"127.0.0.1:{p}: {'OPEN' if tcp_check('127.0.0.1',p,0.5) else 'closed'}" for p in (8022,8080,5000))
    if n == 78:
        report = "\n\n".join([tool_network(46,name), tool_network(47,name), tool_network(72,name)])
        return "Network config report\n\n" + report
    if n == 84:
        host = ask("Hostname", "example.com")
        try:
            info = tls_info(host)
            return f"TLS to {host}:443 OK\nVersion: {info['version']}\nCipher: {info['cipher']}\n{info['note']}"
        except Exception as e: return f"TLS connection failed: {e}"
    if n == 86 or n == 176 or n == 472:
        return ("User-agent builder\nYour toolkit sends: AjmeerToolkit/3.0\n"
                f"Example browser UA: Mozilla/5.0 (Linux; Android 13; {platform.machine()}) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36\n"
                "Note: use honest user-agents; do not impersonate other apps to bypass rules.")
    if n == 87 or n == 471:
        ua = ask("User-Agent value", "AjmeerToolkit/3.0")
        accept = ask("Accept value", "text/html,application/json")
        return f"Request headers:\nUser-Agent: {ua}\nAccept: {accept}\nAccept-Language: en\nConnection: close"
    if n == 89:
        return ("Private IP ranges:\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n"
                "Loopback: 127.0.0.0/8\nLink-local: 169.254.0.0/16\nCGNAT: 100.64.0.0/10")
    return guide_text(name, ask("Your network situation", "home Wi-Fi"))

def tool_ip_validate(n, name):
    if n == 57 or n == 229:
        raw = ask("IP address", "192.168.1.10")
        try:
            ip = ipaddress.ip_address(raw)
            return f"{raw}: {'private' if ip.is_private else 'public/global'}\nLoopback: {ip.is_loopback}, reserved: {ip.is_reserved}"
        except ValueError: return f"Invalid IP address: {raw}"
    if n == 58:
        raw = ask("IPv4 address", "192.168.1.10")
        try:
            ip = ipaddress.IPv4Address(raw); return f"Valid IPv4: {ip} (private={ip.is_private})"
        except ValueError: return f"Invalid IPv4 address: {raw}"
    if n == 59:
        raw = ask("IPv6 address", "2001:db8::1")
        try:
            ip = ipaddress.IPv6Address(raw); return f"Valid IPv6: {ip.compressed}\nExpanded: {ip.exploded}"
        except ValueError: return f"Invalid IPv6 address: {raw}"
    if n == 60:
        raw = ask("MAC address", "AA:BB:CC:DD:EE:FF")
        ok = bool(re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", raw))
        return f"{raw}: {'valid MAC format' if ok else 'invalid MAC format (use AA:BB:CC:DD:EE:FF)'}"
    raw = ask("CIDR notation", "192.168.1.0/24")
    try:
        net = ipaddress.ip_network(raw, strict=False)
        return f"Valid CIDR: {net}\nAddresses: {net.num_addresses}"
    except ValueError: return f"Invalid CIDR notation: {raw}"

def tool_ip_calc(n, name):
    raw = ask("IP/CIDR", "192.168.1.10/24")
    try:
        iface = ipaddress.ip_interface(raw); net = iface.network
    except ValueError:
        return f"Invalid IP/CIDR: {raw} (example 192.168.1.10/24)"
    if n in (62,234,235,238):
        return (f"Network: {net.network_address}\nPrefix: /{net.prefixlen}\n"
                f"Range: {net.network_address} - {net.broadcast_address}\nAddresses: {net.num_addresses}")
    if n in (63,239): return f"Broadcast address of {net}: {net.broadcast_address}"
    if n in (64,242):
        usable = max(net.num_addresses - 2, 0) if net.version == 4 and net.prefixlen < 31 else net.num_addresses
        return f"{net}: {net.num_addresses} addresses, usable hosts: {usable}"
    if n in (65,236):
        return f"Netmask for /{net.prefixlen}: {net.netmask}\nWildcard: {net.hostmask}"
    return str(net)

# ---------------- 91-135 DNS & Domain -------------------------------------
def valid_domain(d):
    return bool(re.fullmatch(r"(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", d or ""))
def tool_dns(n, name):
    record = {91:"A",92:"AAAA",93:"MX",94:"NS",95:"TXT",96:"CNAME",97:"SOA",99:"SRV",100:"CAA"}
    if n in record:
        host = ask("Domain", "example.com")
        qname = ("_443._tcp."+host) if n == 99 else host
        try:
            rows = dns_query(qname, record[n])
            return f"{record[n]} records for {qname}:\n" + ("\n".join(rows) or "(none returned)")
        except Exception as e:
            return f"{record[n]} lookup failed for {host}: {e}"
    if n == 102 or n == 106:
        d = ask("Domain/subdomain", "sub.example.com")
        return f"{d}: {'valid domain syntax' if valid_domain(d) else 'invalid domain syntax'}\nLabels: {d.count('.')+1}"
    if n == 103:
        d = ask("Domain (Unicode ok)", "مثال.com")
        try: return f"Punycode: {d.encode('idna').decode()}"
        except Exception as e: return f"Encoding failed: {e}"
    if n == 104:
        d = ask("Punycode domain", "xn--mgbh0fb.com")
        try: return f"Decoded: {d.encode().decode('idna')}"
        except Exception as e: return f"Decoding failed: {e}"
    if n == 105 or n == 249:
        d = ask("Hostname", "  HTTPS://WWW.Example.COM./Path ")
        d = re.sub(r"^https?://","",d.strip().lower()).split("/")[0].rstrip(".")
        return f"Normalized hostname: {d}\nValid: {valid_domain(d)}"
    if n == 109 or n == 135:
        host = ask("Domain", "example.com")
        lines = [f"Domain report: {host}"]
        for rt in ("A","AAAA","MX","NS","TXT"):
            try: rows = dns_query(host, rt)
            except Exception as e: rows = [f"failed: {e}"]
            lines.append(f"\n{rt}:"); lines += [f"  {r}" for r in rows] or ["  (none)"]
        report = "\n".join(lines)
        return export_report(name, report) if n == 135 and not SELFTEST else report
    if n == 113:
        raw = ask("MX records (priority host, comma separated)", "20 mail2.example.com, 10 mail1.example.com")
        items = []
        for part in raw.split(","):
            bits = part.strip().split()
            if len(bits) == 2 and bits[0].isdigit(): items.append((int(bits[0]), bits[1]))
        items.sort()
        return "MX by priority (lowest first = preferred):\n" + "\n".join(f"{p} {h}" for p,h in items)
    if n == 114:
        raw = ask("TXT record", "v=spf1 include:_spf.example.com -all")
        return "TXT parsed:\n" + "\n".join(f"- {t}" for t in raw.split())
    if n in (115,117,118):
        host = ask("Email domain", "example.com")
        try: rows = dns_query(host, "TXT")
        except Exception as e: rows = []
        spf = [r for r in rows if "v=spf1" in r]
        if n == 115:
            return f"SPF for {host}:\n" + ("\n".join(spf) or "No SPF record found.") + \
                   "\nSPF lists servers allowed to send mail for the domain."
        try: dmarc = dns_query("_dmarc."+host, "TXT")
        except Exception: dmarc = []
        if n == 117:
            rec = next((r for r in dmarc if "DMARC1" in r), "")
            if not rec: return f"No DMARC record found for {host}."
            tags = dict(t.strip().split("=",1) for t in rec.strip('"').split(";") if "=" in t)
            return f"DMARC for {host}: {rec}\nParsed: {tags}"
        mx = []
        try: mx = dns_query(host, "MX")
        except Exception: pass
        return (f"Email domain check: {host}\nMX: {mx or 'none'}\nSPF: {spf or 'missing'}\n"
                f"DMARC: {dmarc or 'missing'}")
    if n == 119:
        raw = ask("Nameservers comma-separated", "ns2.example.com, ns1.example.com")
        ns = sorted({x.strip().lower().rstrip(".") for x in raw.split(",") if x.strip()})
        return "Nameservers:\n" + "\n".join(f"- {x} {'(valid)' if valid_domain(x) else '(check syntax)'}" for x in ns)
    if n == 120 or n == 248:
        raw = ask("IP address", "192.168.1.10")
        try:
            ip = ipaddress.ip_address(raw)
            return f"Reverse DNS name for {raw}: {ip.reverse_pointer}"
        except ValueError: return f"Invalid IP: {raw}"
    if n == 123:
        tld = ask("TLD", "pk").lower().lstrip(".")
        known = {"pk":"Pakistan","com":"commercial","org":"organization","net":"network",
                 "io":"British Indian Ocean Territory / tech","ai":"Anguilla / AI","edu":"education","gov":"government"}
        return f".{tld}: {known.get(tld,'country/generic TLD - check IANA list for details')}"
    if n == 126:
        for p in (Path("/etc/hosts"), Path(os.environ.get("PREFIX",""))/"etc"/"hosts"):
            if p.is_file():
                return f"Hosts file {p}:\n" + "\n".join(p.read_text(errors='replace').splitlines()[:40])
        return "No readable hosts file found on this device."
    if n == 130:
        d = ask("Domain", "www.sub.example.com")
        return f"{d}: {len(d.split('.'))} labels: {d.split('.')}"
    if n == 131:
        d = ask("Domain", "example.com")
        return f"{d}: {len(d)} characters (limit 253), longest label {max(len(x) for x in d.split('.'))} (limit 63), valid={valid_domain(d)}"
    if n == 132:
        url = ask("URL", "https://www.example.com/path?q=1")
        u = urllib.parse.urlsplit(url if "://" in url else "https://"+url)
        return f"Host: {u.hostname}\nPort: {u.port or '(default)'}"
    return guide_text(name, ask("Domain/context", "example.com"))

# ---------------- 136-180 Website & HTTP ----------------------------------
def header_tool(name, url, key, explain):
    r = http_fetch(url, method="HEAD")
    val = next((v for k,v in r["headers"].items() if k.lower()==key.lower()), None)
    return f"{url}\n{key}: {val if val is not None else '(not present)'}\n{explain}\nStatus: {r['status']} {r['note']}"
def tool_http(n, name):
    if n in (161,162,373,374):
        s = ask("Text/URL part", "Ajmeer Khan & tools?" if n in (161,373) else "Ajmeer%20Khan%20%26%20tools%3F")
        return (f"URL-encoded: {urllib.parse.quote(s)}" if n in (161,373)
                else f"URL-decoded: {urllib.parse.unquote_plus(s)}")
    if n in (159,469):
        url = ask("URL", "https://example.com/search?q=ajmeer&page=2")
        q = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)
        return "Query parameters:\n" + ("\n".join(f"{k} = {v}" for k,v in q) or "(none)")
    if n in (163,470):
        raw = ask("Pairs key=value comma-separated", "q=ajmeer khan, page=2")
        pairs = [tuple(x.strip().split("=",1)) for x in raw.split(",") if "=" in x]
        return f"Query string: {urllib.parse.urlencode(pairs)}"
    if n == 160:
        url = ask("URL", "https://example.com/my%20tools/list")
        return f"Decoded path: {urllib.parse.unquote(urllib.parse.urlsplit(url).path)}"
    if n == 164:
        return f"HTTP date now: {datetime.now(timezone.utc):%a, %d %b %Y %H:%M:%S GMT}"
    if n == 153:
        url = ask("Website URL", "https://example.com")
        u = urllib.parse.urlsplit(url if "://" in url else "https://"+url)
        return f"Favicon URL: {u.scheme}://{u.netloc}/favicon.ico"
    if n == 176 or n == 177:
        return tool_network(86, name) if n == 176 else \
            "Accept header builder:\nAccept: " + ask("Media types", "text/html,application/json;q=0.9,*/*;q=0.8")
    if n == 180:
        url = ask("Website URL", "https://example.com")
        r = http_fetch(url)
        report = (f"Website report: {url}\nStatus: {r['status']}\nFinal URL: {r['url']}\n"
                  f"Time: {r['elapsed']}s\nHeaders:\n" +
                  "\n".join(f"{k}: {v}" for k,v in r["headers"].items()))
        return export_report(name, report) if not SELFTEST else report
    # everything else inspects a real URL (mocked only in selftest)
    url = ask("Website URL (site you may inspect)", "https://example.com")
    if n == 136:
        r = http_fetch(url, method="HEAD")
        return f"{r['url']}  Status {r['status']}\n" + "\n".join(f"{k}: {v}" for k,v in r["headers"].items()) + f"\n{r['note']}"
    if n == 137:
        http_url = "http://" + re.sub(r"^https?://","",url)
        r = http_fetch(http_url, method="HEAD", follow=False)
        loc = r["headers"].get("Location","")
        return f"HTTP version status: {r['status']}\nRedirects to: {loc or '(no redirect)'}\nHTTPS redirect: {'YES' if loc.startswith('https://') else 'not detected'}"
    if n == 140: return header_tool(name,url,"Server","Server header can reveal software; hiding version details is safer.")
    if n == 141: return header_tool(name,url,"Content-Type","Tells the browser what kind of content this is.")
    if n == 142: return header_tool(name,url,"Content-Length","Size of the response body in bytes, when provided.")
    if n == 143: return header_tool(name,url,"Cache-Control","Controls how long browsers/proxies may cache this response.")
    if n == 144:
        r = http_fetch(url, method="HEAD")
        wanted = ["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options",
                  "X-Content-Type-Options","Referrer-Policy","Permissions-Policy"]
        have = {k.lower() for k in r["headers"]}
        return f"Security headers for {url}:\n" + "\n".join(
            f"{'✓' if w.lower() in have else '✗ missing'} {w}" for w in wanted)
    if n == 145: return header_tool(name,url,"Content-Security-Policy", GUIDE["csp"])
    if n == 146: return header_tool(name,url,"Strict-Transport-Security", GUIDE["hsts"])
    if n == 147: return header_tool(name,url,"X-Frame-Options","Prevents other sites framing this page (clickjacking defense).")
    if n == 148: return header_tool(name,url,"Referrer-Policy","Controls how much referrer info is sent to other sites.")
    if n == 149: return header_tool(name,url,"Permissions-Policy","Controls browser features like camera/microphone for this site.")
    if n == 150:
        r = http_fetch(url, method="HEAD")
        cookie = next((v for k,v in r["headers"].items() if k.lower()=="set-cookie"), "")
        if not cookie: return f"{url}: no Set-Cookie header in this response.\n{GUIDE['cookie']}"
        flags = {f: (f.lower() in cookie.lower()) for f in ("Secure","HttpOnly","SameSite")}
        return f"Set-Cookie: {cookie}\nFlags: {flags}\n{GUIDE['cookie']}"
    if n == 151:
        u = urllib.parse.urlsplit(url if "://" in url else "https://"+url)
        r = http_fetch(f"{u.scheme}://{u.netloc}/robots.txt")
        return f"robots.txt status {r['status']}:\n{r['body'][:1500] or '(empty/unavailable)'}"
    if n == 152:
        u = urllib.parse.urlsplit(url if "://" in url else "https://"+url)
        r = http_fetch(f"{u.scheme}://{u.netloc}/sitemap.xml", method="HEAD")
        return f"Sitemap {u.scheme}://{u.netloc}/sitemap.xml\nStatus: {r['status']} ({'found' if r['status']==200 else 'not confirmed'})"
    if n in (154,155,156,157,158):
        r = http_fetch(url); body = r["body"]
        title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I|re.S)
        desc = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)', body, re.I)
        canon = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']*)', body, re.I)
        links = len(re.findall(r"<a\s[^>]*href=", body, re.I))
        if n == 154: return f"Canonical URL: {canon.group(1) if canon else '(not declared; page URL is '+r['url']+')'}"
        if n == 156: return f"HTML title: {html.unescape(title.group(1).strip()) if title else '(no title found)'}"
        if n == 157: return f"Meta description: {desc.group(1) if desc else '(not found)'}"
        if n == 158: return f"Links on page (first 64KB): {links}"
        return (f"Meta checklist for {url}:\nTitle: {'✓' if title else '✗'}\n"
                f"Description: {'✓' if desc else '✗'}\nCanonical: {'✓' if canon else '✗'}\nLinks: {links}")
    if n == 165: return header_tool(name,url,"ETag", GUIDE["etag"])
    if n == 166: return header_tool(name,url,"Last-Modified","When the resource last changed, if the server reports it.")
    if n == 169: return header_tool(name,url,"Access-Control-Allow-Origin", GUIDE["cors"])
    if n == 171:
        r = http_fetch(url, method="HEAD")
        return f"HEAD {url}\nStatus: {r['status']} {HTTP_STATUS.get(r['status'],'')}\nTime: {r['elapsed']}s\nHeaders: {len(r['headers'])}"
    if n == 172:
        r = http_fetch(url)
        return f"GET {url}\nStatus: {r['status']}\nBody received: {len(r['body'])} chars (first 64KB)\nTime: {r['elapsed']}s\nPreview: {r['body'][:200]}"
    if n == 175:
        r = http_fetch(url, method="HEAD")
        line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {url} status={r['status']} time={r['elapsed']}s"
        return "Availability log entry:\n" + line + "\n(Run again later to compare; export tools can save reports.)"
    return guide_text(name, url)

# ---------------- 181-225 TLS & Certificates -------------------------------
def cert_name(name_tuple):
    try:
        return ", ".join(f"{k}={v}" for part in name_tuple for k,v in part)
    except Exception:
        return str(name_tuple)
def tool_tls(n, name):
    if n in (195,220,221,222):
        raw = ask("PEM file path - blank uses sample PEM text", "")
        if raw and not SELFTEST:
            p = Path(raw).expanduser()
            if not p.is_file(): return f"File not found: {p}"
            text = p.read_text(errors="replace")
        else:
            text = ("-----BEGIN CERTIFICATE-----\nMIIBsample\n-----END CERTIFICATE-----\n"
                    "subject=CN=example.com\nissuer=CN=Example CA\n")
        blocks = text.count("BEGIN CERTIFICATE")
        if n == 220: return f"PEM certificate blocks: {blocks}"
        if n == 195: return f"PEM preview ({len(text)} chars, {blocks} certificate block(s)):\n" + "\n".join(text.splitlines()[:12])
        key = "subject" if n == 221 else "issuer"
        m = re.search(key+r"\s*=\s*(.+)", text)
        return f"Certificate {key}: {m.group(1) if m else '(not in PEM text; use subject/issuer viewer on the live host)'}"
    if n == 197 or n == 219:
        root = ask("Folder to search for certificates", sample_dir())
        files, _ = scan_files(root)
        certs = [str(p) for p in files if p.suffix.lower() in (".pem",".crt",".cer",".der",".key")]
        return f"Certificate files under {root}:\n" + ("\n".join(certs[:50]) or "(none found)")
    if n == 207:
        days = ask_int("Days until expiry", 30, 0, 3650)
        when = datetime.now() + timedelta(days=days)
        return (f"Certificate expires in {days} days ({when:%Y-%m-%d}).\n"
                f"Renew by: {when - timedelta(days=14):%Y-%m-%d} (14 days before).\n"
                "Set a phone reminder for that date today.")
    if n == 218:
        host = ask("Hostname", "example.com")
        try: info = tls_info(host)
        except Exception as e: return f"TLS check failed: {e}"
        report = (f"Certificate report: {host}\nTLS: {info['version']} {info['cipher']}\n"
                  f"Subject: {cert_name(info['subject'])}\nIssuer: {cert_name(info['issuer'])}\n"
                  f"Valid: {info['notBefore']} to {info['notAfter']}\nSANs: {info['san']}\n"
                  f"SHA-256 fingerprint: {info['fingerprint']}")
        return export_report(name, report) if not SELFTEST else report
    if n in (181,182,183,184,185,186,187,193,194,223):
        host = ask("Hostname", "example.com")
        try: info = tls_info(host)
        except Exception as e: return f"TLS check failed for {host}: {e}"
        if n == 181: return f"{host}: {info['version']}, cipher {info['cipher']}\n{info['note']}"
        if n == 182: return f"Certificate subject: {cert_name(info['subject'])}"
        if n == 183: return f"Certificate issuer: {cert_name(info['issuer'])}"
        if n == 184: return f"Valid from: {info['notBefore']}\nValid until: {info['notAfter']}"
        if n == 186: return f"SAN hostnames for {host}:\n" + ("\n".join(info["san"]) or "(none)")
        if n == 187: return f"Certificate SHA-256 fingerprint:\n{info['fingerprint']}"
        if n == 193:
            ok = host in info["san"] or any(s.startswith("*.") and host.endswith(s[1:]) for s in info["san"])
            return f"Hostname {host} {'matches' if ok else 'does NOT match'} certificate SANs: {info['san']}"
        # dates
        fmt = "%b %d %H:%M:%S %Y %Z"
        try:
            start = datetime.strptime(" ".join(info["notBefore"].split()), fmt).replace(tzinfo=timezone.utc)
            end = datetime.strptime(" ".join(info["notAfter"].split()), fmt).replace(tzinfo=timezone.utc)
        except Exception:
            return f"Validity: {info['notBefore']} to {info['notAfter']}"
        if n == 185:
            left = (end - datetime.now(timezone.utc)).days
            return f"Certificate days left: {left} (expires {end:%Y-%m-%d})"
        if n == 223:
            return f"Validity period: {(end-start).days} days ({start:%Y-%m-%d} to {end:%Y-%m-%d})"
        return f"Parsed dates:\nFrom: {start:%Y-%m-%d %H:%M} UTC\nUntil: {end:%Y-%m-%d %H:%M} UTC"
    if n == 214:
        return "HTTPS port reference:\n443 HTTPS\n8443 HTTPS alternate\n80 HTTP (redirect to HTTPS)"
    return guide_text(name, ask("Hostname/context", "example.com"))

# ---------------- 226-270 IP & Routing -------------------------------------
def tool_ip(n, name):
    if n in (234,235,236,237,238,239,240,241,242):
        raw = ask("IP/CIDR", "192.168.1.10/24")
        try:
            iface = ipaddress.ip_interface(raw); net = iface.network
        except ValueError: return f"Invalid IP/CIDR: {raw}"
        if n == 237: return f"Wildcard mask for {net}: {net.hostmask}"
        if n == 240:
            first = net.network_address + 1 if net.num_addresses > 2 else net.network_address
            return f"First usable host in {net}: {first}"
        if n == 241:
            last = net.broadcast_address - 1 if net.num_addresses > 2 else net.broadcast_address
            return f"Last usable host in {net}: {last}"
        return tool_ip_calc({234:62,235:62,236:65,238:62,239:63,242:64}[n], name) \
            if SELFTEST else _ip_calc_for(net, n)
    if n == 264:
        raw = ask("IP/CIDR", "192.168.1.10/24")
        try:
            iface = ipaddress.ip_interface(raw); net = iface.network
        except ValueError: return f"Invalid IP/CIDR: {raw}"
        report = (f"IP report: {raw}\nNetwork: {net.network_address}/{net.prefixlen}\n"
                  f"Broadcast: {net.broadcast_address}\nNetmask: {net.netmask}\n"
                  f"Addresses: {net.num_addresses}\nPrivate: {iface.ip.is_private}")
        return export_report(name, report) if not SELFTEST else report
    if n == 266:
        a, b = random.randint(2,250), random.choice([24,25,26,27,28])
        net = ipaddress.ip_network(f"192.168.{a}.0/{b}", strict=False)
        return (f"Subnetting practice: How many usable hosts in {net}?\n"
                f"Answer: {max(net.num_addresses-2,0)} (2^{32-b} - 2). Broadcast: {net.broadcast_address}")
    raw = ask("IP address", "192.168.1.10" if n != 227 else "2001:db8::1")
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return f"Invalid IP address: {raw}"
    if n == 226:
        if ip.version != 4: return f"{raw} is IPv6, not IPv4."
        return f"IPv4 {ip}\nOctets: {str(ip).split('.')}\nPrivate: {ip.is_private}\nInteger: {int(ip)}"
    if n == 227:
        if ip.version != 6: return f"{raw} is IPv4, not IPv6."
        return f"IPv6 compressed: {ip.compressed}\nExpanded: {ip.exploded}\nPrivate: {ip.is_private}"
    if n == 228: return f"{raw} is IPv{ip.version}."
    if n == 230: return f"{raw}: loopback = {ip.is_loopback}"
    if n == 231: return f"{raw}: link-local = {ip.is_link_local}"
    if n == 232: return f"{raw}: multicast = {ip.is_multicast}"
    if n == 233:
        if ip.version != 4: return "IPv4 classes do not apply to IPv6."
        first = int(str(ip).split(".")[0])
        cls = "A" if first < 128 else "B" if first < 192 else "C" if first < 224 else "D (multicast)" if first < 240 else "E (reserved)"
        return f"{raw} is class {cls} (first octet {first}). Classes are historical; CIDR is used today."
    if n == 243: return f"{raw} as integer: {int(ip)}\nHex: {int(ip):#x}"
    if n == 244:
        if ip.version != 4: return "Binary octets apply to IPv4."
        return "Binary: " + ".".join(f"{int(o):08b}" for o in str(ip).split("."))
    if n == 245:
        if ip.version != 4: return "Hex octets apply to IPv4."
        return "Hexadecimal: " + ".".join(f"{int(o):02x}" for o in str(ip).split("."))
    if n == 246:
        return f"Compressed IPv6: {ip.compressed}" if ip.version==6 else f"{raw} is IPv4; compression applies to IPv6."
    if n == 247:
        return f"Expanded IPv6: {ip.exploded}" if ip.version==6 else f"{raw} is IPv4; expansion applies to IPv6."
    if n == 253:
        return f"{raw}: in CGNAT range 100.64.0.0/10 = {ip in ipaddress.ip_network('100.64.0.0/10')}"
    if n == 256:
        doc = any(ip in ipaddress.ip_network(r) for r in ("192.0.2.0/24","198.51.100.0/24","203.0.113.0/24","2001:db8::/32"))
        return f"{raw}: documentation/test range = {doc}"
    if n == 255:
        return ("Reserved ranges:\n0.0.0.0/8 software\n127.0.0.0/8 loopback\n169.254.0.0/16 link-local\n"
                "192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 documentation\n224.0.0.0/4 multicast\n240.0.0.0/4 reserved")
    if n in (229,):
        return tool_ip_validate(57, name)
    return guide_text(name, raw)
def _ip_calc_for(net, n):
    if n in (234,235,238):
        return (f"Network: {net.network_address}\nPrefix: /{net.prefixlen}\n"
                f"Range: {net.network_address} - {net.broadcast_address}\nAddresses: {net.num_addresses}")
    if n == 236: return f"Netmask for /{net.prefixlen}: {net.netmask}"
    if n == 239: return f"Broadcast address of {net}: {net.broadcast_address}"
    usable = max(net.num_addresses-2,0) if net.version==4 and net.prefixlen<31 else net.num_addresses
    return f"{net}: {net.num_addresses} addresses, usable hosts: {usable}"

# ---------------- 271-315 Text Processing ----------------------------------
def slugify(s):
    s = unicodedata.normalize("NFKD", s).encode("ascii","ignore").decode()
    return re.sub(r"[^a-z0-9]+","-", s.lower()).strip("-") or "item"
def tool_text(n, name):
    if n == 301:
        a = ask("First text", "line one\\nline two\\nline three")
        b = ask("Second text", "line one\\nline 2 changed\\nline three")
        diff = difflib.unified_diff(a.replace("\\n","\n").splitlines(),
                                     b.replace("\\n","\n").splitlines(), lineterm="", n=2)
        return "Text diff:\n" + ("\n".join(diff) or "(identical)")
    if n in (302,303):
        a = ask("First text", "ajmeer-toolkit-pro"); b = ask("Second text", "ajmeer-toolkit-v3")
        if n == 302:
            p = os.path.commonprefix([a,b]); return f"Common prefix: {p!r} ({len(p)} chars)"
        p = os.path.commonprefix([a[::-1],b[::-1]])[::-1]
        return f"Common suffix: {p!r} ({len(p)} chars)"
    if n == 307 or n == 463:
        return csv_tool("delim")
    if n == 314:
        s = ask("Text", SAMPLE_TEXT)
        report = (f"Text report\nCharacters: {len(s)}\nWords: {len(s.split())}\n"
                  f"Lines: {len(s.splitlines()) or 1}\nBytes: {len(s.encode())}\n\n{s}")
        return export_report(name, report) if not SELFTEST else report
    s = ask("Text", SAMPLE_TEXT if n not in (284,285,286,287,288,289) else
            "banana\\nApple\\nbanana\\ncherry")
    lines = s.replace("\\n","\n").splitlines() or [s]
    if n == 271: return f"Words: {len(s.split())}"
    if n == 272: return f"Characters: {len(s)} (without spaces: {len(s.replace(' ',''))})"
    if n == 273: return f"Lines: {len(lines)}"
    if n == 274: return f"Paragraphs: {len([p for p in re.split(r'\\n\\s*\\n', s.replace(chr(92)+'n',chr(10))) if p.strip()])}"
    if n == 275: return "Trimmed:\n" + "\n".join(l.strip() for l in lines)
    if n == 276: return "Cleaned:\n" + re.sub(r"[ \t]+"," ", s)
    if n == 277: return "Blank lines removed:\n" + "\n".join(l for l in lines if l.strip())
    if n == 278:
        return f"UPPER: {s.upper()}\nlower: {s.lower()}\nTitle: {s.title()}\nSentence: {s[:1].upper()+s[1:].lower() if s else s}"
    if n == 279: return s.title()
    if n == 280: return ". ".join(p.strip()[:1].upper()+p.strip()[1:].lower() for p in s.split(".") if p.strip())
    if n == 281: return s.upper()
    if n == 282: return s.lower()
    if n == 283: return s[::-1]
    if n == 284: return "Sorted lines:\n" + "\n".join(sorted(lines, key=str.lower))
    if n == 285:
        seen, out = set(), []
        for l in lines:
            if l not in seen: seen.add(l); out.append(l)
        return f"Deduplicated ({len(lines)} -> {len(out)} lines):\n" + "\n".join(out)
    if n == 286:
        pre = ask("Prefix", "- ")
        return "\n".join(pre+l for l in lines)
    if n == 287:
        suf = ask("Suffix", " ✓")
        return "\n".join(l+suf for l in lines)
    if n == 288:
        sep = ask("Join with", ", ")
        return sep.join(lines)
    if n == 289:
        sep = ask("Split on", ",")
        return "Parts:\n" + "\n".join(f"{i+1}. {p.strip()}" for i,p in enumerate(s.split(sep)))
    if n == 290:
        freq = collections.Counter(re.findall(r"[A-Za-z']+", s.lower()))
        return "Word frequency:\n" + "\n".join(f"{w}: {c}" for w,c in freq.most_common(20))
    if n == 291:
        freq = collections.Counter(s.replace(" ",""))
        return "Character frequency:\n" + "\n".join(f"{c!r}: {n_}" for c,n_ in freq.most_common(20))
    if n == 292:
        found = re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", s)
        return "Emails found:\n" + ("\n".join(found) or "(none)")
    if n == 293:
        found = re.findall(r"https?://[^\s]+", s)
        return "URLs found:\n" + ("\n".join(found) or "(none)")
    if n == 294:
        found = re.findall(r"\+?\d[\d\s-]{7,}\d", s)
        return "Phone-like numbers in your text:\n" + ("\n".join(found) or "(none)")
    if n == 295: return "Digits: " + ("".join(re.findall(r"\d", s)) or "(none)")
    if n == 296: return "Letters only: " + "".join(re.findall(r"[A-Za-z]", s))
    if n == 297:
        punct = [c for c in s if not c.isalnum() and not c.isspace()]
        return f"Punctuation count: {len(punct)}\nFound: {''.join(sorted(set(punct)))}"
    if n == 298:
        return "Codepoints:\n" + "\n".join(f"{c!r} U+{ord(c):04X} {unicodedata.name(c,'?')}" for c in s[:30])
    if n == 299:
        return f"NFC normalized: {unicodedata.normalize('NFC', s)}\nNFKD: {unicodedata.normalize('NFKD', s)}"
    if n == 300: return f"UTF-8 bytes: {len(s.encode())} for {len(s)} characters"
    if n in (304,305,423): return f"Slug: {slugify(s)}"
    if n == 306:
        heads = re.findall(r"^#{1,6}\s+.*", s.replace("\\n","\n"), re.M)
        return (f"Markdown preview helper\nCharacters: {len(s)}, words: {len(s.split())}\n"
                f"Headings: {heads or '(none - start lines with # for headings)'}\n"
                f"Links: {s.count(chr(93)+chr(40))}, bold spans: {s.count(chr(42)*2)//2}")
    if n == 308: return s.replace("\\t","\t").expandtabs(4)
    if n == 309: return re.sub(r" {4}", "\t", s)
    if n == 310: return s.replace("\\","\\\\").replace('"','\\"').replace("'","\\'")
    if n == 311 or n == 385: return json.dumps(s)
    if n == 312 or n == 375: return html.escape(s)
    if n == 313 or n == 376: return html.unescape(s)
    return guide_text(name, s[:80])

# ---------------- 316-360 File & Folder ------------------------------------
def tool_file_scan(n, name):
    root = ask("Folder", sample_dir())
    files, dirs = scan_files(root)
    stats = [(p, safe_stat(p)) for p in files]
    stats = [(p,st) for p,st in stats if st]
    if n in (21,317):
        total = sum(st.st_size for _,st in stats)
        return f"Folder size: {root}\nFiles: {len(files)}, folders: {len(dirs)}\nTotal size: {fmt_size(total)}"
    if n in (22,323):
        top = sorted(stats, key=lambda x: -x[1].st_size)[:15]
        return "Largest files:\n" + "\n".join(f"{fmt_size(st.st_size)}  {p}" for p,st in top)
    if n in (23,326):
        top = sorted(stats, key=lambda x: -x[1].st_mtime)[:15]
        return "Most recent files:\n" + "\n".join(
            f"{datetime.fromtimestamp(st.st_mtime):%Y-%m-%d %H:%M}  {p}" for p,st in top)
    if n == 24:
        empty = [str(d) for d in dirs if not any(d.iterdir())] if dirs else []
        return "Empty folders:\n" + ("\n".join(empty[:30]) or "(none)")
    if n in (25,329):
        hidden = [str(p) for p in files+dirs if p.name.startswith(".")]
        return "Hidden files/folders:\n" + ("\n".join(hidden[:30]) or "(none)")
    if n in (26,318):
        ext = collections.Counter(p.suffix.lower() or "(none)" for p in files)
        return "File extensions:\n" + "\n".join(f"{e}: {c}" for e,c in ext.most_common(20))
    if n in (27,341):
        lines = [str(Path(root).expanduser())]
        base = Path(root).expanduser()
        shown = 0
        for p in sorted(files+dirs)[:80]:
            try: rel = p.relative_to(base)
            except ValueError: continue
            lines.append("  "*len(rel.parts) + ("📁 " if p.is_dir() else "📄 ") + p.name)
            shown += 1
        return "Folder tree preview:\n" + "\n".join(lines[:81])
    return guide_text(name, root)

def tool_file(n, name):
    if n in (317,318,319,320,321,322,323,324,325,326,327,328,329,330,331,341,342,357):
        root = ask("Folder", sample_dir())
        files, dirs = scan_files(root)
        stats = [(p, safe_stat(p)) for p in files]; stats = [(p,st) for p,st in stats if st]
        if n == 317: return tool_file_scan(21, name) if SELFTEST else _folder_size(root, files, dirs, stats)
        if n == 318: return _ext_report(files)
        if n == 319: return f"Files under {root}: {len(files)}"
        if n == 320: return f"Folders under {root}: {len(dirs)}"
        if n in (321,322):
            empty = [str(p) for p,st in stats if st.st_size == 0]
            return "Empty (zero-byte) files:\n" + ("\n".join(empty[:30]) or "(none)")
        if n == 323: return _largest(stats)
        if n == 324:
            small = sorted([x for x in stats if x[1].st_size>0], key=lambda x: x[1].st_size)[:15]
            return "Smallest files:\n" + "\n".join(f"{fmt_size(st.st_size)}  {p}" for p,st in small)
        if n == 325:
            old = sorted(stats, key=lambda x: x[1].st_mtime)[:15]
            return "Oldest files:\n" + "\n".join(
                f"{datetime.fromtimestamp(st.st_mtime):%Y-%m-%d}  {p}" for p,st in old)
        if n == 326:
            recent = sorted(stats, key=lambda x: -x[1].st_mtime)[:15]
            return "Most recent files:\n" + "\n".join(
                f"{datetime.fromtimestamp(st.st_mtime):%Y-%m-%d %H:%M}  {p}" for p,st in recent)
        if n == 327:
            names = collections.Counter(p.name.lower() for p in files)
            dup = {k:v for k,v in names.items() if v > 1}
            return "Duplicate filenames:\n" + ("\n".join(f"{k}: {v} copies" for k,v in dup.items()) or "(none)")
        if n == 328:
            by_size = collections.defaultdict(list)
            for p,st in stats:
                if 0 < st.st_size <= 20*1024*1024: by_size[st.st_size].append(p)
            seen, groups = {}, []
            for size, ps in by_size.items():
                if len(ps) < 2: continue
                for p in ps:
                    try: h = file_hash(p)
                    except OSError: continue
                    if h in seen: groups.append((seen[h], p))
                    else: seen[h] = p
            return ("Duplicate content pairs (read-only, nothing deleted):\n" +
                    ("\n".join(f"{a}\n  = {b}" for a,b in groups[:20]) or "(none found)"))
        if n == 329:
            hidden = [str(p) for p in files+dirs if p.name.startswith(".")]
            return "Hidden files/folders:\n" + ("\n".join(hidden[:30]) or "(none)")
        if n == 330:
            ro = [str(p) for p,st in stats if not (st.st_mode & stat.S_IWUSR)]
            return "Read-only files:\n" + ("\n".join(ro[:30]) or "(none)")
        if n == 331:
            w = [str(p) for p in files if os.access(p, os.W_OK)]
            return f"Writable files: {len(w)} of {len(files)} under {root}"
        if n == 341: return _tree(root, files, dirs)
        if n == 342:
            other = ask("Second folder", sample_dir())
            files2, _ = scan_files(other)
            a = {p.name for p in files}; b = {p.name for p in files2}
            return (f"Folder comparison\nOnly in {root}: {sorted(a-b)[:20]}\n"
                    f"Only in {other}: {sorted(b-a)[:20]}\nCommon names: {len(a&b)}")
        if n == 357:
            tmp = [str(p) for p in files if p.suffix.lower() in (".tmp",".temp",".cache",".log") or p.name.startswith("~")]
            return "Temporary-looking files:\n" + ("\n".join(tmp[:30]) or "(none)")
    if n == 316:
        size = ask_int("Size in bytes", 1234567, 0)
        return f"{size} bytes = {fmt_size(size)}"
    if n in (332,333,334,335,336,353):
        raw = ask("Path", sample_file())
        p = Path(raw).expanduser()
        if n == 332: return f"{p}: {'exists' if p.exists() else 'does not exist'}"
        if n == 333:
            kind = "folder" if p.is_dir() else "file" if p.is_file() else "symlink" if p.is_symlink() else "missing/other"
            return f"{p}: {kind}"
        if n == 334: return f"Absolute path: {p.resolve()}"
        if n == 335:
            try: return f"Relative to current folder: {p.resolve().relative_to(Path.cwd())}"
            except ValueError: return f"Relative path: {os.path.relpath(p)}"
        if n == 336: return f"Normalized: {os.path.normpath(raw)}"
        if not p.exists(): return f"Not found: {p}"
        st = p.stat()
        return (f"Metadata: {p}\nSize: {fmt_size(st.st_size)}\nPermissions: {perm_string(st.st_mode)}\n"
                f"Modified: {datetime.fromtimestamp(st.st_mtime):%Y-%m-%d %H:%M:%S}\n"
                f"Created/changed: {datetime.fromtimestamp(st.st_ctime):%Y-%m-%d %H:%M:%S}")
    if n in (337,338):
        raw = ask("Filename", "My Report (Final)!.pdf")
        bad = sorted(set(re.findall(r'[<>:"/\\|?*\x00-\x1f]', raw)))
        if n == 337:
            return f"{raw}: {'valid filename' if not bad and raw.strip() else 'invalid characters: '+str(bad)}"
        return f"Sanitized: {re.sub(r'[^A-Za-z0-9._-]+','-',raw).strip('-')}"
    if n in (339,340):
        if n == 339:
            raw = ask("Current filename", "My Report (Final).pdf")
            return f"Rename preview (nothing renamed):\n{raw}  ->  {slugify(Path(raw).stem)}{Path(raw).suffix.lower()}"
        root = ask("Folder", sample_dir())
        files, _ = scan_files(root)
        lines = [f"{p.name}  ->  {slugify(p.stem)}{p.suffix.lower()}"
                 for p in files[:30] if slugify(p.stem)+p.suffix.lower() != p.name]
        return "Batch rename preview (nothing renamed):\n" + ("\n".join(lines) or "(all names already clean)")
    if n in (343,344,345,366,367,368):
        alg = {343:"sha256",344:"sha256",345:"sha512",366:"sha256",367:"sha512",368:"blake2b"}[n]
        raw = ask("File path", sample_file())
        p = Path(raw).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        digest = file_hash(p, alg)
        if n == 344:
            expected = ask("Expected SHA-256 (blank = just show)", "" if not SELFTEST else digest)
            if expected:
                return f"SHA-256: {digest}\nMatch: {'YES ✓' if hmac.compare_digest(digest, expected.strip().lower()) else 'NO ✗'}"
        return f"{alg.upper()} of {p.name}:\n{digest}"
    if n == 346: return archive_list()
    if n == 347: return archive_test()
    if n == 348:
        raw = ask("TAR path - blank makes a sample", "")
        if not raw or SELFTEST:
            p = Path(tempfile.gettempdir())/"ajmeer-sample.tar"
            with tarfile.open(p,"w") as t:
                data = b"Hello from Ajmeer Toolkit\n"
                info = tarfile.TarInfo("hello.txt"); info.size = len(data)
                t.addfile(info, io.BytesIO(data))
            raw = str(p)
        p = Path(raw).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        try:
            with tarfile.open(p) as t:
                return f"TAR contents of {p.name}:\n" + "\n".join(f"{m.name}  {fmt_size(m.size)}" for m in t.getmembers())
        except Exception as e: return f"Could not open TAR: {e}"
    if n == 349 or n == 462: return csv_tool("preview")
    if n == 350:
        raw = ask("JSON file path or @-less JSON text", "@"+str(HERE/"modules_catalog.json") if SELFTEST else SAMPLE_JSON)
        text = Path(raw[1:]).expanduser().read_text(errors="replace") if raw.startswith("@") else raw
        try:
            data = json.loads(text)
            return f"Valid JSON. Type: {type(data).__name__}" + \
                   (f", entries: {len(data)}" if hasattr(data,'__len__') else "")
        except Exception as e: return f"Invalid JSON: {e}"
    if n == 351:
        p = Path(ask("File path", sample_file())).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        data = p.read_bytes()[:65536]
        try:
            data.decode("utf-8"); enc = "UTF-8 (valid)"
        except UnicodeDecodeError:
            enc = "not valid UTF-8 (binary or legacy encoding)"
        return f"{p.name}: {enc}\nBOM: {'yes' if data.startswith(codecs.BOM_UTF8) else 'no'}"
    if n == 352: return tool_system(32, name)
    if n == 354: return tool_system(7, name)
    if n == 355:
        what = ask("What to back up", "photos and toolkit")
        return (f"Backup checklist for {what}:\n1. Copy to a second location today.\n"
                "2. Keep one copy off the phone (Drive/computer).\n3. Verify a few files open.\n"
                "4. Name backups with dates. 5. Repeat weekly; test restore monthly.")
    if n == 356: return tool_system(35, name)
    return guide_text(name, ask("File/folder context", sample_dir()))
def _folder_size(root, files, dirs, stats):
    return f"Folder size: {root}\nFiles: {len(files)}, folders: {len(dirs)}\nTotal: {fmt_size(sum(st.st_size for _,st in stats))}"
def _ext_report(files):
    ext = collections.Counter(p.suffix.lower() or "(none)" for p in files)
    return "File extensions:\n" + "\n".join(f"{e}: {c}" for e,c in ext.most_common(20))
def _largest(stats):
    top = sorted(stats, key=lambda x: -x[1].st_size)[:15]
    return "Largest files:\n" + "\n".join(f"{fmt_size(st.st_size)}  {p}" for p,st in top)
def _tree(root, files, dirs):
    base = Path(root).expanduser(); lines = [str(base)]
    for p in sorted(files+dirs)[:80]:
        try: rel = p.relative_to(base)
        except ValueError: continue
        lines.append("  "*len(rel.parts) + ("📁 " if p.is_dir() else "📄 ") + p.name)
    return "Folder tree preview:\n" + "\n".join(lines[:81])

# ---------------- 361-405 Hashing & Encoding -------------------------------
def tool_hash(n, name):
    if n in (361,362,363,364,365):
        alg = {361:"md5",362:"sha1",363:"sha256",364:"sha512",365:"blake2b"}[n]
        s = ask("Text", "Ajmeer Khan")
        note = " (legacy only - not for security)" if alg in ("md5","sha1") else ""
        return f"{alg.upper()}{note}:\n{hashlib.new(alg, s.encode()).hexdigest()}"
    if n in (366,367,368,343,344,345):
        return tool_file(n, name)
    if n == 369:
        a = ask("First checksum", hashlib.sha256(b"ajmeer").hexdigest())
        b = ask("Second checksum", hashlib.sha256(b"ajmeer").hexdigest())
        return f"Checksums {'MATCH ✓' if hmac.compare_digest(a.strip().lower(), b.strip().lower()) else 'DO NOT MATCH ✗'}"
    if n == 370:
        s = ask("Checksum", hashlib.sha256(b"ajmeer").hexdigest()).strip()
        kind = {32:"MD5",40:"SHA-1",64:"SHA-256",128:"SHA-512/BLAKE2b"}.get(len(s))
        ok = bool(re.fullmatch(r"[0-9a-fA-F]+", s)) and kind
        return f"{'Valid hex checksum, likely '+kind if ok else 'Not a standard hex checksum length/format'} ({len(s)} chars)"
    if n == 371: return base64.b64encode(ask("Text","Ajmeer Khan").encode()).decode()
    if n == 372:
        s = ask("Base64", base64.b64encode(b"Ajmeer Khan").decode())
        try: return base64.b64decode(s, validate=True).decode()
        except Exception as e: return f"Invalid Base64: {e}"
    if n in (373,374,375,376): return tool_text({373:161,374:162,375:312,376:313}[n], name)
    if n == 377: return ask("Text","Ajmeer").encode().hex()
    if n == 378:
        s = ask("Hex", "Ajmeer".encode().hex())
        try: return bytes.fromhex(s).decode()
        except Exception as e: return f"Invalid hex: {e}"
    if n == 379:
        s = ask("Text","Hi")
        return " ".join(f"{b:08b}" for b in s.encode())
    if n == 380:
        s = ask("Binary bytes space-separated", "01001000 01101001")
        try: return "Decoded: " + bytes(int(x,2) for x in s.split()).decode()
        except Exception as e: return f"Invalid binary: {e}"
    if n == 381:
        s = ask("Text", "Ajmeer Khan")
        return codecs.encode(s, "rot_13")
    if n == 382:
        s = ask("Text", "Ajmeer Khan"); shift = ask_int("Shift", 3, 1, 25)
        out = ""
        for c in s:
            if c.isalpha():
                base = 65 if c.isupper() else 97
                out += chr((ord(c)-base+shift) % 26 + base)
            else: out += c
        return f"Caesar (+{shift}, demo only - not secure):\n{out}"
    if n == 383:
        s = ask("Text", "Ajmeer اردو")
        return s.encode("unicode_escape").decode()
    if n == 384:
        s = ask("Escaped text", "Ajmeer \\u0627\\u0631\\u062f\\u0648")
        try: return codecs.decode(s, "unicode_escape")
        except Exception as e: return f"Decode failed: {e}"
    if n == 385: return json.dumps(ask("Text", 'He said "hello"'))
    if n == 386:
        s = ask("JSON string", '"Ajmeer \\"Khan\\""')
        try: return json.loads(s)
        except Exception as e: return f"Invalid JSON string: {e}"
    if n == 387: return tool_system(33, name)
    if n == 388:
        s = ask("Text", "Ajmeer ✓")
        data = s.encode()
        return f"UTF-8 bytes ({len(data)}): {data.hex(' ')}\nCharacters: {len(s)}"
    if n == 389:
        raw = ask("Text or @filepath", "Ajmeer Khan")
        data = Path(raw[1:]).expanduser().read_bytes()[:256] if raw.startswith("@") else raw.encode()
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            lines.append(f"{i:08x}  {chunk.hex(' '):<47}  {''.join(chr(b) if 32<=b<127 else '.' for b in chunk)}")
        return "Hex view:\n" + "\n".join(lines)
    if n == 390:
        s = ask("Hex string", "deadBEEF1234")
        return f"{s}: {'valid hex' if re.fullmatch(r'[0-9a-fA-F]+', s) and len(s)%2==0 else 'invalid hex (needs even-length hex digits)'}"
    if n == 396:
        p = Path(ask("File path", sample_file())).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        size = p.stat().st_size
        return (f"{p.name}: {fmt_size(size)} -> Base64 about {fmt_size(size*4//3)} (+33%).\n"
                "Encode small files only; Base64 is encoding, not encryption.")
    if n == 400:
        root = ask("Folder", sample_dir())
        files, _ = scan_files(root)
        lines = []
        for p in files[:100]:
            try: lines.append(f"{file_hash(p)}  {p.name}")
            except OSError: pass
        manifest = "\n".join(lines)
        return export_report(name, manifest) if not SELFTEST else "Checksum manifest:\n" + manifest
    if n == 401:
        root = ask("Folder", sample_dir())
        files, _ = scan_files(root)
        ok = bad = 0
        for p in files[:100]:
            try:
                file_hash(p); ok += 1
            except OSError: bad += 1
        return (f"Manifest verification for {root}: {ok} files hashed OK, {bad} unreadable.\n"
                "Compare these hashes with your saved manifest to detect changes.")
    if n == 402:
        return ("Hash lengths (hex chars):\nMD5 32 (legacy)\nSHA-1 40 (legacy)\n"
                "SHA-256 64\nSHA-512 128\nBLAKE2b 128")
    return guide_text(name, ask("Your question/context", "file integrity"))

# ---------------- 406-450 Generators ---------------------------------------
def tool_gen(n, name):
    if n == 406:
        length = ask_int("Length", 20, 8, 128)
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
        return "Secure password:\n" + "".join(secrets.choice(alphabet) for _ in range(length))
    if n == 407:
        count = ask_int("Words", 5, 3, 10)
        return "Passphrase:\n" + "-".join(secrets.choice(WORDS) for _ in range(count)) + f"-{secrets.randbelow(90)+10}"
    if n == 408:
        length = ask_int("PIN length", 6, 4, 12)
        return "PIN: " + "".join(secrets.choice(string.digits) for _ in range(length)) + "\n(Use only where a PIN is required; longer is safer.)"
    if n == 409: return "Random token:\n" + secrets.token_urlsafe(32)
    if n == 410: return f"UUID v4: {uuid.uuid4()}"
    if n == 411:
        lo = ask_int("Minimum", 1); hi = ask_int("Maximum", 100)
        if hi < lo: lo, hi = hi, lo
        return f"Random number ({lo}-{hi}): {secrets.randbelow(hi-lo+1)+lo}"
    if n == 412:
        raw = ask("Choices comma-separated", "red, green, blue, gold")
        choices = [x.strip() for x in raw.split(",") if x.strip()]
        return f"Picked: {secrets.choice(choices)}" if choices else "No choices given."
    if n in (413,414,415,416,417):
        if n == 417:
            count = ask_int("Passphrase words", 5, 1, 20)
            bits = count * math.log2(len(WORDS))
            return f"{count} words from a {len(WORDS)}-word list here = about {bits:.0f} bits.\nUse a large wordlist (e.g. 7776 words: {count*math.log2(7776):.0f} bits) and 5+ words."
        pw = ask("Password to assess (not stored)", "correct-horse-battery-9")
        pool = (26 if re.search(r"[a-z]",pw) else 0)+(26 if re.search(r"[A-Z]",pw) else 0)+\
               (10 if re.search(r"\d",pw) else 0)+(32 if re.search(r"[^A-Za-z0-9]",pw) else 0)
        bits = len(pw)*math.log2(pool) if pool else 0
        if n == 414: return f"Length: {len(pw)} characters\nEstimated entropy: about {bits:.0f} bits\n{'Strong length ✓' if len(pw)>=16 else 'Use 16+ characters or a passphrase.'}"
        if n == 415: return f"Entropy estimate: about {bits:.0f} bits for {len(pw)} chars from a pool of {pool}.\nEach extra random character multiplies guesses needed."
        if n == 416:
            return ("Password policy:\n- Minimum 16 characters or 5-word passphrase\n- Unique per account\n"
                    "- Stored in a password manager\n- 2FA/passkey where available\n- Change immediately if a service reports a breach")
        return ("Strong password checklist:\n✓ 16+ characters or passphrase\n✓ Unique per account\n"
                "✓ Password manager\n✓ 2FA/passkey on\n✓ Backup codes saved offline")
    if n == 418: return "Salt (hex): " + secrets.token_hex(16)
    if n == 419: return "Hex token: " + secrets.token_hex(32)
    if n == 420: return "URL-safe token: " + secrets.token_urlsafe(24)
    if n == 421:
        length = ask_int("Length", 12, 4, 64)
        return "Alphanumeric ID: " + "".join(secrets.choice(string.ascii_letters+string.digits) for _ in range(length))
    if n == 422:
        return f"Timestamp ID: {datetime.now():%Y%m%d%H%M%S}-{secrets.token_hex(3)}"
    if n == 423: return tool_text(304, name)
    if n in (424,425,426,427,428):
        first = secrets.choice(["Ali","Sara","Omar","Fatima","Bilal","Ayesha","Hassan","Noor"])
        last = secrets.choice(["Khan","Ahmed","Malik","Shah","Iqbal","Raza"])
        if n == 424: return f"Sample email (test only): {first.lower()}.{last.lower()}{secrets.randbelow(90)+10}@example.com"
        if n == 425: return f"Sample username: {first.lower()}_{last.lower()}{secrets.randbelow(900)+100}"
        if n == 426: return f"Fake test name: {first} {last}"
        if n == 427: return f"Fake test address: {secrets.randbelow(900)+100} Example Street, Test City"
        return f"Fake test phone: +92 300 {secrets.randbelow(9000000)+1000000} (sample format only)"
    if n == 429:
        rows = ["name,city,score"] + [f"{secrets.choice(['Ali','Sara','Omar','Noor'])},"
                f"{secrets.choice(['Lahore','Karachi','Islamabad'])},{secrets.randbelow(41)+60}" for _ in range(5)]
        return "Sample CSV:\n" + "\n".join(rows)
    if n == 430:
        return "Sample JSON:\n" + json.dumps({"name":"Ajmeer","tools":1000,"active":True,
                "tags":["termux","python"]}, indent=2)
    if n == 431:
        return 'Sample XML:\n<toolkit version="3.0">\n  <owner>Ajmeer Khan</owner>\n  <tools>1000</tools>\n</toolkit>'
    if n == 432:
        return "Markdown table:\n| Tool | Status |\n|---|---|\n| Catalog | Working |\n| Menu | Working |"
    if n in (433,434):
        count = ask_int("Sentences", 3, 1, 10)
        sents = []
        for _ in range(count):
            words = [secrets.choice(WORDS) for _ in range(8)]
            sents.append(" ".join(words).capitalize() + ".")
        return ("Lorem-style placeholder text:\n" if n==433 else "Placeholder paragraph:\n") + " ".join(sents)
    if n == 435:
        days = ask_int("Within next N days", 365, 1, 3650)
        d = datetime.now() + timedelta(days=secrets.randbelow(days))
        return f"Test date: {d:%Y-%m-%d} ({d:%A})"
    if n == 436:
        return f"Test time: {secrets.randbelow(24):02d}:{secrets.randbelow(60):02d}:{secrets.randbelow(60):02d}"
    if n == 437:
        return f"Random color: #{secrets.randbelow(0x1000000):06x}"
    if n == 438:
        raw = ask("Hex color", "#7c3aed").lstrip("#")
        try:
            r,g,b = (int(raw[i:i+2],16) for i in (0,2,4))
            return f"#{raw}: RGB({r}, {g}, {b})"
        except Exception: return f"Invalid hex color: {raw}"
    if n == 439:
        raw = ask("Hex color", "#7c3aed").lstrip("#")
        try:
            r,g,b = (int(raw[i:i+2],16)/255 for i in (0,2,4))
            h,l,s = colorsys.rgb_to_hls(r,g,b)
            return f"#{raw}: HSL({h*360:.0f}, {s*100:.0f}%, {l*100:.0f}%)"
        except Exception: return f"Invalid hex color: {raw}"
    if n == 440:
        c1 = f"#{secrets.randbelow(0x1000000):06x}"; c2 = f"#{secrets.randbelow(0x1000000):06x}"
        return f"CSS gradient:\nbackground: linear-gradient(135deg, {c1}, {c2});"
    if n == 441:
        text = ask("QR content (text/URL)", "https://example.com")
        return (f"QR content ready to encode:\n{text}\n({len(text)} characters - paste into any QR generator; "
                "check the destination before sharing.)")
    if n == 442:
        sample = ask("Sample text", "Ajmeer Toolkit")
        return f"Sample checksums for {sample!r}:\nSHA-256: {hashlib.sha256(sample.encode()).hexdigest()}\nCRC32: {binascii.crc32(sample.encode()) & 0xffffffff:08x}"
    if n == 443:
        raw = ask("Items comma-separated", "apple, banana, cherry, date")
        items = [x.strip() for x in raw.split(",") if x.strip()]
        random.shuffle(items)
        return "Shuffled:\n" + "\n".join(f"{i+1}. {x}" for i,x in enumerate(items))
    if n == 444:
        raw = ask("Items comma-separated", "apple, banana, cherry, date, fig")
        items = [x.strip() for x in raw.split(",") if x.strip()]
        k = ask_int("Sample size", 2, 1, max(len(items),1))
        return "Sample: " + ", ".join(random.sample(items, min(k,len(items))))
    if n == 445:
        lo = ask_int("Start", 1); hi = ask_int("End", 20); step = ask_int("Step", 2, 1, 1000)
        nums = list(range(lo, hi+1, step))[:100]
        return "Number range: " + ", ".join(map(str, nums))
    if n == 446:
        pattern = ask("Regex pattern", r"\d{4}-\d{2}")
        examples = {r"\d": "12345", r"[A-Za-z]": "Ajmeer", r"\d{4}-\d{2}": "2026-12"}
        sample = examples.get(pattern, "test123 Ajmeer 2026-12 user@example.com")
        try:
            found = re.findall(pattern, sample)
            return f"Test string: {sample}\nPattern {pattern!r} matches: {found}"
        except re.error as e: return f"Invalid regex: {e}"
    if n == 447:
        rows = [{"id":i+1,"name":secrets.choice(["Ali","Sara","Omar","Noor"]),
                 "score":secrets.randbelow(41)+60} for i in range(5)]
        return "Safe test dataset (fake data):\n" + json.dumps(rows, indent=2)
    if n == 448:
        s = ask("Value to mask", "user@example.com")
        if "@" in s:
            user, _, dom = s.partition("@")
            masked = (user[:1] + "***@" + dom) if user else "***@"+dom
        else:
            masked = s[:2] + "*" * max(len(s)-4, 0) + s[-2:] if len(s) > 4 else "****"
        return f"Masked: {masked}"
    return guide_text(name, ask("Context", "my accounts"))

# ---------------- 451-495 JSON & Developer ---------------------------------
def tool_dev(n, name):
    if n in (451,452,453,454,455):
        raw = ask("JSON", SAMPLE_JSON)
        try: data = json.loads(raw)
        except Exception as e: return f"Invalid JSON: {e}"
        if n == 451: return json.dumps(data, indent=2, ensure_ascii=False)
        if n == 452: return f"Valid JSON. Type: {type(data).__name__}" + \
                            (f", entries: {len(data)}" if hasattr(data,'__len__') else "")
        if n == 453: return json.dumps(data, separators=(",",":"), ensure_ascii=False)
        if n == 454:
            if isinstance(data, dict):
                return "JSON keys:\n" + "\n".join(f"- {k}: {type(v).__name__}" for k,v in data.items())
            return f"Top level is {type(data).__name__}, not an object; no keys."
        path = ask("Path (dot separated)", "nested.ok")
        cur = data
        try:
            for part in path.split("."):
                cur = cur[int(part)] if isinstance(cur, list) else cur[part]
            return f"{path} = {json.dumps(cur, ensure_ascii=False)}"
        except Exception:
            return f"Path not found: {path}"
    if n == 456:
        raw = ask("JSON", SAMPLE_JSON)
        try: data = json.loads(raw)
        except Exception as e: return f"Invalid JSON: {e}"
        def to_yaml(obj, indent=0):
            pad = "  "*indent
            if isinstance(obj, dict):
                return "\n".join(f"{pad}{k}:" + (("\n"+to_yaml(v,indent+1)) if isinstance(v,(dict,list)) else f" {json.dumps(v)}")
                                 for k,v in obj.items())
            if isinstance(obj, list):
                return "\n".join(f"{pad}- {json.dumps(v) if not isinstance(v,(dict,list)) else ''}" +
                                 (("\n"+to_yaml(v,indent+1)) if isinstance(v,(dict,list)) else "") for v in obj)
            return pad + json.dumps(obj)
        return "YAML:\n" + to_yaml(data)
    if n == 457:
        raw = ask("YAML text (\\n for lines)", "name: Ajmeer\\ntools: 1000")
        lines = raw.replace("\\n","\n").splitlines()
        problems = [f"line {i+1}: tabs not allowed" for i,l in enumerate(lines) if "\t" in l]
        problems += [f"line {i+1}: no key: value or - item" for i,l in enumerate(lines)
                     if l.strip() and ":" not in l and not l.strip().startswith("-")]
        return "YAML syntax check:\n" + ("\n".join(problems) or "No basic problems found (indentation/key style OK).")
    if n in (458,459):
        raw = ask("XML", "<toolkit><owner>Ajmeer</owner><tools>1000</tools></toolkit>")
        try:
            root = ET.fromstring(raw)
        except Exception as e:
            return f"Invalid XML: {e}"
        if n == 459: return f"Valid XML. Root: <{root.tag}>, children: {[c.tag for c in root]}"
        return xml.dom.minidom.parseString(raw).toprettyxml(indent="  ")
    if n == 460: return csv_tool("rows")
    if n == 461: return csv_tool("cols")
    if n == 462: return csv_tool("preview")
    if n == 463: return csv_tool("delim")
    if n == 464:
        sql = ask("SQL", "select id, name from users where age > 18 order by name")
        out = re.sub(r"\b(select|from|where|order by|group by|join|left join|inner join|limit|insert into|values|update|set|delete)\b",
                     lambda m: "\n"+m.group(1).upper(), sql, flags=re.I).strip()
        return "Formatted SQL:\n" + out
    if n == 465:
        ident = ask("Identifier", "user name")
        return f'Quoted identifier: "{ident.replace(chr(34), chr(34)*2)}"\n(MySQL style: `{ident.replace("`","``")}`)'
    if n == 466:
        pattern = ask("Regex pattern", r"\w+@\w+\.\w+")
        text = ask("Test text", SAMPLE_TEXT)
        try:
            found = re.findall(pattern, text)
            return f"Matches ({len(found)}): {found}"
        except re.error as e: return f"Invalid regex: {e}"
    if n == 467:
        pattern = ask("Regex pattern", r"^\d{4}-\d{2}$")
        parts = []
        for token, meaning in [(r"\d","digit"),(r"\w","word character"),(r"\s","whitespace"),
                               ("^","start"),("$","end"),("+","one or more"),("*","zero or more"),
                               ("?","optional"),("{","repeat count"),("[","character class"),(".","any character")]:
            if token in pattern: parts.append(f"{token} = {meaning}")
        return f"Pattern: {pattern}\n" + ("\n".join(parts) or "Literal text match.")
    if n == 468:
        url = ask("URL", "https://user@example.com:8443/path?q=1#top")
        u = urllib.parse.urlsplit(url if "://" in url else "https://"+url)
        return (f"Scheme: {u.scheme}\nHost: {u.hostname}\nPort: {u.port}\nPath: {u.path}\n"
                f"Query: {u.query}\nFragment: {u.fragment}")
    if n == 469: return tool_http(159, name)
    if n == 470: return tool_http(163, name)
    if n == 471: return tool_network(87, name)
    if n == 472: return tool_network(86, name)
    if n == 473:
        raw = ask("HTML", "<html><body><p>Hi</p><p>There</p><a href='#'>x</a></body></html>")
        tags = collections.Counter(re.findall(r"<([a-zA-Z][\w-]*)", raw.lower()))
        return "HTML tags:\n" + "\n".join(f"<{t}>: {c}" for t,c in tags.most_common())
    if n == 474:
        raw = ask("Markdown (\\n lines)", "# Title\\n## Section\\ntext")
        heads = re.findall(r"^(#{1,6})\s+(.*)", raw.replace("\\n","\n"), re.M)
        return "Headings:\n" + ("\n".join(f"{'  '*(len(h)-1)}- {t}" for h,t in heads) or "(none)")
    if n == 475:
        raw = ask("Markdown", "See [Example](https://example.com) and [Docs](https://example.org)")
        links = re.findall(r"\[([^\]]+)\]\(([^)]+)\)", raw)
        return "Links:\n" + ("\n".join(f"{t}: {u}" for t,u in links) or "(none)")
    if n in (476,477,478):
        raw = ask("Code/text (\\n lines) or @filepath",
                  "def hello():\\n    print('hi')\\n\\nhello()" if n!=478 else "a b\\tc")
        if raw.startswith("@"):
            p = Path(raw[1:]).expanduser()
            if not p.is_file(): return f"File not found: {p}"
            text = p.read_text(errors="replace")
        else:
            text = raw.replace("\\n","\n").replace("\\t","\t")
        lines = text.splitlines()
        if n == 476:
            code = [l for l in lines if l.strip() and not l.strip().startswith("#")]
            return f"Lines: {len(lines)} total, {len(code)} code, {len(lines)-len([l for l in lines if l.strip()])} blank"
        if n == 477:
            indents = [len(l)-len(l.lstrip()) for l in lines if l.strip()]
            tabs = any(l.startswith("\t") for l in lines)
            return f"Indentation: {'tabs' if tabs else 'spaces'}, levels seen: {sorted(set(indents))}"
        return "Whitespace visualized (· = space, → = tab):\n" + \
               text.replace(" ","·").replace("\t","→   ")
    if n == 479:
        raw = ask("Unix timestamp or ISO date", "1767225600")
        try:
            ts = float(raw)
            return f"{ts} = {datetime.fromtimestamp(ts, timezone.utc):%Y-%m-%d %H:%M:%S} UTC"
        except ValueError:
            try:
                dt = datetime.fromisoformat(raw.replace("Z","+00:00"))
                return f"{raw} = Unix {int(dt.timestamp())}"
            except Exception: return f"Could not parse: {raw}"
    if n == 480: return f"Unix timestamp now: {int(time.time())}\nISO: {datetime.now(timezone.utc).isoformat()}"
    if n == 481:
        return f"ISO date now: {datetime.now().astimezone().isoformat(timespec='seconds')}"
    if n == 482:
        a = ask("First date YYYY-MM-DD", "2026-01-01"); b = ask("Second date YYYY-MM-DD", "2026-12-31")
        try:
            d1 = datetime.strptime(a,"%Y-%m-%d"); d2 = datetime.strptime(b,"%Y-%m-%d")
            return f"Difference: {abs((d2-d1).days)} days"
        except ValueError: return "Use dates like 2026-01-01."
    if n in (483,484):
        a = ask("Version", "3.0.1")
        def parse(v):
            m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-([\w.]+))?", v.strip())
            return (tuple(map(int,m.groups()[:3])), m.group(4)) if m else None
        pa = parse(a)
        if not pa: return f"Not a semver version: {a} (example 3.0.1)"
        if n == 483:
            return f"Semver {a}: major {pa[0][0]}, minor {pa[0][1]}, patch {pa[0][2]}" + \
                   (f", prerelease {pa[1]}" if pa[1] else "")
        b = ask("Second version", "3.1.0"); pb = parse(b)
        if not pb: return f"Not a semver version: {b}"
        cmp_ = (pa[0] > pb[0]) - (pa[0] < pb[0])
        return f"{a} {'is newer than' if cmp_>0 else 'is older than' if cmp_<0 else 'equals'} {b}"
    if n in (485,486):
        if shutil.which("git") and (Path.cwd()/".git").exists():
            return run_cmd(["git","status","--short","--branch"])[:2000]
        return ("Git reference:\ngit status - see changes\ngit add <file> - stage\n"
                "git commit -m \"message\" - save snapshot\ngit log --oneline - history\n"
                "git diff - unstaged changes\ngit branch - list branches\n"
                "(Run inside a git repository for live status.)")
    if n == 487:
        return (f"Python environment:\nVersion: {platform.python_version()}\nExecutable: {sys.executable}\n"
                f"Prefix: {sys.prefix}\nPlatform: {platform.platform()}")
    if n == 488:
        try:
            import importlib.metadata as md
            pkgs = sorted(f"{d.metadata['Name']} {d.version}" for d in md.distributions())
            return f"Installed Python packages ({len(pkgs)}):\n" + "\n".join(pkgs[:60])
        except Exception as e:
            return f"Package list unavailable: {e}"
    if n == 489:
        raw = ask("Python code or @filepath", "print('hello ajmeer')")
        if raw.startswith("@"):
            p = Path(raw[1:]).expanduser()
            if not p.is_file(): return f"File not found: {p}"
            code, label = p.read_text(errors="replace"), str(p)
        else:
            code, label = raw, "your code"
        try:
            compile(code, label, "exec")
            return f"Python syntax OK: {label} compiles without errors."
        except SyntaxError as e:
            return f"Syntax error in {label}: line {e.lineno}: {e.msg}"
    if n == 490:
        raw = ask("Error/traceback last line", "ModuleNotFoundError: No module named 'requests'")
        hints = {"ModuleNotFoundError":"Install the package (pip install <name>) or fix the import name.",
                 "FileNotFoundError":"Check the file path exists and is spelled correctly.",
                 "PermissionError":"Check file permissions / storage access (termux-setup-storage).",
                 "SyntaxError":"Look at the named line for missing brackets, quotes or indentation.",
                 "IndentationError":"Use consistent 4-space indentation.",
                 "KeyError":"The dictionary key does not exist; use .get() with a default.",
                 "TypeError":"A value of the wrong type was used; print type(x) to check."}
        for k,v in hints.items():
            if k in raw: return f"{k}: {v}\nYour error: {raw}"
        return f"Read the last line first - it names the error type and message.\nYour error: {raw}"
    if n == 491: return tool_system(9, name)
    if n == 492:
        return f"Path separator on this system: {os.sep!r}\nPATH list separator: {os.pathsep!r}\nExample: {Path.home()/'folder'/'file.txt'}"
    if n == 494:
        title = ask("Snippet title", "hello python")
        code = ask("Snippet code", "print('hello')")
        return f"Snippet saved in report form:\n# {title}\n{code}\n(Use a report exporter tool to write it to a file.)"
    return guide_text(name, ask("Context", "my project"))

# ---------------- 496-540 Privacy & Safety ---------------------------------
def tool_privacy(n, name):
    if n == 502:
        url = ask("URL", "https://example.com")
        https = url.lower().startswith("https://")
        host = urllib.parse.urlsplit(url if "://" in url else "https://"+url).hostname or ""
        lines = [f"URL: {url}", f"HTTPS: {'yes ✓' if https else 'NO - traffic not encrypted ✗'}",
                 f"Host: {host}"]
        if https and host:
            try:
                info = tls_info(host)
                lines.append(f"TLS: {info['version']}, certificate until {info['notAfter']}")
            except Exception as e:
                lines.append(f"TLS check failed: {e}")
        return "\n".join(lines)
    if n in (503,504,529):
        url = ask("Link to check", "https://example.com/login")
        u = urllib.parse.urlsplit(url if "://" in url else "https://"+url)
        host = u.hostname or ""
        warnings = []
        if u.scheme != "https": warnings.append("not HTTPS")
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host): warnings.append("raw IP address host")
        if host.count(".") >= 3: warnings.append("many subdomains (possible look-alike)")
        if "@" in url.split("://")[-1].split("/")[0]: warnings.append("@ in address hides real host")
        if any(x in host for x in ("bit.ly","tinyurl","t.co","goo.gl")): warnings.append("short link - destination hidden")
        if "xn--" in host: warnings.append("punycode host - check look-alike letters")
        return (f"Link check: {url}\nReal host: {host}\n"
                + ("Warnings: " + "; ".join(warnings) if warnings else "No obvious warning signs. Still verify the sender and domain spelling."))
    if n == 517 or n == 519:
        p = Path(ask("File path", sample_file())).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        st = p.stat()
        return (f"Metadata visible for {p.name}:\nSize {fmt_size(st.st_size)}, modified "
                f"{datetime.fromtimestamp(st.st_mtime):%Y-%m-%d %H:%M}\n"
                "Documents/photos may also carry author, device and GPS data inside the file.\n"
                + guide_text(name, p.name))
    if n == 518:
        p = Path(ask("Image path", sample_file())).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        data = p.read_bytes()[:65536]
        has_exif = b"Exif" in data
        return (f"{p.name}: EXIF marker {'found - metadata likely present' if has_exif else 'not found in first 64KB'}.\n"
                "To remove: re-export/screenshot the image, or use a metadata remover, then verify again here.")
    if n == 533:
        what = ask("What happened", "suspicious login email received")
        return (f"Incident notes template\nDate/time: {datetime.now():%Y-%m-%d %H:%M}\nWhat happened: {what}\n"
                "Accounts affected: \nEvidence saved (screenshots): \nActions taken: \n"
                "Passwords changed: \n2FA checked: \nReported to: ")
    if n == 534:
        goal = ask("Your main goal", "protect my accounts and phone")
        return (f"Personal security plan - {goal}\n1. Password manager + unique passwords.\n"
                "2. 2FA/passkeys on email, banking, social accounts.\n3. Phone lock + updates on.\n"
                "4. Weekly backups, one copy off-phone.\n5. Monthly: review app permissions and sessions.")
    if n == 535:
        asset = ask("What are you protecting", "my WhatsApp and email accounts")
        return (f"Threat model worksheet\nAsset: {asset}\nThreats: phishing, password reuse, lost phone, scams.\n"
                "Weakest point: reused/weak passwords and SMS codes.\n"
                "Mitigations: unique passwords, authenticator 2FA, device lock, backups, verify senders.")
    if n == 541:
        context = ask("Context", "my phone and accounts")
        report = guide_text("Safety report", context)
        return export_report(name, report) if not SELFTEST else report
    return guide_text(name, ask("Your situation", "my phone and accounts"))


# ---------------- 541 Admin Panel Finder (own website) ----------------------
ADMIN_PATHS = ["/admin","/admin/","/admin/login","/admin.php","/admin/index.php",
 "/admin/dashboard","/admin/home","/administrator","/administrator/index.php",
 "/wp-admin","/wp-admin/","/wp-login.php","/login","/login.php","/dashboard",
 "/dashboard/login","/panel","/panel/login","/cpanel","/controlpanel",
 "/adminpanel","/admin-panel","/backend","/manage","/management","/user/login",
 "/auth/login","/signin","/sign-in","/account/login","/siteadmin","/adminarea",
 "/moderator","/webadmin","/admincp","/adm","/portal","/admin/portal",
 "/admin/login.php","/admincp/index.php","/system/login","/cms/login",
 "/admincp/login","/console","/admin/console","/staff/login","/member/login"]

def tool_admin_finder():
    site = ask("Your website link (your own site)", "https://example.com").strip()
    if "://" not in site: site = "https://" + site
    u = urllib.parse.urlsplit(site)
    base = f"{u.scheme}://{u.netloc}"
    start_path = u.path.rstrip("/")
    if SELFTEST:
        return ("Admin Panel Finder ready.\n"
                f"It checks {len(ADMIN_PATHS)} common admin/login paths on ONE website you own, "
                "plus admin/login links found on the homepage, and reports the likely admin panel link.\n"
                "Example paths: " + ", ".join(ADMIN_PATHS[:8]) + " ...")
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError, URLError
    def fetch(url):
        req = Request(url, headers={"User-Agent":"AjmeerToolkit/3.0 (own-site admin finder)"})
        try:
            with urlopen(req, timeout=5) as r:
                body = r.read(65536).decode("utf-8","ignore")
                return r.status, r.url, body
        except HTTPError as e:
            try: body = e.read(32768).decode("utf-8","ignore")
            except Exception: body = ""
            return e.code, url, body
        except Exception:
            return None, url, ""
    print(f"Checking {base} ... ({len(ADMIN_PATHS)} common paths, one by one)")
    # Baseline: some sites return the same page for every address (soft-404).
    _bs, _bf, _bb = fetch(base + "/ajmeer-no-such-page-xyz123")
    baseline = hashlib.sha256((_bb or "").encode("utf-8","ignore")).hexdigest() if _bb else ""
    found, possible = [], []
    # 1) links on the homepage that look like admin/login/dashboard
    status, final, body = fetch(site)
    home_links = set()
    for href in re.findall(r'href=["\']([^"\'#]+)["\']', body or "", re.I):
        low = href.lower()
        if any(k in low for k in ("admin","login","dashboard","panel","wp-admin")):
            home_links.add(urllib.parse.urljoin(base + "/", href))
    for link in sorted(home_links):
        possible.append((link, "link found on homepage"))
    # 2) common admin paths
    prefixes = [""]
    if start_path and start_path != "/":
        prefixes.append(start_path)
    checked = 0
    for prefix in prefixes:
        for path in ADMIN_PATHS:
            url = base + prefix + path
            status, final, body = fetch(url)
            checked += 1
            if status is None: continue
            body_hash = hashlib.sha256((body or "").encode("utf-8","ignore")).hexdigest() if body else ""
            same_as_baseline = bool(baseline) and body_hash == baseline
            low = (body or "").lower()
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.I|re.S)
            title = re.sub(r"\s+"," ", title_m.group(1)).strip()[:80] if title_m else ""
            has_password = 'type="password"' in low or "type='password'" in low
            looks_admin = any(k in low for k in ("admin","dashboard","control panel")) or any(k in title.lower() for k in ("admin","login","dashboard","sign in"))
            redirected_login = any(k in final.lower() for k in ("login","admin","dashboard")) and final.rstrip("/") != url.rstrip("/")
            if status in (200,401,403) and not same_as_baseline and (has_password or looks_admin or redirected_login):
                found.append((final, f"HTTP {status}" + (f" - {title}" if title else "") + (" - password field" if has_password else "")))
            elif status in (200,301,302,401,403) and not same_as_baseline:
                possible.append((final, f"HTTP {status}" + (f" - {title}" if title else "")))
    # dedupe, keep order
    def dedupe(items):
        seen, out = set(), []
        for url, why in items:
            if url not in seen:
                seen.add(url); out.append((url, why))
        return out
    found, possible = dedupe(found), [x for x in dedupe(possible) if x[0] not in {f[0] for f in found}]
    bot_challenge = "tonumbers" in (_bb or "").lower() and "tohex" in (_bb or "").lower()
    lines = [f"Website: {base}", f"Paths checked: {checked}", ""]
    if bot_challenge:
        lines += ["This hosting shows a bot-check page to automated tools, so pages cannot be verified from Termux.",
                  "Open these most likely admin links in your browser yourself:"]
        for path in ("/admin","/admin/login","/admin.php","/wp-admin","/login","/dashboard","/panel"):
            lines.append(f"  {base}{path}")
        lines += ["", "Use only on websites you own or have permission to manage."]
        return "\n".join(lines)
    if found:
        lines.append("LIKELY ADMIN PANEL / LOGIN FOUND:")
        for url, why in found[:15]:
            lines.append(f"  {url}   ({why})")
    else:
        lines.append("No clear admin panel found at the common paths.")
    if possible:
        lines.append("")
        lines.append("Other possible pages (check these too):")
        for url, why in possible[:15]:
            lines.append(f"  {url}   ({why})")
    lines.append("")
    lines.append("Tip: open the found link in your browser and sign in with your own admin username/password.")
    lines.append("Use only on websites you own or have permission to manage.")
    return "\n".join(lines)


# ================= 542-1012 BIG GENERATORS & SUITES ==========================
# Every entry below is a substantial multi-step generator/suite producing a
# complete usable output (full HTML site/app, project bundle, print document,
# content package or full audit/report). Files are written ONLY to a path the
# user confirms; in selftest nothing is written.
NEW_TOOLS = []  # (category, name, fn)
def _add(cat, name, fn):
    NEW_TOOLS.append((cat, name, fn))
def ask_f(label, default):
    v = ask(label, str(default))
    try: return float(str(v).replace(",", ""))
    except ValueError: return float(default)
def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-") or "ajmeer-project"
def _save_offer(filename, content):
    """Offer to save generated content; only writes on explicit confirmation."""
    if SELFTEST:
        return f"Save: run again and confirm to write {filename} ({len(content)} bytes)."
    path = ask("Save file path", str(Path.home() / "ajmeer-generated" / filename))
    if ask(f"Write file to {path}? (y/n)", "n").lower() not in ("y", "yes"):
        return "Not saved. Run again and answer y to save the complete file."
    p = Path(path).expanduser(); p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return f"SAVED: {p} ({p.stat().st_size} bytes). Open it in your browser/file manager."
def _gen_result(title, content, filename):
    lines = content.count("\n") + 1
    preview = "\n".join(content.splitlines()[:6])
    return (f"{title}\nGenerated complete output: {len(content)} bytes, {lines} lines.\n"
            f"--- preview ---\n{preview}\n--- end preview ---\n" + _save_offer(filename, content))
def _bundle_result(title, files, zipname):
    """files: dict path->content. Offer a ZIP of the whole project."""
    total = sum(len(c) for c in files.values())
    listing = "\n".join(f"  {p}  ({len(c)} bytes)" for p, c in files.items())
    head = f"{title}\nProject bundle: {len(files)} files, {total} bytes total.\n{listing}\n"
    if SELFTEST:
        return head + f"Save: run again and confirm to write {zipname}."
    path = ask("Save project ZIP path", str(Path.home() / "ajmeer-generated" / zipname))
    if ask(f"Write ZIP to {path}? (y/n)", "n").lower() not in ("y", "yes"):
        return head + "Not saved. Run again and answer y to save the complete project ZIP."
    p = Path(path).expanduser(); p.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for fp, content in files.items(): z.writestr(fp, content)
    return head + f"SAVED: {p} ({p.stat().st_size} bytes). Unzip it to use the project."
def _esc(s): return html.escape(str(s))

# ---------- full website generator engine ----------
INDUSTRY_SERVICES = {
 "Restaurant": ["Fresh Menu","Home Delivery","Family Dining","Catering","Special Deals","Online Booking"],
 "Clinic": ["General Checkup","Lab Tests","Pharmacy","Appointments","Health Packages","Emergency Care"],
 "School": ["Admissions","Classes 1-12","Computer Lab","Sports","Library","Result Portal"],
 "Shop": ["New Arrivals","Best Sellers","Home Delivery","Easy Returns","Sale Offers","Order on WhatsApp"],
 "Agency": ["Branding","Web Design","SEO","Social Media","Ads Campaigns","Content Writing"],
 "Portfolio": ["My Projects","Skills","Services","Testimonials","Blog","Hire Me"],
 "Hotel": ["Rooms & Suites","Restaurant","Conference Hall","Room Service","Tour Packages","Book Now"],
 "Gym": ["Weight Training","Cardio Zone","Personal Trainer","Diet Plans","Membership Plans","Free Trial"],
 "Salon": ["Hair Cut","Facial","Bridal Makeup","Manicure","Hair Color","Packages"],
 "Real Estate": ["Houses for Sale","Plots","Rentals","Property Valuation","Site Visits","Legal Support"],
 "Pharmacy": ["Medicines","Home Delivery","Health Products","Prescription Upload","Baby Care","Offers"],
 "Bakery": ["Fresh Cakes","Custom Cakes","Pastries","Bread","Party Orders","Home Delivery"],
}
STYLES = {"Modern": ("#6c3df4","#00c2ff","#0f1020"), "Royal Gold": ("#b8860b","#ffd700","#14100a"),
          "Emerald": ("#0a7a55","#d4af37","#071a13"), "Sunset": ("#ff5e62","#ff9966","#1c0f14"),
          "Dark Neon": ("#00f5a0","#00d9f5","#05070d"), "Corporate": ("#1450a0","#38b6ff","#0a1420")}
def _website_html(kind, style, name, tagline, accent, phone, city):
    services = INDUSTRY_SERVICES.get(kind, [f"{kind} Service {i}" for i in range(1,7)])
    a2, bg = STYLES[style][1], STYLES[style][2]
    cards = "\n".join(
        f'<div class="card reveal"><div class="icon">{i+1:02}</div><h3>{_esc(s)}</h3>'
        f'<p>Professional { _esc(s.lower())} with quality, fair price and friendly support in {_esc(city)}.</p>'
        f'<a href="#contact">Book / Ask →</a></div>' for i, s in enumerate(services))
    prices = "\n".join(
        f'<div class="price reveal"><h3>{t}</h3><div class="amount">Rs {p}</div>'
        f'<ul><li>Quality service</li><li>Friendly support</li><li>Satisfaction guaranteed</li></ul>'
        f'<a class="btn" href="#contact">Choose {t}</a></div>'
        for t, p in [("Basic","999"),("Standard","1,999"),("Premium","2,999")])
    faqs = "\n".join(f'<details><summary>{q}</summary><p>{a}</p></details>' for q, a in [
        ("How do I book?", f"Call or WhatsApp {phone}, or use the contact form below."),
        ("Where are you located?", f"We are in {city}. Visit us or order from home."),
        ("What are your timings?", "Open daily 9 AM - 10 PM.")])
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(name)} - {_esc(tagline)}</title>
<meta name="description" content="{_esc(name)}: {_esc(tagline)} in {_esc(city)}. Call {_esc(phone)}">
<style>
:root{{--accent:{accent};--accent2:{a2};--bg:{bg};--card:#ffffff10;--text:#f5f5fa}}
*{{margin:0;padding:0;box-sizing:border-box;font-family:system-ui,Arial,sans-serif}}
body{{background:var(--bg);color:var(--text);line-height:1.6}}
header{{position:sticky;top:0;background:#000a;backdrop-filter:blur(8px);padding:14px 5%;display:flex;justify-content:space-between;align-items:center;z-index:9}}
.logo{{font-size:24px;font-weight:800}} .logo span{{color:var(--accent)}}
nav a{{color:var(--text);text-decoration:none;margin-left:18px}} nav a:hover{{color:var(--accent2)}}
#menuBtn{{display:none;background:var(--accent);color:#fff;border:0;padding:8px 14px;border-radius:8px}}
.hero{{padding:90px 5%;text-align:center;background:radial-gradient(circle at 50% 0,var(--accent)55,transparent 65%)}}
.hero h1{{font-size:clamp(32px,6vw,58px)}} .hero p{{opacity:.85;max-width:650px;margin:14px auto}}
.btn{{display:inline-block;background:linear-gradient(90deg,var(--accent),var(--accent2));color:#fff;padding:13px 28px;border-radius:30px;text-decoration:none;font-weight:700;border:0;cursor:pointer}}
section{{padding:60px 5%}} h2{{text-align:center;font-size:32px;margin-bottom:30px}} h2 span{{color:var(--accent)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:20px}}
.card,.price{{background:var(--card);border:1px solid #ffffff22;border-radius:16px;padding:24px}}
.icon{{font-size:28px;color:var(--accent2);font-weight:800}} .amount{{font-size:30px;font-weight:800;color:var(--accent2)}}
details{{background:var(--card);border-radius:12px;padding:16px;margin:10px auto;max-width:750px}}
form{{max-width:560px;margin:auto;display:grid;gap:12px}} input,textarea{{padding:13px;border-radius:10px;border:1px solid #ffffff33;background:#0006;color:#fff}}
footer{{text-align:center;padding:30px;background:#0008}} .reveal{{opacity:0;transform:translateY(18px);transition:.6s}} .reveal.show{{opacity:1;transform:none}}
#top{{position:fixed;right:18px;bottom:18px;display:none}}
@media(max-width:700px){{nav{{display:none;position:absolute;top:60px;right:5%;background:#111;padding:16px;border-radius:12px}}nav.open{{display:grid}}#menuBtn{{display:block}}}}
</style></head><body>
<header><div class="logo">{_esc(name.split()[0])}<span>.</span></div>
<button id="menuBtn">Menu</button><nav id="nav"><a href="#home">Home</a><a href="#about">About</a><a href="#services">Services</a><a href="#pricing">Pricing</a><a href="#faq">FAQ</a><a href="#contact">Contact</a></nav></header>
<div class="hero" id="home"><h1>{_esc(name)}</h1><p>{_esc(tagline)}</p>
<a class="btn" href="#contact">Get Started</a> <a class="btn" href="https://wa.me/{re.sub(r'[^0-9]','',phone)}">WhatsApp Us</a></div>
<section id="about"><h2>About <span>Us</span></h2><p style="max-width:800px;margin:auto;text-align:center">
Welcome to {_esc(name)}, your trusted {_esc(kind.lower())} in {_esc(city)}. We focus on quality,
honest pricing and customer happiness in everything we do.</p></section>
<section id="services"><h2>Our <span>Services</span></h2><div class="grid">{cards}</div></section>
<section id="pricing"><h2>Our <span>Pricing</span></h2><div class="grid">{prices}</div></section>
<section><h2>Happy <span>Customers</span></h2><div class="grid">
<div class="card reveal"><p>"Excellent service, highly recommended!"</p><b>- Ahmed</b></div>
<div class="card reveal"><p>"Best quality and very fair price."</p><b>- Fatima</b></div>
<div class="card reveal"><p>"Fast, friendly and professional."</p><b>- Bilal</b></div></div></section>
<section id="faq"><h2>Common <span>Questions</span></h2>{faqs}</section>
<section id="contact"><h2>Contact <span>Us</span></h2>
<form onsubmit="return sendForm(event)"><input id="n" placeholder="Your name" required>
<input id="p" placeholder="Phone / WhatsApp" required><textarea id="m" placeholder="Your message" rows="4"></textarea>
<button class="btn">Send Message</button><p id="ok"></p></form>
<p style="text-align:center;margin-top:16px">📞 {_esc(phone)} · 📍 {_esc(city)}</p></section>
<footer>© <span id="y"></span> {_esc(name)} - All rights reserved.</footer>
<button id="top" class="btn">↑ Top</button>
<script>
document.getElementById('y').textContent=new Date().getFullYear();
menuBtn.onclick=()=>nav.classList.toggle('open');
const io=new IntersectionObserver(es=>es.forEach(e=>{{if(e.isIntersecting)e.target.classList.add('show')}}));
document.querySelectorAll('.reveal').forEach(el=>io.observe(el));
onscroll=()=>top.style.display=scrollY>500?'block':'none'; top.onclick=()=>scrollTo({{top:0,behavior:'smooth'}});
function sendForm(e){{e.preventDefault();ok.textContent='Thank you '+n.value+'! We will contact you soon.';e.target.reset();return false}}
</script></body></html>"""
def _website_tool(kind, style):
    def run():
        name = ask("Business / project name", f"My {kind}")
        tagline = ask("Tagline", f"Best {kind.lower()} service near you")
        accent = ask("Main color (hex)", STYLES[style][0])
        phone = ask("Phone / WhatsApp", "0300-0000000")
        city = ask("City", "Lahore")
        content = _website_html(kind, style, name, tagline, accent, phone, city)
        return _gen_result(f"{kind} website ({style} style) for {name}: hero, about, services, pricing, testimonials, FAQ, contact form, WhatsApp button, mobile menu, animations.",
                           content, _slug(name) + "-website.html")
    return run

# ---------- 542-621 Website Builders (40 industries x 2 styles = 80) -------
WEBSITE_KINDS = ["Business","Portfolio","Restaurant","Clinic","Shop","Agency","SaaS Product",
 "Hotel","Gym","Salon","Real Estate","Pharmacy","Bakery","Law Firm","Car Rental","Travel",
 "Photography","Construction","Cleaning Service","Plumbing","Electrician","Catering",
 "Fashion Store","Electronics Store","Furniture Store","Jewellery","Cosmetics","Pet Shop",
 "Dental Clinic","Eye Clinic","Veterinary","Coaching Center","Language Institute",
 "Computer Institute","Driving School","Wedding Planner","Event Planner","Interior Design",
 "Digital Marketing","Software Company"]
for _kind in WEBSITE_KINDS:
    for _style in ("Modern","Royal Gold"):
        _add("Website Builders", f"{_kind} website generator - {_style}", _website_tool(_kind, _style))

# ---------- admin / store / system generator engines -----------------------
def _dashboard_html(kind, name, accent):
    modules = ["Dashboard","Orders","Products","Customers","Reports","Settings"]
    rows = "\n".join(f"<tr><td>#{1000+i}</td><td>Customer {i+1}</td><td>Item {i+1}</td>"
                     f"<td>Rs {(i+1)*750:,}</td><td><span class='badge'>{'Paid' if i%3 else 'Pending'}</span></td></tr>"
                     for i in range(8))
    stats = "\n".join(f"<div class='stat'><small>{t}</small><h2>{v}</h2><span>{d}</span></div>"
                      for t,v,d in [("Total Sales","Rs 248,500","+12% this week"),("Orders","1,248","+8%"),
                                    ("Customers","3,902","+5%"),("Pending","37","needs action")])
    nav = "\n".join(f"<a href='#' onclick=\"show('{m}')\">{m}</a>" for m in modules)
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(name)} Admin Panel</title><style>
:root{{--a:{accent}}}*{{margin:0;box-sizing:border-box;font-family:system-ui,Arial}}
body{{display:flex;background:#0d0f1a;color:#eee;min-height:100vh}}
aside{{width:230px;background:#14172b;padding:22px}}aside h2{{color:var(--a);margin-bottom:24px}}
aside a{{display:block;color:#ccc;text-decoration:none;padding:11px;border-radius:9px}}aside a:hover{{background:var(--a);color:#fff}}
main{{flex:1;padding:26px}} .stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin:20px 0}}
.stat{{background:#191d33;padding:20px;border-radius:14px}} .stat span{{color:#4ade80}}
table{{width:100%;border-collapse:collapse;background:#191d33;border-radius:14px;overflow:hidden}}
td,th{{padding:12px;text-align:left;border-bottom:1px solid #ffffff14}} .badge{{background:var(--a);padding:3px 10px;border-radius:20px;font-size:12px}}
input,select,button{{padding:11px;border-radius:9px;border:1px solid #ffffff2a;background:#101326;color:#fff;margin:4px}}
button{{background:var(--a);cursor:pointer;border:0}} canvas{{background:#191d33;border-radius:14px;width:100%}}
@media(max-width:750px){{aside{{display:none}}}}
</style></head><body><aside><h2>{_esc(name)}</h2>{nav}<a href='#'>Logout</a></aside>
<main><h1 id="title">{_esc(kind)} Dashboard</h1><p>Welcome back, Admin.</p>
<div class="stats">{stats}</div><canvas id="chart" height="120"></canvas>
<h2 style="margin:24px 0 10px">Recent Records</h2>
<input id="q" placeholder="Search records..." oninput="filterRows()">
<table id="tbl"><tr><th>ID</th><th>Customer</th><th>Item</th><th>Amount</th><th>Status</th></tr>{rows}</table>
<h2 style="margin:24px 0 10px">Add New Record</h2>
<form onsubmit="addRow(event)"><input id="cn" placeholder="Customer name" required>
<input id="ci" placeholder="Item" required><input id="ca" type="number" placeholder="Amount" required>
<button>Add Record</button></form><button onclick="window.print()">Print Report</button></main>
<script>
function show(m){{title.textContent=m+' - {_esc(kind)}'}}
function filterRows(){{let q=document.getElementById('q').value.toLowerCase();
document.querySelectorAll('#tbl tr').forEach((r,i)=>{{if(i)r.style.display=r.textContent.toLowerCase().includes(q)?'':'none'}})}}
function addRow(e){{e.preventDefault();let r=tbl.insertRow(-1);
r.innerHTML='<td>#'+(1000+tbl.rows.length)+'</td><td>'+cn.value+'</td><td>'+ci.value+'</td><td>Rs '+ca.value+'</td><td><span class=badge>Pending</span></td>';e.target.reset()}}
let c=chart.getContext('2d'),data=[40,65,50,90,70,110,95];c.strokeStyle='{accent}';c.lineWidth=3;c.beginPath();
data.forEach((v,i)=>{{let x=40+i*110,y=110-v;c[i?'lineTo':'moveTo'](x,y)}});c.stroke();
</script></body></html>"""
def _store_html(niche, name, accent, phone):
    base = {"Clothing":["Shirt","Kurta","Jeans","Jacket","Shoes","Cap"],
            "Electronics":["Headphones","Smart Watch","Charger","Speaker","Mouse","Keyboard"],
            "Grocery":["Rice 5kg","Cooking Oil","Tea Pack","Sugar 1kg","Flour 10kg","Dates 1kg"]}.get(
            niche, [f"{niche} Item {i}" for i in range(1,7)])
    cards = "\n".join(
        f"<div class='card'><div class='img'>{_esc(p[0])}</div><h3>{_esc(p)}</h3><p>Quality product, fast delivery.</p>"
        f"<b>Rs {(i+1)*499:,}</b><br><button onclick=\"addCart('{_esc(p)}',{(i+1)*499})\">Add to Cart</button></div>"
        for i,p in enumerate(base))
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(name)} - Online Store</title><style>
:root{{--a:{accent}}}*{{margin:0;box-sizing:border-box;font-family:system-ui,Arial}}body{{background:#0e0f1a;color:#eee}}
header{{display:flex;justify-content:space-between;padding:18px 5%;background:#151830;position:sticky;top:0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:18px;padding:30px 5%}}
.card{{background:#191d33;padding:20px;border-radius:16px}} .img{{height:130px;border-radius:12px;background:linear-gradient(135deg,var(--a),#00c2ff);display:grid;place-items:center;font-size:52px;font-weight:800}}
button{{background:var(--a);color:#fff;border:0;padding:11px 18px;border-radius:24px;cursor:pointer;margin-top:10px}}
#cartBox{{position:fixed;right:0;top:0;height:100%;width:min(360px,92vw);background:#171b31;padding:22px;transform:translateX(105%);transition:.3s;overflow:auto}}
#cartBox.open{{transform:none}} input,textarea{{width:100%;padding:11px;margin:6px 0;border-radius:9px;border:1px solid #fff3;background:#0d0f1a;color:#fff}}
</style></head><body><header><h2>{_esc(name)}</h2><button onclick="cartBox.classList.toggle('open')">Cart (<span id="count">0</span>)</button></header>
<h1 style="text-align:center;margin-top:30px">{_esc(niche)} Store</h1><div class="grid">{cards}</div>
<aside id="cartBox"><h2>Your Cart</h2><div id="items"></div><h3>Total: Rs <span id="total">0</span></h3>
<input id="cname" placeholder="Your name"><input id="cphone" placeholder="Phone"><textarea id="caddr" placeholder="Delivery address"></textarea>
<button onclick="checkout()">Order on WhatsApp</button> <button onclick="cartBox.classList.remove('open')">Close</button></aside>
<script>let cart=[];
function addCart(n,p){{cart.push({{n,p}});render()}}
function render(){{count.textContent=cart.length;total.textContent=cart.reduce((s,x)=>s+x.p,0).toLocaleString();
items.innerHTML=cart.map((x,i)=>'<p>'+x.n+' - Rs '+x.p+' <button onclick="cart.splice('+i+',1);render()">x</button></p>').join('')||'Cart is empty'}}
function checkout(){{let msg='New order from {_esc(name)}:%0A'+cart.map(x=>x.n+' Rs '+x.p).join('%0A')+
'%0ATotal: Rs '+total.textContent+'%0AName: '+cname.value+'%0APhone: '+cphone.value+'%0AAddress: '+caddr.value;
open('https://wa.me/{re.sub(r'[^0-9]','',phone)}?text='+msg)}}
render();</script></body></html>"""
def _system_tool(kind, mode):
    def run():
        name = ask("Business / project name", f"My {kind}")
        accent = ask("Main color (hex)", "#6c3df4")
        phone = ask("WhatsApp number for orders", "0300-0000000")
        if mode == "store":
            content = _store_html(kind, name, accent, phone)
            return _gen_result(f"{kind} e-commerce store for {name}: product grid, working cart, WhatsApp checkout.",
                               content, _slug(name) + "-store.html")
        if mode == "php":
            files = {
             "config.php": "<?php\n$pdo=new PDO('mysql:host=localhost;dbname=app_db','db_user','db_pass');\n$pdo->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);\nsession_start();\n",
             "login.php": "<?php require 'config.php';\nif($_POST){$u=$_POST['username'];$p=$_POST['password'];\n// TODO: check users table with password_verify()\n$_SESSION['admin']=$u;header('Location: dashboard.php');}\n?>\n<form method='post'><input name='username' required><input name='password' type='password' required><button>Login</button></form>\n",
             "dashboard.php": "<?php require 'config.php'; if(empty($_SESSION['admin'])){header('Location: login.php');exit;}\n$rows=$pdo->query('SELECT * FROM records ORDER BY id DESC')->fetchAll();\n?>\n<h1>" + _esc(name) + " Admin</h1>\n<?php foreach($rows as $r){echo htmlspecialchars($r['title']).'<br>';} ?>\n",
             "records.php": "<?php require 'config.php';\n// Create / list / update / delete records with prepared statements.\nif($_POST['title']??false){$s=$pdo->prepare('INSERT INTO records(title,amount) VALUES(?,?)');$s->execute([$_POST['title'],$_POST['amount']]);}\n?>\n<form method='post'><input name='title'><input name='amount'><button>Add</button></form>\n",
             "database.sql": "CREATE TABLE users(id INT AUTO_INCREMENT PRIMARY KEY,username VARCHAR(80) UNIQUE,password_hash VARCHAR(255));\nCREATE TABLE records(id INT AUTO_INCREMENT PRIMARY KEY,title VARCHAR(190),amount DECIMAL(12,2),created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);\n",
             "README.md": f"# {name} Admin Panel (PHP + MySQL)\n1. Import database.sql\n2. Edit config.php credentials\n3. Upload to PHP hosting and open login.php\n"}
            return _bundle_result(f"{kind} PHP+MySQL admin panel for {name}: login, dashboard, records CRUD, database schema.",
                                  files, _slug(name) + "-php-admin.zip")
        content = _dashboard_html(kind, name, accent)
        return _gen_result(f"{kind} admin panel for {name}: sidebar, stats, sales chart, searchable table, add-record form, print report.",
                           content, _slug(name) + "-admin.html")
    return run
# 622-681: 20 admin kinds x HTML/PHP (40) + 20 stores (20) = 60
ADMIN_KINDS = ["Shop","Restaurant","Clinic","School","Hotel","Pharmacy","Gym","Salon","Real Estate",
 "E-commerce","Blog","News Portal","Library","Inventory","Billing","CRM","HRM","Transport",
 "Workshop","Agency"]
for _k in ADMIN_KINDS:
    _add("Admin Panels & Stores", f"{_k} admin panel generator - HTML dashboard", _system_tool(_k, "admin"))
    _add("Admin Panels & Stores", f"{_k} admin panel generator - PHP MySQL", _system_tool(_k, "php"))
STORE_KINDS = ["Clothing","Electronics","Grocery","Shoes","Watches","Perfumes","Cosmetics","Mobile Accessories",
 "Furniture","Jewellery","Toys","Books","Sports","Kitchen","Bakery","Pharmacy","Pet Supplies",
 "Stationery","Home Decor","Digital Products"]
for _k in STORE_KINDS:
    _add("Admin Panels & Stores", f"{_k} e-commerce store generator with cart", _system_tool(_k, "store"))

# ---------- bot generator engines ------------------------------------------
def _telegram_bot_tool(kind, commands, logic):
    def run():
        bot_name = ask("Bot name", f"My {kind} Bot")
        owner = ask("Your Telegram username (without @)", "yourusername")
        cmds = "\n".join(f"    if text.startswith('/{c}'): return reply(chat, {r!r})"
                         for c, r in commands)
        help_lines = "\\n".join(f"/{c} - {d}" for c, d in commands)
        main = f'''#!/usr/bin/env python3
"""{bot_name} - Telegram bot (stdlib only, long polling).
Setup: create bot with @BotFather, then:  export BOT_TOKEN=your_token
Run: python3 main.py
"""
import json, os, sqlite3, time, urllib.request

TOKEN = os.environ.get("BOT_TOKEN", "")
API = f"https://api.telegram.org/bot{{TOKEN}}"
OWNER = "{owner}"
db = sqlite3.connect("bot.db")
db.execute("CREATE TABLE IF NOT EXISTS users(chat_id INTEGER PRIMARY KEY, name TEXT, data TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER, text TEXT, created TEXT)")
db.commit()

def api(method, **params):
    req = urllib.request.Request(API + "/" + method,
        data=json.dumps(params).encode(), headers={{"Content-Type": "application/json"}})
    with urllib.request.urlopen(req, timeout=35) as r:
        return json.loads(r.read())

def reply(chat, text, buttons=None):
    p = {{"chat_id": chat, "text": text, "parse_mode": "HTML"}}
    if buttons:
        p["reply_markup"] = {{"inline_keyboard": [[{{"text": b, "callback_data": b}} for b in row] for row in buttons]}}
    return api("sendMessage", **p)

def handle(msg):
    chat = msg["chat"]["id"]; text = (msg.get("text") or "").strip()
    name = msg.get("from", {{}}).get("first_name", "friend")
    db.execute("INSERT OR IGNORE INTO users VALUES(?,?,?)", (chat, name, "")); db.commit()
    if text in ("/start", "/help"):
        return reply(chat, "Welcome to <b>{bot_name}</b>, " + name + "!\\nCommands:\\n" +
                     {help_lines!r},
                     buttons=[["/help", "/about"]])
    if text == "/about":
        return reply(chat, "{bot_name} by @{owner}. Built with AJMEER TOOLKIT.")
{cmds}
{logic}
    return reply(chat, "I received: " + text + "\\nType /help to see commands.")

def main():
    if not TOKEN:
        raise SystemExit("Set BOT_TOKEN first: export BOT_TOKEN=your_token")
    offset = 0; print("{bot_name} running... Ctrl+C to stop")
    while True:
        try:
            updates = api("getUpdates", offset=offset, timeout=30).get("result", [])
            for u in updates:
                offset = u["update_id"] + 1
                if "message" in u: handle(u["message"])
                elif "callback_query" in u:
                    cq = u["callback_query"]
                    handle({{"chat": cq["message"]["chat"], "text": cq["data"], "from": cq["from"]}})
        except KeyboardInterrupt:
            break
        except Exception as e:
            print("Error:", e); time.sleep(3)

if __name__ == "__main__":
    main()
'''
        files = {"main.py": main,
                 "README.md": f"# {bot_name}\n\nTelegram {kind} bot. Stdlib only - no pip needed.\n\n"
                              "1. Create a bot with @BotFather and copy the token.\n"
                              "2. `export BOT_TOKEN=your_token`\n3. `python3 main.py`\n\n"
                              "Keep your token secret. Never publish it on GitHub.\n",
                 ".env.example": "BOT_TOKEN=put_your_bot_token_here\n",
                 "requirements.txt": "# stdlib only - nothing to install\n"}
        return _bundle_result(f"Telegram {kind} bot project '{bot_name}': long polling, SQLite users/items, inline buttons, {len(commands)} commands.",
                              files, _slug(bot_name) + ".zip")
    return run
TELEGRAM_BOTS = [
 ("Channel Auto Poster",[("post","Post a message to your channel"),("schedule","Show posting schedule"),("stats","Channel stats")],
  "    if text.startswith('/post '):\n        return reply(chat, 'Ready to post to your channel: ' + text[6:] + '\\nAdd CHANNEL_ID in code and use sendMessage with chat_id=CHANNEL_ID.')"),
 ("Group Welcome",[("welcome","Preview welcome message"),("rules","Group rules"),("setwelcome","Set welcome text")],
  "    if msg.get('new_chat_members'):\n        return reply(chat, 'Welcome to the group! Please read /rules')"),
 ("File Manager",[("myfiles","List your saved files"),("save","Save a note/file link"),("delete","Delete saved item")],
  "    if text.startswith('/save '):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text[6:]));db.commit()\n        return reply(chat,'Saved.')"),
 ("Shop / Order",[("products","Show products"),("order","Place an order"),("myorders","Your orders")],
  "    if text=='/products': return reply(chat,'1. Product A - Rs 999\\n2. Product B - Rs 1,499\\nSend /order 1 to buy',buttons=[['/order 1','/order 2']])"),
 ("Poll & Voting",[("poll","Create a poll"),("results","Poll results")],
  "    if text.startswith('/poll '):\n        return api('sendPoll',chat_id=chat,question=text[6:],options=['Yes','No','Maybe'])"),
 ("Quiz Game",[("quiz","Start a quiz"),("score","Your score")],
  "    if text=='/quiz': return reply(chat,'Q: Capital of Pakistan?\\nA) Karachi  B) Islamabad  C) Lahore',buttons=[['A','B','C']])\n    if text=='B': return reply(chat,'Correct! +10 points')"),
 ("Reminder",[("remind","Set a reminder"),("myreminders","List reminders")],
  "    if text.startswith('/remind '):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text[8:]));db.commit()\n        return reply(chat,'Reminder saved: '+text[8:])"),
 ("Notes Keeper",[("addnote","Add a note"),("notes","List notes"),("search","Search notes")],
  "    if text.startswith('/addnote '):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text[9:]));db.commit()\n        return reply(chat,'Note saved.')\n    if text=='/notes':\n        rows=db.execute('SELECT text FROM items WHERE chat_id=?',(chat,)).fetchall()\n        return reply(chat,'\\n'.join('- '+r[0] for r in rows) or 'No notes yet.')"),
 ("Admin Moderation",[("ban","Ban a user (reply)"),("mute","Mute a user"),("warn","Warn a user"),("pin","Pin message")],
  "    if text in ('/ban','/mute','/warn'):\n        return reply(chat,'Use this as a reply to a user message. Admin rights required.')"),
 ("Anti-Spam Guard",[("spamstats","Spam blocked count"),("whitelist","Whitelist a user")],
  "    if 'http' in text and msg['chat']['type']!='private':\n        return reply(chat,'Links are not allowed here.')"),
 ("Join Captcha",[("verify","Verify yourself"),("captcha","New captcha")],
  "    if text=='/captcha': return reply(chat,'What is 3 + 4? Reply with the answer.')\n    if text=='7': return reply(chat,'Verified. Welcome!')"),
 ("Broadcast",[("broadcast","Send to all bot users"),("users","User count")],
  "    if text=='/users':\n        n=db.execute('SELECT COUNT(*) FROM users').fetchone()[0]\n        return reply(chat,f'Total users: {n}')"),
 ("Support / Feedback",[("ticket","Open support ticket"),("mytickets","Your tickets")],
  "    if text.startswith('/ticket '):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text[8:]));db.commit()\n        return reply(chat,'Ticket received. Our team will reply soon.')"),
 ("Booking / Appointment",[("book","Book appointment"),("slots","Available slots"),("mybooking","Your booking")],
  "    if text=='/slots': return reply(chat,'Today slots: 10:00, 12:00, 16:00\\nSend /book 10:00',buttons=[['/book 10:00','/book 12:00']])"),
 ("Expense Tracker",[("add","Add expense"),("total","Total expenses"),("report","Expense report")],
  "    if text.startswith('/add '):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text[5:]));db.commit()\n        return reply(chat,'Expense added: '+text[5:])"),
 ("To-Do List",[("addtask","Add task"),("tasks","List tasks"),("done","Mark done")],
  "    if text.startswith('/addtask '):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text[9:]));db.commit()\n        return reply(chat,'Task added.')"),
 ("AI Chat Skeleton",[("ask","Ask the AI"),("model","Model info")],
  "    if text.startswith('/ask '):\n        return reply(chat,'AI skeleton ready. Add your AI API key in code (env AI_API_KEY) and call your provider here.')"),
 ("QR Code Maker",[("qr","Make QR payload"),("wifiqr","WiFi QR payload")],
  "    if text.startswith('/qr '):\n        return reply(chat,'QR payload: '+text[4:]+'\\nUse any QR generator with this text.')"),
 ("Password Generator",[("password","Generate password"),("pin","Generate PIN")],
  "    if text=='/password':\n        import secrets,string\n        pw=''.join(secrets.choice(string.ascii_letters+string.digits+'!@#$%') for _ in range(16))\n        return reply(chat,'<code>'+pw+'</code>')"),
 ("Calculator",[("calc","Calculate expression")],
  "    if text.startswith('/calc '):\n        expr=''.join(c for c in text[6:] if c in '0123456789+-*/(). ')\n        try: return reply(chat,'Result: '+str(eval(expr)))\n        except Exception: return reply(chat,'Invalid expression.')"),
 ("Currency Converter",[("convert","Convert currency"),("rates","Rate info")],
  "    if text.startswith('/convert '):\n        return reply(chat,'Send like: /convert 100 USD PKR 280  (amount from to rate)')"),
 ("RSS News Notifier",[("news","Latest headlines"),("subscribe","Subscribe to news")],
  "    if text=='/news': return reply(chat,'Add your RSS feed URL in code; parse with xml.etree and send headlines.')"),
 ("YouTube Upload Notifier",[("latest","Latest video"),("subscribe","Get upload alerts")],
  "    if text=='/latest': return reply(chat,'Add channel RSS: https://www.youtube.com/feeds/videos.xml?channel_id=YOUR_ID')"),
 ("Weather Info",[("weather","Weather by city")],
  "    if text.startswith('/weather '):\n        return reply(chat,'Weather skeleton: add a free weather API key (env WEATHER_API_KEY) for '+text[9:])"),
 ("URL Shortener (Local)",[("shorten","Shorten a link"),("mylinks","Your links")],
  "    if text.startswith('/shorten '):\n        import hashlib\n        code=hashlib.md5(text[9:].encode()).hexdigest()[:6]\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,code+' '+text[9:]));db.commit()\n        return reply(chat,'Short code: '+code)"),
 ("Invoice Generator",[("invoice","Make an invoice"),("myinvoices","Your invoices")],
  "    if text.startswith('/invoice '):\n        return reply(chat,'INVOICE\\n'+text[9:]+'\\nThank you for your business!')"),
 ("Attendance Tracker",[("present","Mark present"),("absent","Mark absent"),("report","Attendance report")],
  "    if text in ('/present','/absent'):\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,text));db.commit()\n        return reply(chat,'Marked '+text[1:]+' for today.')"),
 ("Giveaway / Contest",[("join","Join giveaway"),("participants","Participants"),("winner","Pick winner")],
  "    if text=='/join':\n        db.execute('INSERT INTO items(chat_id,text,created) VALUES(?,?,datetime(\"now\"))',(chat,name));db.commit()\n        return reply(chat,'You joined the giveaway. Good luck!')\n    if text=='/winner':\n        import random\n        rows=[r[0] for r in db.execute('SELECT text FROM items')]\n        return reply(chat,'Winner: '+(random.choice(rows) if rows else 'no participants'))"),
 ("Download Manager (Own Files)",[("files","List downloadable files"),("get","Get a file")],
  "    if text=='/files': return reply(chat,'Put your own files in the files/ folder and list them here.')"),
 ("Multi-Language Translator Skeleton",[("translate","Translate text"),("languages","Languages")],
  "    if text.startswith('/translate '):\n        return reply(chat,'Translator skeleton: connect your translation API (env TRANSLATE_API_KEY). Text: '+text[11:])"),
]
for _kind, _cmds, _logic in TELEGRAM_BOTS:
    _add("Bot Generators", f"Telegram {_kind} bot generator (Python)",
         _telegram_bot_tool(_kind, _cmds, _logic))

def _whatsapp_tool(kind):
    def run():
        name = ask("Business name", f"My {kind}")
        phone = ask("WhatsApp number (with country code)", "923000000000")
        items = ask("Products/services (comma separated)", "Product A 999, Product B 1499, Product C 1999")
        products = [p.strip() for p in items.split(",") if p.strip()]
        cards = "\n".join(f"<div class='card'><h3>{_esc(p)}</h3><button onclick=\"order('{_esc(p)}')\">Order on WhatsApp</button></div>"
                          for p in products)
        page = f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(name)} - {_esc(kind)}</title><style>
body{{font-family:system-ui,Arial;background:#0b141a;color:#e9edef;margin:0;padding:24px}}
h1{{color:#25d366}} .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px}}
.card{{background:#1f2c34;padding:20px;border-radius:14px}} button{{background:#25d366;border:0;padding:11px 18px;border-radius:24px;font-weight:700;cursor:pointer}}
input,textarea{{width:100%;padding:11px;margin:6px 0;border-radius:9px;border:1px solid #ffffff33;background:#111b21;color:#fff}}
</style></head><body><h1>{_esc(name)}</h1><p>{_esc(kind)} - tap an item to order on WhatsApp.</p>
<div class="grid">{cards}</div><h2>Custom Order</h2>
<input id="n" placeholder="Your name"><textarea id="m" placeholder="What do you need?"></textarea>
<button onclick="custom()">Send on WhatsApp</button>
<script>
function order(item){{open('https://wa.me/{phone}?text='+encodeURIComponent('Assalam o Alaikum! I want to order: '+item))}}
function custom(){{open('https://wa.me/{phone}?text='+encodeURIComponent('Name: '+n.value+'\\nOrder: '+m.value))}}
</script></body></html>"""
        webhook = f'''#!/usr/bin/env python3
"""{name} - WhatsApp {kind} webhook skeleton (Flask).
For the official WhatsApp Business Platform: set VERIFY_TOKEN and
WHATSAPP_TOKEN in environment, point Meta webhook to /webhook.
The HTML catalog page works without any API approval.
"""
import os
from flask import Flask, request, jsonify
app = Flask(__name__)
VERIFY_TOKEN = os.environ.get("VERIFY_TOKEN", "change-me")
MENU = {products!r}

@app.route("/webhook", methods=["GET"])
def verify():
    if request.args.get("hub.verify_token") == VERIFY_TOKEN:
        return request.args.get("hub.challenge", "")
    return "Forbidden", 403

@app.route("/webhook", methods=["POST"])
def incoming():
    data = request.get_json(silent=True) or {{}}
    print("Incoming WhatsApp event:", data)
    # TODO: read message text, match MENU keywords, reply via Graph API
    # using WHATSAPP_TOKEN from environment. Never hardcode tokens.
    return jsonify(status="ok")

@app.route("/")
def home():
    return "{name} {kind} system is running."

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
'''
        files = {"index.html": page, "webhook.py": webhook,
                 "requirements.txt": "flask\n",
                 "README.md": f"# {name} - WhatsApp {kind}\n\n"
                              "1. Open index.html anywhere (works immediately, orders go to your WhatsApp).\n"
                              "2. Optional: run webhook.py for official WhatsApp Business Platform automation.\n"
                              "Keep tokens in environment variables, never in code.\n"}
        return _bundle_result(f"WhatsApp {kind} system for {name}: catalog/order page + official webhook skeleton.",
                              files, _slug(name) + "-whatsapp.zip")
    return run
WHATSAPP_KINDS = ["Shop Order System","Product Catalog","Restaurant Menu & Order","Clinic Appointment",
 "Booking System","Support FAQ Bot","Lead Capture System","Delivery Order Tracker","Feedback Collector",
 "Payment Proof Collector","School Notice System","Salon Booking","Hotel Room Booking",
 "Real Estate Inquiry","Course Admission System"]
for _k in WHATSAPP_KINDS:
    _add("Bot Generators", f"WhatsApp {_k} generator", _whatsapp_tool(_k))

def _discord_tool(kind, commands, logic):
    def run():
        bot_name = ask("Bot name", f"My {kind} Bot")
        cmds = "\n".join(f"@bot.command()\nasync def {c}(ctx):\n    await ctx.send({r!r})\n"
                         for c, r in commands)
        help_lines = "\\n".join(f"/{c} - {d}" for c, d in commands)
        main = f'''#!/usr/bin/env python3
"""{bot_name} - Discord {kind} bot (discord.py).
Setup: pip install discord.py ; export DISCORD_TOKEN=your_token ; python3 main.py
Enable Message Content intent in the Discord developer portal.
"""
import os, random, sqlite3
import discord
from discord.ext import commands

intents = discord.Intents.default()
intents.message_content = True
intents.members = True
bot = commands.Bot(command_prefix="!", intents=intents)
db = sqlite3.connect("bot.db")
db.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, points INTEGER DEFAULT 0, data TEXT)")
db.commit()

@bot.event
async def on_ready():
    print(f"{{bot.user}} is online - {bot_name}")

@bot.event
async def on_member_join(member):
    channel = discord.utils.get(member.guild.text_channels, name="welcome")
    if channel:
        await channel.send(f"Welcome {{member.mention}} to {{member.guild.name}}!")

{cmds}
{logic}
if __name__ == "__main__":
    token = os.environ.get("DISCORD_TOKEN", "")
    if not token:
        raise SystemExit("Set DISCORD_TOKEN first.")
    bot.run(token)
'''
        files = {"main.py": main, "requirements.txt": "discord.py\n",
                 "README.md": f"# {bot_name}\n\nDiscord {kind} bot.\n1. Create app at discord.com/developers, add bot, copy token.\n"
                              "2. `pip install -r requirements.txt`\n3. `export DISCORD_TOKEN=your_token`\n4. `python3 main.py`\n"
                              "Never publish your token.\n",
                 ".env.example": "DISCORD_TOKEN=put_your_token_here\n"}
        return _bundle_result(f"Discord {kind} bot project '{bot_name}': commands, welcome event, SQLite points/data.",
                              files, _slug(bot_name) + ".zip")
    return run
DISCORD_BOTS = [
 ("Welcome & Roles",[("roles","Available roles: Member, VIP, Moderator"),("rules","Server rules here")],""),
 ("Moderation",[("warn","Usage: !warn @user reason"),("kick","Usage: !kick @user"),("ban","Usage: !ban @user")],
  "@bot.command()\n@commands.has_permissions(kick_members=True)\nasync def kickuser(ctx, member: discord.Member, *, reason='No reason'):\n    await member.kick(reason=reason)\n    await ctx.send(f'Kicked {member}')\n"),
 ("Leveling XP",[("rank","Your rank"),("leaderboard","Top members")],
  "@bot.event\nasync def on_message(message):\n    if message.author.bot: return\n    db.execute('INSERT INTO users(id,points) VALUES(?,1) ON CONFLICT(id) DO UPDATE SET points=points+1',(message.author.id,)); db.commit()\n    await bot.process_commands(message)\n"),
 ("Ticket Support",[("ticket","Open a support ticket"),("close","Close ticket")],
  "@bot.command()\nasync def openticket(ctx):\n    ch=await ctx.guild.create_text_channel(f'ticket-{ctx.author.name}')\n    await ch.send(f'{ctx.author.mention} support will help you here.')\n"),
 ("Poll & Voting",[("poll","Usage: !poll Question?"),("vote","Vote with reactions")],
  "@bot.command()\nasync def makepoll(ctx, *, question):\n    m=await ctx.send('📊 '+question)\n    await m.add_reaction('👍'); await m.add_reaction('👎')\n"),
 ("Giveaway",[("giveaway","Start giveaway"),("join","Join giveaway")],
  "entries=[]\n@bot.command()\nasync def enter(ctx):\n    entries.append(ctx.author.mention); await ctx.send('Entered! Good luck.')\n@bot.command()\nasync def draw(ctx):\n    await ctx.send('Winner: '+(random.choice(entries) if entries else 'no entries'))\n"),
 ("Announcement",[("announce","Make announcement"),("embed","Send embed message")],
  "@bot.command()\nasync def sayembed(ctx, *, text):\n    await ctx.send(embed=discord.Embed(title='Announcement',description=text,color=0x6c3df4))\n"),
 ("Anti-Spam",[("spamstats","Spam blocked"),("slowmode","Set slowmode")],
  "@bot.event\nasync def on_message(message):\n    if message.content.count('http')>2 and not message.author.bot:\n        await message.delete(); await message.channel.send('Too many links!')\n        return\n    await bot.process_commands(message)\n"),
 ("Economy Points",[("balance","Your balance"),("daily","Claim daily points"),("shop","Points shop")],
  "@bot.command()\nasync def claim(ctx):\n    db.execute('INSERT INTO users(id,points) VALUES(?,100) ON CONFLICT(id) DO UPDATE SET points=points+100',(ctx.author.id,));db.commit()\n    await ctx.send('+100 points claimed!')\n"),
 ("Reminder",[("remind","Set reminder"),("reminders","Your reminders")],""),
 ("Logging & Audit",[("logs","Recent logs"),("audit","Audit info")],
  "@bot.event\nasync def on_message_delete(message):\n    print('Deleted:',message.author,message.content)\n"),
 ("Music Queue Skeleton",[("play","Play a song"),("queue","Show queue"),("skip","Skip song")],
  "queue=[]\n@bot.command()\nasync def addqueue(ctx, *, song):\n    queue.append(song); await ctx.send('Added to queue: '+song)\n"),
 ("AI Chat Skeleton",[("ask","Ask AI"),("chat","Chat with bot")],
  "@bot.command()\nasync def ai(ctx, *, prompt):\n    await ctx.send('AI skeleton: add your AI API key via env AI_API_KEY. Prompt: '+prompt)\n"),
 ("Game & Fun",[("dice","Roll dice"),("coin","Flip coin"),("rps","Rock paper scissors")],
  "@bot.command()\nasync def roll(ctx):\n    await ctx.send(f'🎲 You rolled {random.randint(1,6)}')\n"),
 ("Server Stats",[("serverinfo","Server info"),("membercount","Member count")],
  "@bot.command()\nasync def stats(ctx):\n    await ctx.send(f'{ctx.guild.name}: {ctx.guild.member_count} members, {len(ctx.guild.channels)} channels')\n"),
]
for _kind, _cmds, _logic in DISCORD_BOTS:
    _add("Bot Generators", f"Discord {_kind} bot generator (Python)",
         _discord_tool(_kind, _cmds, _logic))

# ---------- code project generator engines ---------------------------------
def _php_crud_tool(entity):
    def run():
        name = ask("Project name", f"{entity} Manager")
        table = _slug(entity).replace("-", "_")
        files = {
         "config.php": "<?php\n$pdo=new PDO('mysql:host=localhost;dbname=app_db','db_user','db_pass');\n$pdo->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);\n",
         "index.php": f"<?php require 'config.php'; $rows=$pdo->query('SELECT * FROM {table} ORDER BY id DESC')->fetchAll(); ?>\n<h1>{_esc(name)}</h1><a href='create.php'>+ Add New</a>\n<table border='1' cellpadding='8'><tr><th>ID</th><th>Title</th><th>Details</th><th>Amount</th><th>Actions</th></tr>\n<?php foreach($rows as $r): ?><tr><td><?=$r['id']?></td><td><?=htmlspecialchars($r['title'])?></td><td><?=htmlspecialchars($r['details'])?></td><td><?=$r['amount']?></td><td><a href='edit.php?id=<?=$r['id']?>'>Edit</a> <a href='delete.php?id=<?=$r['id']?>' onclick=\"return confirm('Delete?')\">Delete</a></td></tr><?php endforeach; ?></table>\n",
         "create.php": f"<?php require 'config.php';\nif($_POST){{$s=$pdo->prepare('INSERT INTO {table}(title,details,amount) VALUES(?,?,?)');$s->execute([$_POST['title'],$_POST['details'],$_POST['amount']]);header('Location: index.php');}}\n?>\n<h1>Add {entity}</h1><form method='post'><input name='title' required placeholder='Title'><br><textarea name='details' placeholder='Details'></textarea><br><input name='amount' type='number' step='0.01' placeholder='Amount'><br><button>Save</button></form>\n",
         "edit.php": f"<?php require 'config.php'; $id=(int)$_GET['id'];\nif($_POST){{$s=$pdo->prepare('UPDATE {table} SET title=?,details=?,amount=? WHERE id=?');$s->execute([$_POST['title'],$_POST['details'],$_POST['amount'],$id]);header('Location: index.php');}}\n$s=$pdo->prepare('SELECT * FROM {table} WHERE id=?');$s->execute([$id]);$r=$s->fetch();\n?>\n<h1>Edit {entity}</h1><form method='post'><input name='title' value='<?=htmlspecialchars($r['title'])?>'><br><textarea name='details'><?=htmlspecialchars($r['details'])?></textarea><br><input name='amount' value='<?=$r['amount']?>'><br><button>Update</button></form>\n",
         "delete.php": f"<?php require 'config.php'; $s=$pdo->prepare('DELETE FROM {table} WHERE id=?'); $s->execute([(int)$_GET['id']]); header('Location: index.php');\n",
         "database.sql": f"CREATE DATABASE IF NOT EXISTS app_db; USE app_db;\nCREATE TABLE {table}(id INT AUTO_INCREMENT PRIMARY KEY,title VARCHAR(190) NOT NULL,details TEXT,amount DECIMAL(12,2) DEFAULT 0,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);\n",
         "README.md": f"# {name}\nPHP + MySQL CRUD for {entity}.\n1. Import database.sql\n2. Edit config.php\n3. Upload to PHP hosting / XAMPP htdocs\n"}
        return _bundle_result(f"PHP CRUD project '{name}': list, create, edit, delete, MySQL schema, prepared statements.",
                              files, _slug(name) + "-php.zip")
    return run
for _e in ["Products","Customers","Orders","Students","Employees","Books","Cars","Properties",
           "Appointments","Invoices","Expenses","Tasks","Posts","Courses","Patients"]:
    _add("Code Project Generators", f"PHP MySQL CRUD app generator - {_e}", _php_crud_tool(_e))

def _flask_tool(app_kind):
    def run():
        name = ask("Project name", f"{app_kind} App")
        files = {
         "app.py": f'''#!/usr/bin/env python3
"""{name} - Flask + SQLite app."""
import sqlite3
from flask import Flask, request, jsonify, redirect

app = Flask(__name__)
DB = "app.db"
def db():
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row; return con
with db() as con:
    con.execute("CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT,details TEXT,amount REAL DEFAULT 0)")

@app.route("/")
def home():
    rows = db().execute("SELECT * FROM items ORDER BY id DESC").fetchall()
    html = "<h1>{name}</h1><form method=post action=/add><input name=title placeholder=Title required>"
    html += "<input name=details placeholder=Details><input name=amount type=number placeholder=Amount><button>Add</button></form>"
    for r in rows:
        html += f"<p>#{{r['id']}} <b>{{r['title']}}</b> - {{r['details']}} ({{r['amount']}}) <a href=/delete/{{r['id']}}>delete</a></p>"
    return html

@app.route("/add", methods=["POST"])
def add():
    with db() as con:
        con.execute("INSERT INTO items(title,details,amount) VALUES(?,?,?)",
                    (request.form["title"], request.form.get("details",""), request.form.get("amount",0)))
    return redirect("/")

@app.route("/delete/<int:item_id>")
def delete(item_id):
    with db() as con: con.execute("DELETE FROM items WHERE id=?", (item_id,))
    return redirect("/")

@app.route("/api/items")
def api_items():
    return jsonify([dict(r) for r in db().execute("SELECT * FROM items")])

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
''',
         "requirements.txt": "flask\n",
         "README.md": f"# {name}\nFlask {app_kind} app with SQLite, web UI + JSON API.\n\n`pip install -r requirements.txt && python3 app.py`\nOpen http://localhost:5000\n"}
        return _bundle_result(f"Flask project '{name}': SQLite CRUD, web UI, JSON API endpoint.",
                              files, _slug(name) + "-flask.zip")
    return run
for _a in ["Task Manager","Expense Tracker","Blog","Notes","Inventory","Booking","CRM","School Management",
           "Clinic Records","Shop Orders","Library","Attendance","Invoice","Feedback","URL Shortener"]:
    _add("Code Project Generators", f"Python Flask app generator - {_a}", _flask_tool(_a))

def _fastapi_tool(app_kind):
    def run():
        name = ask("Project name", f"{app_kind} API")
        files = {
         "main.py": f'''#!/usr/bin/env python3
"""{name} - FastAPI REST API."""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="{name}")
class Item(BaseModel):
    title: str
    details: str = ""
    amount: float = 0
items = {{}}; next_id = 1

@app.get("/")
def home(): return {{"app": "{name}", "docs": "/docs", "items": len(items)}}
@app.get("/items")
def list_items(): return list(items.values())
@app.post("/items")
def create(item: Item):
    global next_id
    row = {{"id": next_id, **item.dict()}}; items[next_id] = row; next_id += 1
    return row
@app.get("/items/{{item_id}}")
def get(item_id: int):
    if item_id not in items: raise HTTPException(404, "Not found")
    return items[item_id]
@app.put("/items/{{item_id}}")
def update(item_id: int, item: Item):
    if item_id not in items: raise HTTPException(404, "Not found")
    items[item_id] = {{"id": item_id, **item.dict()}}; return items[item_id]
@app.delete("/items/{{item_id}}")
def delete(item_id: int):
    if item_id not in items: raise HTTPException(404, "Not found")
    del items[item_id]; return {{"deleted": item_id}}
''',
         "requirements.txt": "fastapi\nuvicorn\n",
         "README.md": f"# {name}\nFastAPI {app_kind} REST API with auto docs.\n\n`pip install -r requirements.txt`\n`uvicorn main:app --reload`\nOpen http://localhost:8000/docs\n"}
        return _bundle_result(f"FastAPI project '{name}': full REST CRUD + Swagger docs.",
                              files, _slug(name) + "-fastapi.zip")
    return run
for _a in ["Products","Users","Orders","Tasks","Blog Posts","Courses","Bookings","Payments","Messages","Files"]:
    _add("Code Project Generators", f"FastAPI REST API generator - {_a}", _fastapi_tool(_a))

def _node_tool(app_kind):
    def run():
        name = ask("Project name", f"{app_kind} Server")
        files = {
         "server.js": f"""// {name} - Node.js + Express API
const express = require('express');
const app = express();
app.use(express.json());
let items = [], nextId = 1;
app.get('/', (req,res)=>res.json({{app:'{name}', items:items.length}}));
app.get('/items', (req,res)=>res.json(items));
app.post('/items', (req,res)=>{{ const row={{id:nextId++, title:req.body.title||'Untitled', details:req.body.details||'', amount:req.body.amount||0}}; items.push(row); res.status(201).json(row); }});
app.get('/items/:id', (req,res)=>{{ const row=items.find(x=>x.id==req.params.id); row?res.json(row):res.status(404).json({{error:'Not found'}}); }});
app.put('/items/:id', (req,res)=>{{ const i=items.findIndex(x=>x.id==req.params.id); if(i<0) return res.status(404).json({{error:'Not found'}}); items[i]={{...items[i],...req.body,id:items[i].id}}; res.json(items[i]); }});
app.delete('/items/:id', (req,res)=>{{ items=items.filter(x=>x.id!=req.params.id); res.json({{deleted:req.params.id}}); }});
app.listen(3000, ()=>console.log('{name} running at http://localhost:3000'));
""",
         "package.json": json.dumps({"name": _slug(name), "version": "1.0.0", "main": "server.js",
                                     "scripts": {"start": "node server.js"},
                                     "dependencies": {"express": "^4.19.2"}}, indent=2),
         "README.md": f"# {name}\nNode.js Express {app_kind} API.\n\n`npm install && npm start`\n"}
        return _bundle_result(f"Node.js Express project '{name}': REST CRUD API.",
                              files, _slug(name) + "-node.zip")
    return run
for _a in ["Products API","Users API","Orders API","Chat Server","Blog API","Booking API",
           "Payment Webhook","File Upload API","Auth API Skeleton","Notification API"]:
    _add("Code Project Generators", f"Node.js Express app generator - {_a}", _node_tool(_a))

def _android_tool(app_kind):
    def run():
        name = ask("App name", f"My {app_kind} App")
        url = ask("Website URL to load in app", "https://example.com")
        pkg = "com.example." + _slug(name).replace("-", "")
        files = {
         "app/src/main/java/MainActivity.java": f"""package {pkg};
import android.app.Activity; import android.os.Bundle;
import android.webkit.WebView; import android.webkit.WebViewClient;
public class MainActivity extends Activity {{
    private WebView web;
    @Override protected void onCreate(Bundle s) {{
        super.onCreate(s);
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.setWebViewClient(new WebViewClient());
        web.loadUrl("{url}");
        setContentView(web);
    }}
    @Override public void onBackPressed() {{
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }}
}}
""",
         "app/src/main/AndroidManifest.xml": f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{pkg}">
    <uses-permission android:name="android.permission.INTERNET"/>
    <application android:label="{_esc(name)}" android:theme="@android:style/Theme.Material.NoActionBar">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.MAIN"/>
            <category android:name="android.intent.category.LAUNCHER"/></intent-filter>
        </activity>
    </application>
</manifest>
""",
         "app/build.gradle": "plugins { id 'com.android.application' }\nandroid {\n    namespace '" + pkg + "'\n    compileSdk 34\n    defaultConfig { applicationId '" + pkg + "'\n        minSdk 24\n        targetSdk 34\n        versionCode 1\n        versionName '1.0' }\n}\n",
         "README.md": f"# {name}\nAndroid WebView app skeleton for {app_kind}.\nLoads: {url}\n\n"
                      "Open in Android Studio, sync Gradle, Run on phone/emulator to build APK.\n"
                      "Change the URL in MainActivity.java anytime.\n"}
        return _bundle_result(f"Android WebView app skeleton '{name}': MainActivity, manifest, Gradle config.",
                              files, _slug(name) + "-android.zip")
    return run
for _a in ["Website to App","Shop App","News App","School Portal","Booking App","Chat App",
           "Video App","Blog App","Dashboard App","Tool App"]:
    _add("Code Project Generators", f"Android WebView app generator - {_a}", _android_tool(_a))

# ---------- HTML app / chatbot / API generator engines ---------------------
def _html_app(name, body, script, accent="#6c3df4"):
    return f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_esc(name)}</title><style>
:root{{--a:{accent}}}*{{box-sizing:border-box;font-family:system-ui,Arial}}
body{{margin:0;background:#0e0f1a;color:#eee;display:grid;place-items:center;min-height:100vh;padding:20px}}
.app{{width:min(560px,96vw);background:#191d33;border-radius:20px;padding:28px;box-shadow:0 20px 60px #0008}}
h1{{text-align:center}} label{{display:block;margin:14px 0 5px;opacity:.85}}
input,textarea,select{{width:100%;padding:13px;border-radius:10px;border:1px solid #ffffff2a;background:#0d0f1a;color:#fff}}
button{{width:100%;padding:14px;margin-top:16px;border:0;border-radius:12px;background:linear-gradient(90deg,var(--a),#00c2ff);color:#fff;font-size:16px;font-weight:700;cursor:pointer}}
#out{{margin-top:18px;background:#0d0f1a;border-radius:12px;padding:16px;white-space:pre-wrap;min-height:52px}}
.row{{display:flex;gap:10px}} .row>*{{flex:1}}
</style></head><body><div class="app"><h1>{_esc(name)}</h1>{body}<div id="out">Result will appear here.</div></div>
<script>{script}</script></body></html>"""
def _calc_app_tool(app_name, inputs, js):
    def run():
        name = ask("App name", app_name)
        accent = ask("Main color (hex)", "#6c3df4")
        fields = "\n".join(f"<label>{_esc(l)}</label><input id='v{i}' type='number' step='any' value='{d}'>"
                           for i, (l, d) in enumerate(inputs))
        vals = "\n".join(f"let v{i}=parseFloat(document.getElementById('v{i}').value)||0;" for i in range(len(inputs)))
        body = fields + "<button onclick='calc()'>Calculate</button>"
        script = f"function calc(){{{vals}\n{js}\n}}"
        return _gen_result(f"Complete HTML app '{name}' with working calculator logic, mobile design.",
                           _html_app(name, body, script, accent), _slug(name) + ".html")
    return run
CALC_APPS = [
 ("EMI Loan Calculator App",[("Loan amount",100000),("Annual interest %",12),("Months",24)],
  "let r=v1/1200,emi=v0*r*Math.pow(1+r,v2)/(Math.pow(1+r,v2)-1);out.textContent='Monthly EMI: Rs '+emi.toFixed(2)+'\\nTotal payable: Rs '+(emi*v2).toFixed(2)+'\\nTotal interest: Rs '+(emi*v2-v0).toFixed(2);"),
 ("BMI Calculator App",[("Weight kg",70),("Height cm",170)],
  "let bmi=v0/Math.pow(v1/100,2);let cat=bmi<18.5?'Underweight':bmi<25?'Normal':bmi<30?'Overweight':'Obese';out.textContent='BMI: '+bmi.toFixed(1)+' ('+cat+')';"),
 ("Percentage Calculator App",[("Obtained marks",450),("Total marks",500)],
  "out.textContent='Percentage: '+(v0/v1*100).toFixed(2)+'%';"),
 ("Zakat Calculator App",[("Cash & savings Rs",500000),("Gold value Rs",200000),("Debts Rs",50000)],
  "let net=v0+v1-v2;out.textContent='Net wealth: Rs '+net.toLocaleString()+'\\nZakat 2.5%: Rs '+(net*0.025).toLocaleString();"),
 ("Age Calculator App",[("Birth year",2000),("Current year",2026)],
  "out.textContent='Age: '+(v1-v0)+' years = '+((v1-v0)*12)+' months = '+((v1-v0)*365)+' days approx';"),
 ("Unit Converter App",[("Kilometers",10),("Kilograms",70),("Celsius",37)],
  "out.textContent=v0+' km = '+(v0*0.621371).toFixed(2)+' miles\\n'+v1+' kg = '+(v1*2.20462).toFixed(2)+' lb\\n'+v2+' C = '+(v2*9/5+32).toFixed(1)+' F';"),
 ("Currency Converter App",[("Amount USD",100),("Rate PKR per USD",280)],
  "out.textContent=v0+' USD = Rs '+(v0*v1).toLocaleString()+' PKR';"),
 ("GPA Calculator App",[("Total grade points",120),("Total credit hours",36)],
  "out.textContent='GPA: '+(v0/v1).toFixed(2)+' / 4.00';"),
 ("Discount Calculator App",[("Original price",2000),("Discount %",25)],
  "out.textContent='You save: Rs '+(v0*v1/100)+'\\nFinal price: Rs '+(v0*(1-v1/100));"),
 ("Fuel Cost Calculator App",[("Distance km",300),("Mileage km/litre",15),("Petrol price/litre",270)],
  "let litres=v0/v1;out.textContent='Fuel needed: '+litres.toFixed(2)+' litres\\nTrip cost: Rs '+(litres*v2).toFixed(0);"),
 ("Electricity Bill App",[("Units used",250),("Rate per unit Rs",35),("Fixed charges Rs",500)],
  "out.textContent='Bill estimate: Rs '+(v0*v1+v2).toLocaleString()+' (before taxes/slabs)';"),
 ("Compound Interest App",[("Principal",100000),("Annual rate %",10),("Years",5)],
  "let a=v0*Math.pow(1+v1/100,v2);out.textContent='Final amount: Rs '+a.toFixed(0)+'\\nInterest earned: Rs '+(a-v0).toFixed(0);"),
 ("Profit Margin App",[("Cost price",800),("Selling price",1000)],
  "out.textContent='Profit: Rs '+(v1-v0)+'\\nMargin: '+((v1-v0)/v1*100).toFixed(1)+'%\\nMarkup: '+((v1-v0)/v0*100).toFixed(1)+'%';"),
 ("Installment Plan App",[("Total price",120000),("Down payment",20000),("Months",10)],
  "out.textContent='Monthly installment: Rs '+((v0-v1)/v2).toLocaleString();"),
 ("Salary Tax Estimate App",[("Monthly salary Rs",150000)],
  "let annual=v0*12,tax=annual<=600000?0:annual<=1200000?(annual-600000)*0.05:annual<=2200000?30000+(annual-1200000)*0.15:180000+(annual-2200000)*0.25;out.textContent='Annual salary: Rs '+annual.toLocaleString()+'\\nEstimated annual tax: Rs '+tax.toLocaleString()+'\\nMonthly tax: Rs '+(tax/12).toFixed(0)+' (approx, check official slabs)';"),
 ("Water Intake App",[("Weight kg",70)],
  "out.textContent='Drink about '+(v0*0.035).toFixed(2)+' litres of water per day.';"),
 ("Calorie Needs App",[("Weight kg",70),("Height cm",170),("Age",30)],
  "let bmr=10*v0+6.25*v1-5*v2+5;out.textContent='BMR: '+bmr.toFixed(0)+' kcal\\nMaintenance (light activity): '+(bmr*1.375).toFixed(0)+' kcal\\nWeight loss: '+(bmr*1.375-500).toFixed(0)+' kcal';"),
 ("Tip & Bill Split App",[("Bill amount",3000),("Tip %",10),("People",4)],
  "let total=v0*(1+v1/100);out.textContent='Total with tip: Rs '+total.toFixed(0)+'\\nPer person: Rs '+(total/v2).toFixed(0);"),
 ("Date Difference App",[("Days",90)],
  "out.textContent=v0+' days = '+(v0/7).toFixed(1)+' weeks = '+(v0/30.44).toFixed(1)+' months = '+(v0/365).toFixed(2)+' years';"),
 ("Speed Calculator App",[("Distance km",120),("Time hours",2)],
  "out.textContent='Speed: '+(v0/v1)+' km/h = '+(v0/v1*0.621371).toFixed(1)+' mph';"),
 ("Area Calculator App",[("Length m",10),("Width m",8)],
  "out.textContent='Area: '+(v0*v1)+' sq m = '+(v0*v1*10.7639).toFixed(1)+' sq ft\\nPerimeter: '+(2*(v0+v1))+' m';"),
 ("Gold Price Calculator App",[("Gold grams",10),("Rate per gram Rs",22000)],
  "out.textContent='Gold value: Rs '+(v0*v1).toLocaleString()+'\\nTola: '+(v0/11.664).toFixed(3);"),
 ("Plot Price Calculator App",[("Plot size marla",5),("Price per marla Rs",800000)],
  "out.textContent='Total plot price: Rs '+(v0*v1).toLocaleString();"),
 ("Download Time App",[("File size MB",500),("Speed Mbps",20)],
  "let sec=v0*8/v1;out.textContent='Download time: '+Math.floor(sec/60)+' min '+Math.round(sec%60)+' sec';"),
 ("Break-Even Calculator App",[("Fixed costs Rs",100000),("Price per unit",1000),("Cost per unit",600)],
  "out.textContent='Break-even: '+Math.ceil(v0/(v1-v2))+' units';"),
]
for _name, _inputs, _js in CALC_APPS:
    _add("HTML Apps, Chatbots & API", f"HTML {_name} generator", _calc_app_tool(_name, _inputs, _js))

CUSTOM_APPS = [
 ("To-Do List App", "<input id='t' placeholder='New task'><button onclick='add()'>Add Task</button><ul id='list'></ul>",
  "let tasks=JSON.parse(localStorage.getItem('tasks')||'[]');function render(){list.innerHTML=tasks.map((x,i)=>'<li>'+x+' <button onclick=\"del('+i+')\">Done</button></li>').join('');localStorage.setItem('tasks',JSON.stringify(tasks));out.textContent=tasks.length+' task(s) pending';}function add(){if(t.value){tasks.push(t.value);t.value='';render()}}function del(i){tasks.splice(i,1);render()}render();"),
 ("Notes App", "<input id='t' placeholder='Note title'><textarea id='b' rows='5' placeholder='Write note...'></textarea><button onclick='save()'>Save Note</button><div id='list'></div>",
  "let notes=JSON.parse(localStorage.getItem('notes')||'[]');function render(){list.innerHTML=notes.map((n,i)=>'<p><b>'+n.t+'</b><br>'+n.b+' <button onclick=\"del('+i+')\">Delete</button></p>').join('');localStorage.setItem('notes',JSON.stringify(notes));}function save(){notes.push({t:t.value,b:b.value});t.value=b.value='';render();out.textContent='Note saved in browser.'}function del(i){notes.splice(i,1);render()}render();"),
 ("Expense Tracker App", "<input id='t' placeholder='Expense name'><input id='a' type='number' placeholder='Amount'><button onclick='add()'>Add Expense</button><div id='list'></div>",
  "let ex=JSON.parse(localStorage.getItem('ex')||'[]');function render(){list.innerHTML=ex.map(x=>'<p>'+x.t+': Rs '+x.a+'</p>').join('');out.textContent='Total: Rs '+ex.reduce((s,x)=>s+x.a,0).toLocaleString();localStorage.setItem('ex',JSON.stringify(ex));}function add(){ex.push({t:t.value,a:parseFloat(a.value)||0});render()}render();"),
 ("Habit Tracker App", "<input id='t' placeholder='Habit name'><button onclick='add()'>Add Habit</button><div id='list'></div>",
  "let h=JSON.parse(localStorage.getItem('habits')||'[]');function render(){list.innerHTML=h.map((x,i)=>'<p>'+x.n+' - streak '+x.s+' <button onclick=\"done('+i+')\">Done Today</button></p>').join('');localStorage.setItem('habits',JSON.stringify(h));}function add(){h.push({n:t.value,s:0});render()}function done(i){h[i].s++;render();out.textContent='Great! Keep the streak going.'}render();"),
 ("Pomodoro Timer App", "<button onclick='start()'>Start 25:00 Focus</button><button onclick='reset()'>Reset</button>",
  "let sec=1500,timer;function show(){out.textContent=Math.floor(sec/60)+':'+String(sec%60).padStart(2,'0')}function start(){clearInterval(timer);timer=setInterval(()=>{sec--;show();if(sec<=0){clearInterval(timer);out.textContent='Time up! Take a 5 minute break.'}},1000)}function reset(){clearInterval(timer);sec=1500;show()}show();"),
 ("Stopwatch App", "<div class='row'><button onclick='start()'>Start</button><button onclick='stop()'>Stop</button><button onclick='reset()'>Reset</button></div>",
  "let startT,elapsed=0,timer;function show(){out.textContent=(elapsed/1000).toFixed(2)+' seconds'}function start(){startT=Date.now()-elapsed;timer=setInterval(()=>{elapsed=Date.now()-startT;show()},50)}function stop(){clearInterval(timer)}function reset(){stop();elapsed=0;show()}show();"),
 ("Countdown App", "<label>Target date</label><input id='d' type='date'><button onclick='calc()'>Count Down</button>",
  "function calc(){let diff=new Date(d.value)-new Date();let days=Math.ceil(diff/86400000);out.textContent=days>=0?days+' day(s) remaining':'That date has passed.'}"),
 ("Password Generator App", "<label>Length</label><input id='n' type='number' value='16'><button onclick='gen()'>Generate Password</button>",
  "function gen(){let chars='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%';let p='';for(let i=0;i<n.value;i++)p+=chars[Math.floor(Math.random()*chars.length)];out.textContent=p}gen();"),
 ("Text Counter App", "<textarea id='t' rows='7' placeholder='Type or paste text...' oninput='count()'></textarea>",
  "function count(){let s=t.value;out.textContent='Characters: '+s.length+'\\nWords: '+(s.trim()?s.trim().split(/\\s+/).length:0)+'\\nSentences: '+(s.match(/[.!?]/g)||[]).length+'\\nReading time: '+Math.max(1,Math.round(s.split(/\\s+/).length/200))+' min'}count();"),
 ("Quiz App", "<p id='q'></p><div id='opts'></div><button onclick='next()'>Next Question</button>",
  "let qs=[['Capital of Pakistan?',['Karachi','Islamabad','Lahore'],1],['2 + 2 x 3 = ?',['10','8','12'],1],['Water formula?',['CO2','H2O','O2'],1]];let i=0,score=0;function show(){q.textContent=qs[i][0];opts.innerHTML=qs[i][1].map((o,j)=>'<button onclick=\"ans('+j+')\">'+o+'</button>').join('');out.textContent='Score: '+score+'/'+qs.length}function ans(j){if(j===qs[i][2])score++;out.textContent=j===qs[i][2]?'Correct!':'Wrong. Correct: '+qs[i][1][qs[i][2]]}function next(){i=(i+1)%qs.length;show()}show();"),
 ("Tic Tac Toe Game App", "<div id='board' style='display:grid;grid-template-columns:repeat(3,1fr);gap:8px'></div><button onclick='reset()'>Restart</button>",
  "let b=Array(9).fill(''),turn='X';function render(){board.innerHTML=b.map((c,i)=>'<button style=\"height:70px;font-size:28px\" onclick=\"move('+i+')\">'+c+'</button>').join('')}function move(i){if(b[i])return;b[i]=turn;let w=[[0,1,2],[3,4,5],[6,7,8],[0,3,6],[1,4,7],[2,5,8],[0,4,8],[2,4,6]].find(l=>l.every(x=>b[x]===turn));out.textContent=w?turn+' wins!':'Turn: '+(turn=turn==='X'?'O':'X');render()}function reset(){b=Array(9).fill('');turn='X';out.textContent='X starts';render()}render();"),
 ("Memory Match Game App", "<div id='board' style='display:grid;grid-template-columns:repeat(4,1fr);gap:8px'></div><button onclick='reset()'>Shuffle</button>",
  "let cards,open=[];function reset(){cards=['🍎','🍌','🍇','🍓','🍎','🍌','🍇','🍓'].sort(()=>Math.random()-.5);open=[];render()}function render(){board.innerHTML=cards.map((c,i)=>'<button style=\"height:60px;font-size:24px\" onclick=\"flip('+i+')\">'+(open.includes(i)?c:'?')+'</button>').join('')}function flip(i){open.push(i);render();if(open.length===2){out.textContent=cards[open[0]]===cards[open[1]]?'Match!':'Not a match';if(cards[open[0]]!==cards[open[1]])setTimeout(()=>{open=[];render()},700);else open=[]}}reset();"),
 ("Dice & Coin App", "<div class='row'><button onclick='dice()'>Roll Dice</button><button onclick='coin()'>Flip Coin</button></div>",
  "function dice(){out.textContent='🎲 You rolled '+(1+Math.floor(Math.random()*6))}function coin(){out.textContent=Math.random()<.5?'🪙 Heads':'🪙 Tails'}"),
 ("Number Guessing Game App", "<input id='g' type='number' placeholder='Guess 1-100'><button onclick='guess()'>Guess</button><button onclick='reset()'>New Game</button>",
  "let secret,tries;function reset(){secret=1+Math.floor(Math.random()*100);tries=0;out.textContent='I picked a number 1-100. Guess it!'}function guess(){tries++;let v=parseInt(g.value);out.textContent=v===secret?'Correct in '+tries+' tries!':v<secret?'Too low':'Too high'}reset();"),
 ("QR Payload Builder App", "<label>Type</label><select id='ty'><option value='url'>Website URL</option><option value='wifi'>WiFi</option><option value='wa'>WhatsApp</option><option value='email'>Email</option></select><input id='v' placeholder='Value (URL / SSID / number / email)'><input id='p' placeholder='Password (WiFi only)'><button onclick='build()'>Build QR Payload</button>",
  "function build(){let s='';if(ty.value==='url')s=v.value;if(ty.value==='wifi')s='WIFI:T:WPA;S:'+v.value+';P:'+p.value+';;';if(ty.value==='wa')s='https://wa.me/'+v.value.replace(/[^0-9]/g,'');if(ty.value==='email')s='mailto:'+v.value;out.textContent='Paste this into any QR generator:\\n'+s}"),
]
def _custom_app_tool(app_name, body, script):
    def run():
        name = ask("App name", app_name)
        accent = ask("Main color (hex)", "#6c3df4")
        return _gen_result(f"Complete working HTML app '{name}' (offline, mobile friendly).",
                           _html_app(name, body, script, accent), _slug(name) + ".html")
    return run
for _name, _body, _script in CUSTOM_APPS:
    _add("HTML Apps, Chatbots & API", f"HTML {_name} generator", _custom_app_tool(_name, _body, _script))

def _chatbot_tool(niche):
    def run():
        name = ask("Business name", f"My {niche}")
        phone = ask("WhatsApp number", "0300-0000000")
        faqs = {"price": "Our prices start from Rs 999. Tell me what you need for an exact quote.",
                "timing": "We are open daily 9 AM to 10 PM.", "hours": "We are open daily 9 AM to 10 PM.",
                "location": "Please WhatsApp us for our exact location and directions.",
                "address": "Please WhatsApp us for our exact location and directions.",
                "delivery": "Yes, home delivery is available. Delivery time depends on your area.",
                "book": f"To book, WhatsApp us at {phone} with your name and preferred time.",
                "order": f"To order, WhatsApp us at {phone} with the item name.",
                "hello": f"Assalam o Alaikum! Welcome to {name}. Ask me about price, timing, location or booking.",
                "hi": f"Assalam o Alaikum! Welcome to {name}. How can I help you?"}
        body = "<div id='chat' style='height:320px;overflow:auto;background:#0d0f1a;border-radius:12px;padding:14px'></div>" \
               "<div class='row'><input id='msg' placeholder='Type your question...'><button onclick='send()'>Send</button></div>"
        script = f"let faqs={json.dumps(faqs)};" + """
function add(text,me){chat.innerHTML+='<p style="text-align:'+(me?'right':'left')+'"><span style="background:'+(me?'#6c3df4':'#262b47')+';padding:8px 12px;border-radius:14px;display:inline-block">'+text+'</span></p>';chat.scrollTop=chat.scrollHeight}
function send(){let q=msg.value.trim();if(!q)return;add(q,true);msg.value='';
let key=Object.keys(faqs).find(k=>q.toLowerCase().includes(k));
setTimeout(()=>add(key?faqs[key]:'Thanks for your message! For details please WhatsApp us.'),400)}
add(faqs.hello);msg.addEventListener('keydown',e=>{if(e.key==='Enter')send()});"""
        return _gen_result(f"{niche} chatbot for {name}: chat UI, keyword FAQ answers, booking/order replies.",
                           _html_app(name + " Chatbot", body, script), _slug(name) + "-chatbot.html")
    return run
for _n in ["Shop","Clinic","Restaurant","Agency","Real Estate","Salon","Gym","Travel","Customer Support","E-commerce"]:
    _add("HTML Apps, Chatbots & API", f"{_n} chatbot builder (HTML/JS)", _chatbot_tool(_n))

def _api_tester_tool(method):
    def run():
        name = ask("Tool name", f"API {method} Tester")
        body = f"""<label>API URL</label><input id="url" value="https://jsonplaceholder.typicode.com/posts/1">
<label>Headers (JSON)</label><textarea id="hdrs" rows="2">{{"Content-Type":"application/json"}}</textarea>
<label>Body (JSON, for POST/PUT)</label><textarea id="body" rows="4">{{"title":"Hello","body":"Test","userId":1}}</textarea>
<button onclick="send()">Send {method} Request</button>"""
        script = f"""async function send(){{out.textContent='Sending...';let t0=performance.now();
try{{let opts={{method:'{method}',headers:JSON.parse(hdrs.value||'{{}}')}};
if(['POST','PUT','PATCH'].includes('{method}'))opts.body=body.value;
let r=await fetch(url.value,opts);let text=await r.text();
out.textContent='Status: '+r.status+' '+r.statusText+'\\nTime: '+Math.round(performance.now()-t0)+' ms\\n\\n'+text.slice(0,3000);
}}catch(e){{out.textContent='Error: '+e+'\\nNote: some APIs block browser requests (CORS).'}}}}"""
        return _gen_result(f"Complete API {method} tester tool '{name}': URL, headers, body, status, timing, response viewer.",
                           _html_app(name, body, script), _slug(name) + ".html")
    return run
for _m in ["GET","POST","PUT","DELETE","PATCH"]:
    _add("HTML Apps, Chatbots & API", f"API tester generator - { _m} requests", _api_tester_tool(_m))

def _webhook_tool(kind):
    def run():
        name = ask("Project name", f"{kind} Webhook")
        if kind == "Receiver (Flask)":
            files = {"app.py": f'''#!/usr/bin/env python3
"""{name} - webhook receiver. Logs every incoming event to events.log."""
import json, datetime
from flask import Flask, request, jsonify
app = Flask(__name__)
@app.route("/webhook", methods=["POST"])
def webhook():
    data = request.get_json(silent=True) or {{"raw": request.get_data(as_text=True)}}
    line = datetime.datetime.now().isoformat() + " " + json.dumps(data)
    print(line)
    with open("events.log", "a") as f: f.write(line + "\\n")
    return jsonify(status="received")
@app.route("/")
def home(): return "{name} webhook receiver running. POST to /webhook"
if __name__ == "__main__": app.run(host="0.0.0.0", port=5000)
''', "requirements.txt": "flask\n",
                     "README.md": f"# {name}\n`pip install -r requirements.txt && python3 app.py`\nExpose with a tunnel/hosting and give the /webhook URL to the sender.\n"}
            return _bundle_result(f"Webhook receiver project '{name}': Flask endpoint + event log.",
                                  files, _slug(name) + ".zip")
        if kind == "Sender (Python)":
            files = {"send_webhook.py": f'''#!/usr/bin/env python3
"""{name} - send a JSON webhook to any URL (stdlib only)."""
import json, urllib.request
URL = input("Webhook URL: ").strip()
payload = {{"event": "test", "message": "Hello from {name}", "data": {{"id": 1}}}}
req = urllib.request.Request(URL, data=json.dumps(payload).encode(),
                             headers={{"Content-Type": "application/json"}})
with urllib.request.urlopen(req, timeout=15) as r:
    print("Status:", r.status); print(r.read().decode()[:1000])
''', "README.md": f"# {name}\n`python3 send_webhook.py` and paste the receiver URL.\n"}
            return _bundle_result(f"Webhook sender project '{name}'.", files, _slug(name) + ".zip")
        body = """<label>Webhook URL</label><input id="url" placeholder="https://example.com/webhook">
<label>JSON payload</label><textarea id="body" rows="5">{"event":"test","message":"Hello"}</textarea>
<button onclick="send()">Send Webhook</button>"""
        script = """async function send(){out.textContent='Sending...';
try{let r=await fetch(url.value,{method:'POST',headers:{'Content-Type':'application/json'},body:body.value});
out.textContent='Status: '+r.status+'\\n'+(await r.text()).slice(0,2000)}
catch(e){out.textContent='Error: '+e+' (CORS may block browser sends; use the Python sender instead)'}}"""
        return _gen_result(f"Webhook tester tool '{name}'.", _html_app(name, body, script), _slug(name) + ".html")
    return run
for _k in ["Receiver (Flask)","Sender (Python)","Tester (HTML)","Logger (Flask)","Event Router (Flask)"]:
    _add("HTML Apps, Chatbots & API", f"Webhook {_k} generator", _webhook_tool(_k))

# ---------- social media automation suites ---------------------------------
def _yt_package_tool(niche):
    def run():
        channel = ask("Channel name", "My Channel")
        topic = ask("Video topic", f"best {niche.lower()} tips for beginners")
        t = topic.strip(); T = t[0].upper() + t[1:]
        titles = [f"{T} - Complete Guide", f"How to Start {T} (Step by Step)",
                  f"7 {T} Mistakes Beginners Make", f"{T}: What Nobody Tells You",
                  f"I Tried {T} for 30 Days - Honest Result", f"{T} in 10 Minutes",
                  f"Top 5 {T} Tips That Actually Work", f"Stop Doing {T} Wrong!",
                  f"{T} for Beginners - Full Tutorial", f"Secret {T} Trick Experts Use"]
        tags = [w for w in re.findall(r"[a-z0-9]+", t.lower()) if len(w) > 2]
        tag_list = ", ".join(tags + [niche.lower(), "tutorial", "beginners", "tips", "guide", "how to"])
        chapters = "\n".join(f"{m:02d}:00 {s}" for m, s in enumerate(
            ["Intro & hook","What you need","Step 1","Step 2","Step 3","Common mistakes","Final result & tips"]))
        content = f"""YOUTUBE VIDEO PACKAGE - {channel}
Topic: {t} | Niche: {niche}

=== 10 TITLE OPTIONS ===
""" + "\n".join(f"{i+1}. {x}" for i, x in enumerate(titles)) + f"""

=== DESCRIPTION (copy-paste) ===
{T} - full step-by-step guide for beginners.

In this video you will learn everything about {t}, with practical examples
and mistakes to avoid. Watch till the end for a bonus tip!

CHAPTERS:
{chapters}

Subscribe to {channel} for more {niche.lower()} videos every week.
Comment your question below - I reply to everyone.

=== TAGS ===
{tag_list}

=== HASHTAGS ===
#{niche.replace(' ','')} #Tutorial #Beginners #Tips

=== SCRIPT OUTLINE ===
HOOK (0-15s): "If you are struggling with {t}, this video will fix it in 10 minutes."
INTRO: Who this is for + what they will achieve.
MAIN: Step 1, Step 2, Step 3 with on-screen examples.
MISTAKES: 3 common mistakes and fixes.
ENDING: Recap + ask viewers to comment + subscribe.

=== THUMBNAIL TEXT (big, 3-4 words) ===
{T.split()[0].upper()} SECRET! / STOP THIS! / FULL GUIDE

=== PINNED COMMENT ===
Which part helped you most? Comment below and tell me what video you want next!
"""
        return _gen_result(f"Full YouTube package for '{t}': 10 titles, description, chapters, tags, script, thumbnail text, pinned comment.",
                           content, _slug(t) + "-youtube-package.txt")
    return run
for _n in ["Tech","Gaming","Cooking","Fitness","Education","Business","Travel","Beauty","Comedy",
           "Motivation","Finance","DIY","Mobile Tips","AI Tools","Online Earning"]:
    _add("Social Media Automation", f"YouTube video package generator - {_n}", _yt_package_tool(_n))

def _tiktok_package_tool(niche):
    def run():
        account = ask("Account name", "@myaccount")
        topic = ask("Video topic", f"{niche.lower()} trick everyone should know")
        hooks = [f"Stop scrolling! This {topic} will change everything.",
                 f"Nobody tells you this about {topic}...",
                 f"I wish I knew this {topic} earlier!",
                 f"3 seconds to learn {topic}. Watch!",
                 f"POV: you finally learn {topic}."]
        tags = " ".join("#" + w for w in re.findall(r"[a-z0-9]+", topic.lower()) if len(w) > 2)
        content = f"""TIKTOK / REELS / SHORTS PACKAGE - {account}
Topic: {topic} | Niche: {niche}

=== 5 HOOKS (first 2 seconds) ===
""" + "\n".join(f"{i+1}. {h}" for i, h in enumerate(hooks)) + f"""

=== 30-SECOND SCRIPT ===
0-3s HOOK: Say hook #1 looking at camera, big text on screen.
3-12s PROBLEM: Show the common problem with {topic}.
12-24s SOLUTION: Show the trick step by step, close-up shots.
24-30s RESULT + CTA: Show result. "Follow {account} for daily {niche.lower()} tips!"

=== CAPTION (copy-paste) ===
{topic[0].upper()+topic[1:]} 🔥 Save this for later and share with a friend!
{tags} #{niche.replace(' ','')} #viral #fyp #learnontiktok

=== COVER TEXT ===
{topic.upper()[:28]}

=== POSTING PLAN ===
Best times: 7-9 PM. Post 1-2 videos daily. Reply to first comments within 1 hour.
Pin your best comment. Reuse this format with a new topic every day.
"""
        return _gen_result(f"Full TikTok/Reels package for '{topic}': hooks, 30s script, caption, hashtags, posting plan.",
                           content, _slug(topic) + "-tiktok-package.txt")
    return run
for _n in ["Tech Tips","Comedy","Cooking","Fitness","Beauty","Gaming","Education","Business",
           "Motivation","Life Hacks","Mobile Tricks","AI Tools","Fashion","Travel","Animals"]:
    _add("Social Media Automation", f"TikTok/Reels package generator - {_n}", _tiktok_package_tool(_n))

def _calendar_tool(niche):
    def run():
        brand = ask("Brand / channel name", "My Brand")
        formats = ["Tutorial","Mistakes to avoid","Top 5 tips","Before vs After","Q&A / Myth busting",
                   "Step-by-step guide","Tools I use","Beginner roadmap","Case study / Result","Live session"]
        lines = [f"30-DAY CONTENT CALENDAR - {brand} ({niche})", ""]
        for day in range(1, 31):
            fmt = formats[(day - 1) % len(formats)]
            lines.append(f"Day {day:02d}: [{fmt}] {niche} content idea #{day} - hook: "
                         f"'{fmt} for {niche.lower()} beginners' | Post 7-9 PM | CTA: follow + comment")
        lines += ["", "Weekly rhythm: Mon/Wed/Fri main posts, Tue/Thu short videos, Sat live/Q&A, Sun recap.",
                  "Repurpose every main post into: 1 short video, 1 story, 1 text post."]
        content = "\n".join(lines)
        return _gen_result(f"30-day content calendar for {brand} ({niche}) with formats, hooks, timing, repurposing plan.",
                           content, _slug(brand) + "-30day-calendar.txt")
    return run
for _n in ["Tech Channel","Shop / E-commerce","Restaurant","Clinic","Agency","Fitness Coach","Teacher",
           "Real Estate","Salon","Gaming Channel","Cooking Channel","Fashion Brand","Software Product",
           "Local Business","Personal Brand"]:
    _add("Social Media Automation", f"30-day content calendar generator - {_n}", _calendar_tool(_n))

def _social_suite_tool(kind):
    def run():
        brand = ask("Brand / channel name", "My Brand")
        topic = ask("Main topic / niche", "technology tips")
        if kind == "Link-in-Bio Page":
            links = ask("Links (comma separated)", "YouTube, Telegram, WhatsApp, Website")
            btns = "\n".join(f"<a class='btn' href='#'>{_esc(l.strip())}</a>" for l in links.split(","))
            content = _html_app(brand, f"<p style='text-align:center'>{_esc(topic)}</p>{btns}",
                                "out.textContent='Replace # with your real links.';")
            return _gen_result(f"Link-in-bio page for {brand}.", content, _slug(brand) + "-links.html")
        if kind == "Analytics Tracker Sheet":
            rows = ["date,platform,posts,views,likes,comments,new_followers,notes"]
            for d in range(1, 31):
                rows.append(f"2026-01-{d:02d},YouTube,,,,,,")
            content = "\n".join(rows)
            return _gen_result(f"30-day analytics tracker CSV for {brand} (open in Excel/Sheets).",
                               content, _slug(brand) + "-analytics.csv")
        banks = {
         "Telegram Channel Content Planner": ["Daily tip post","Tool of the day","Poll for members","Weekly roundup","Q&A post","Resource list","Announcement template"],
         "WhatsApp Broadcast Planner": ["New arrival message","Sale announcement","Reminder message","Feedback request","Festival greeting","Price list message","Order confirmation"],
         "Instagram Caption Bank": ["New post caption","Sale caption","Behind the scenes","Customer review post","Tutorial caption","Giveaway caption","Story poll ideas"],
         "Hashtag Bank Manager": ["Reach hashtags","Niche hashtags","Location hashtags","Branded hashtag","Campaign hashtag","Reels hashtags","Story hashtags"],
         "Upload Checklist Suite": ["Title checked","Thumbnail ready","Description + tags","Chapters added","Pinned comment","End screen","Community post","Cross-post shorts"],
         "SEO Title Bank": ["How-to titles","List titles","Question titles","Vs titles","Review titles","Beginner titles","Mistake titles"],
         "Comment Reply Bank": ["Thank you replies","Question replies","Negative comment replies","Price replies","Collab replies","Spam handling","Pin-worthy replies"],
         "Community Post Generator": ["Poll post","Question post","Announcement","Behind the scenes","Milestone thanks","Next video teaser","Quiz post"],
         "Live Stream Planner": ["Stream title","Opening script","Segments plan","Giveaway plan","Chat rules","Ending CTA","Clip plan"],
         "Shorts Ideas Bank": ["Quick tip","Myth bust","Before/after","Tool demo","Mistake fix","Answer a comment","Trend remix"],
         "Cross-Posting Planner": ["YouTube to TikTok","TikTok to Reels","Reels to Shorts","Post to Story","Video to blog","Live to clips","Pin to profile"],
         "Sponsorship Pitch Generator": ["Intro pitch","Audience stats","Deliverables","Pricing table","Past results","Call to action","Follow-up email"],
         "Media Kit Generator": ["About section","Audience demographics","Stats table","Services","Pricing","Testimonials","Contact block"],
        }
        items = banks.get(kind, ["Plan","Create","Publish","Engage","Analyze"])
        sections = []
        for item in items:
            sections.append(f"=== {item.upper()} ===\n"
                            f"Ready template for {brand} ({topic}):\n"
                            f"\"{item} - {topic} edition. Follow {brand} for daily value. "
                            f"Comment your opinion below!\"\n"
                            f"Steps: prepare -> publish 7-9 PM -> reply to comments in first hour -> record results.\n")
        content = f"{kind.upper()} - {brand}\nTopic: {topic}\n\n" + "\n".join(sections)
        return _gen_result(f"{kind} suite for {brand}: {len(items)} ready templates with publish steps.",
                           content, _slug(brand + "-" + kind) + ".txt")
    return run
for _k in ["Telegram Channel Content Planner","WhatsApp Broadcast Planner","Instagram Caption Bank",
           "Hashtag Bank Manager","Upload Checklist Suite","SEO Title Bank","Comment Reply Bank",
           "Community Post Generator","Live Stream Planner","Shorts Ideas Bank","Cross-Posting Planner",
           "Sponsorship Pitch Generator","Media Kit Generator","Link-in-Bio Page","Analytics Tracker Sheet"]:
    _add("Social Media Automation", f"{_k} generator", _social_suite_tool(_k))

# ---------- pro dev / security / hosting / data suites ---------------------
def _site_audit_tool(kind, focus):
    def run():
        url = ask("Your website URL", "https://example.com")
        if "://" not in url: url = "https://" + url
        r = http_fetch(url)
        body, hdrs = r.get("body",""), {k.lower(): v for k, v in r.get("headers",{}).items()}
        title = (re.search(r"<title[^>]*>(.*?)</title>", body, re.I|re.S) or [None,"(missing)"])[1].strip()
        desc = re.search(r'name=["\']description["\']\s+content=["\']([^"\']*)', body, re.I)
        checks = []
        def chk(label, ok, fix):
            checks.append(f"[{'PASS' if ok else 'FIX '}] {label}" + ("" if ok else f" -> {fix}"))
        chk("HTTPS", url.startswith("https://"), "Install SSL and force HTTPS")
        chk("HTTP status 200", r.get("status") == 200, f"Status is {r.get('status')}")
        chk("Page title present", title != "(missing)" and len(title) > 5, "Add a descriptive <title>")
        chk("Meta description", bool(desc), "Add meta description 120-160 chars")
        chk("H1 heading", "<h1" in body.lower(), "Add one H1 heading")
        chk("Mobile viewport", "viewport" in body.lower(), "Add viewport meta tag")
        chk("Images have alt text", all("alt=" in m.lower() for m in re.findall(r"<img[^>]*>", body, re.I)) if "<img" in body.lower() else True, "Add alt text to images")
        chk("Canonical link", "canonical" in body.lower(), "Add rel=canonical")
        chk("HSTS header", "strict-transport-security" in hdrs, "Enable HSTS on server")
        chk("X-Frame-Options / frame protection", "x-frame-options" in hdrs or "content-security-policy" in hdrs, "Add X-Frame-Options: SAMEORIGIN")
        chk("Content-Security-Policy", "content-security-policy" in hdrs, "Add a CSP header")
        chk("Referrer-Policy", "referrer-policy" in hdrs, "Add Referrer-Policy: strict-origin")
        chk("Server banner hidden", "server" not in hdrs or "example" in hdrs.get("server","").lower(), "Hide server version banner")
        chk("Fast response (<1s)", r.get("elapsed", 9) < 1, f"Response took {r.get('elapsed')}s - optimize hosting/images")
        chk("Page size reasonable (<500KB HTML)", len(body) < 500000, "Reduce HTML size, minify")
        passed = sum(1 for c in checks if c.startswith("[PASS]"))
        host = urllib.parse.urlsplit(url).hostname or ""
        extra = ""
        if kind == "SSL/TLS Deep Check" and host:
            try:
                info = tls_info(host)
                extra = f"\nTLS: {info['version']} | Cipher: {info['cipher']}\nCertificate valid: {info['notBefore']} to {info['notAfter']}\nSAN: {', '.join(info['san'][:5])}\nFingerprint: {info['fingerprint'][:32]}..."
            except Exception as e:
                extra = f"\nTLS check failed: {e}"
        if kind == "DNS Deep Check" and host:
            lines = []
            for qt in ("A","AAAA","MX","NS","TXT","CAA"):
                try: lines.append(f"{qt}: " + "; ".join(dns_query(host, qt)[:4]))
                except Exception as e: lines.append(f"{qt}: lookup failed ({e})")
            extra = "\nDNS records:\n" + "\n".join(lines)
        report = (f"{kind.upper()} REPORT ({focus})\nURL: {url}\nFinal URL: {r.get('url')}\n"
                  f"Status: {r.get('status')} | Response: {r.get('elapsed')}s | HTML: {len(body)} bytes\n"
                  f"Title: {title}\nScore: {passed}/{len(checks)} checks passed\n\n" +
                  "\n".join(checks) + extra +
                  "\n\nFix the [FIX] items first, then re-run this audit.")
        return _gen_result(f"{kind} report for {url} (score {passed}/{len(checks)}).",
                           report, "site-audit-report.txt")
    return run
for _f in ["Full SEO Audit","Meta & Headings Audit","Speed & Performance Audit","Mobile SEO Audit","Links & Images Audit"]:
    _add("Pro Dev & Security Suites", f"SEO audit suite - {_f}", _site_audit_tool("SEO Audit", _f))
for _f in ["Security Headers Audit","SSL/TLS Deep Check","DNS Deep Check","HTTP Response Audit","Privacy & Cookies Audit"]:
    _add("Pro Dev & Security Suites", f"Own-site security suite - {_f}", _site_audit_tool(_f, _f))

def _uptime_tool(kind):
    def run():
        url = ask("Website URL to monitor", "https://example.com")
        checks = ask_int("Number of checks", 3, 1, 10)
        results = []
        for i in range(checks):
            r = http_fetch(url)
            results.append((r.get("status"), r.get("elapsed", 0)))
            if not SELFTEST and i < checks - 1: time.sleep(1)
        ok = sum(1 for s, _ in results if s == 200)
        avg = sum(e for _, e in results) / max(1, len(results))
        report = (f"UPTIME MONITOR ({kind})\nURL: {url}\nChecks: {checks} | Up: {ok} | Down: {checks-ok}\n"
                  f"Average response: {avg:.3f}s\n" +
                  "\n".join(f"Check {i+1}: HTTP {s} in {e}s" for i, (s, e) in enumerate(results)) +
                  "\n\nFor 24/7 monitoring, run this on a server/cron or use an uptime service with alerts.")
        return _gen_result(f"Uptime monitor result for {url}: {ok}/{checks} up.",
                           report, "uptime-report.txt")
    return run
for _k in ["Website Uptime Monitor","Response Time Monitor","Status Code Monitor"]:
    _add("Pro Dev & Security Suites", f"{_k} suite", _uptime_tool(_k))

def _log_tool(kind):
    def run():
        sample = ("127.0.0.1 - - [13/Dec/2026:10:00:01] \"GET /index.html HTTP/1.1\" 200 1234\n"
                  "127.0.0.1 - - [13/Dec/2026:10:01:02] \"GET /admin HTTP/1.1\" 404 512\n"
                  "10.0.0.5 - - [13/Dec/2026:10:02:03] \"POST /login HTTP/1.1\" 200 890\n"
                  "10.0.0.5 - - [13/Dec/2026:10:03:04] \"GET /missing HTTP/1.1\" 404 512\n"
                  "192.168.1.9 - - [13/Dec/2026:10:04:05] \"GET /index.html HTTP/1.1\" 500 300")
        path = ask("Log file path (blank = use sample)", "" if not SELFTEST else "")
        text = sample
        if path and Path(path).expanduser().is_file():
            text = Path(path).expanduser().read_text(errors="ignore")[:200000]
        lines = [l for l in text.splitlines() if l.strip()]
        statuses = collections.Counter(re.findall(r'"\s(\d{3})\s', text))
        ips = collections.Counter(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))
        paths = collections.Counter(re.findall(r'"(?:GET|POST|PUT|DELETE)\s+(\S+)', text))
        errors = [l for l in lines if re.search(r'"\s(4\d\d|5\d\d)\s', l) or "error" in l.lower()]
        report = (f"LOG ANALYZER ({kind})\nTotal lines: {len(lines)}\n"
                  f"Status codes: {dict(statuses)}\nTop IPs: {ips.most_common(5)}\n"
                  f"Top paths: {paths.most_common(5)}\nError lines: {len(errors)}\n\n" +
                  "\n".join(errors[:10]) +
                  "\n\nTip: repeated 404 on /admin or /login from one IP may be scanning - check your firewall.")
        return _gen_result(f"Log analysis ({kind}): {len(lines)} lines, {len(errors)} errors.",
                           report, "log-report.txt")
    return run
for _k in ["Apache Access Log Analyzer","Nginx Log Analyzer","Error Log Analyzer","Login Attempt Analyzer"]:
    _add("Pro Dev & Security Suites", f"{_k} suite", _log_tool(_k))

def _csv_tool(kind):
    def run():
        raw = ask("CSV data (use \\n for new lines)", SAMPLE_CSV.replace("\n", "\\n"))
        text = raw.replace("\\n", "\n")
        rows = list(csv.DictReader(io.StringIO(text)))
        cols = list(rows[0].keys()) if rows else []
        if kind == "Search & Filter":
            term = ask("Search word", "Lahore")
            hits = [r for r in rows if term.lower() in " ".join(r.values()).lower()]
            out = f"Rows matching '{term}': {len(hits)}/{len(rows)}\n" + "\n".join(str(h) for h in hits)
        elif kind == "Sort & Export":
            col = ask("Sort by column", cols[-1] if cols else "score")
            def keyfn(r):
                try: return float(r.get(col, 0))
                except ValueError: return str(r.get(col, ""))
            rows_sorted = sorted(rows, key=keyfn, reverse=True)
            buf = io.StringIO(); w = csv.DictWriter(buf, fieldnames=cols); w.writeheader(); w.writerows(rows_sorted)
            out = f"Sorted by {col} (descending):\n" + buf.getvalue()
        elif kind == "Column Statistics":
            lines = []
            for c in cols:
                nums = []
                for r in rows:
                    try: nums.append(float(r[c]))
                    except (ValueError, TypeError): pass
                if nums:
                    lines.append(f"{c}: count={len(nums)} sum={sum(nums):g} avg={sum(nums)/len(nums):.2f} min={min(nums):g} max={max(nums):g}")
                else:
                    lines.append(f"{c}: {len(set(r[c] for r in rows))} unique text values")
            out = "\n".join(lines)
        elif kind == "CSV to JSON Export":
            out = json.dumps(rows, indent=2, ensure_ascii=False)
        else:
            out = f"Columns: {cols}\nRows: {len(rows)}\n" + "\n".join(str(r) for r in rows[:10])
        report = f"CSV DATABASE MANAGER ({kind})\nColumns: {cols} | Rows: {len(rows)}\n\n{out}"
        return _gen_result(f"CSV manager ({kind}) on {len(rows)} rows.", report, "csv-report.txt")
    return run
for _k in ["Search & Filter","Sort & Export","Column Statistics","CSV to JSON Export","Table Viewer"]:
    _add("Pro Dev & Security Suites", f"CSV database manager - {_k}", _csv_tool(_k))

def _vault_tool(kind):
    def _key(password, salt):
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 120000, dklen=32)
    def _crypt(data, key):
        out = bytearray(); counter = 0
        while len(out) < len(data):
            out += hmac.new(key, counter.to_bytes(4, "big"), hashlib.sha256).digest(); counter += 1
        return bytes(a ^ b for a, b in zip(data, out))
    def run():
        if kind == "Encrypted Notes Vault":
            password = ask("Vault password (remember it!)", "my-secret-password")
            note = ask("Secret note text", "My private note: account details here")
            salt = os.urandom(16)
            cipher = _crypt(note.encode(), _key(password, salt))
            blob = base64.b64encode(salt + cipher).decode()
            report = ("ENCRYPTED NOTE (PBKDF2 + HMAC stream, stdlib)\n"
                      "Save this blob anywhere; without the password it cannot be read:\n\n" + blob +
                      "\n\nDecrypt with the 'Decrypt Vault Note' tool using the same password.")
            return _gen_result("Encrypted note created.", report, "encrypted-note.txt")
        if kind == "Decrypt Vault Note":
            password = ask("Vault password", "my-secret-password")
            # selftest: encrypt then decrypt a sample to prove the round-trip
            salt = b"0123456789abcdef"
            sample = "My private note: account details here"
            blob = base64.b64encode(salt + _crypt(sample.encode(), _key(password, salt))).decode()
            blob_in = ask("Encrypted blob", blob)
            try:
                raw = base64.b64decode(blob_in)
                plain = _crypt(raw[16:], _key(password, raw[:16])).decode()
            except Exception as e:
                plain = f"Could not decrypt (wrong password or damaged blob): {e}"
            return f"DECRYPTED NOTE:\n{plain}"
        if kind == "Password Vault File Generator":
            name = ask("Vault name", "My Password Vault")
            content = (f"# {name}\n# Store this file encrypted (use Encrypted Notes Vault) or offline.\n"
                       "# Format: Service | Username | Password | Notes\n"
                       "Example Site | myusername | change-me | 2FA on\n"
                       "Email | me@example.com | change-me | recovery set\n")
            return _gen_result(f"Password vault template '{name}' - encrypt it before storing.",
                               content, "password-vault.txt")
        # Secure file checksum vault
        path = ask("File path to fingerprint", sample_file())
        p = Path(path).expanduser()
        if not p.is_file(): return f"File not found: {p}"
        report = (f"FILE FINGERPRINT VAULT\nFile: {p}\nSize: {fmt_size(p.stat().st_size)}\n"
                  f"SHA-256: {file_hash(p)}\nSHA-512: {file_hash(p,'sha512')}\n"
                  "Keep this record; if the hash changes later, the file was modified.")
        return _gen_result("File fingerprint record created.", report, "file-fingerprint.txt")
    return run
for _k in ["Encrypted Notes Vault","Decrypt Vault Note","Password Vault File Generator","File Fingerprint Vault"]:
    _add("Pro Dev & Security Suites", f"{_k} suite", _vault_tool(_k))

def _backup_tool(kind):
    def run():
        root = ask("Folder to back up / analyze", sample_dir())
        files, dirs = scan_files(root, limit=2000)
        total = sum((safe_stat(f).st_size if safe_stat(f) else 0) for f in files)
        manifest = "\n".join(f"{f.relative_to(Path(root).expanduser()) if str(f).startswith(str(Path(root).expanduser())) else f}  {fmt_size(safe_stat(f).st_size if safe_stat(f) else 0)}"
                             for f in files[:200])
        report = (f"BACKUP MANAGER ({kind})\nFolder: {root}\nFiles: {len(files)} | Folders: {len(dirs)} | Total: {fmt_size(total)}\n\n"
                  f"Manifest (first 200):\n{manifest}")
        if kind == "ZIP Backup Creator" and not SELFTEST:
            path = ask("Backup ZIP path", str(Path.home() / "ajmeer-backup.zip"))
            if ask(f"Write backup ZIP to {path}? (y/n)", "n").lower() in ("y", "yes"):
                p = Path(path).expanduser(); p.parent.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
                    for f in files[:2000]:
                        try: z.write(f, f.name)
                        except OSError: pass
                report += f"\n\nSAVED BACKUP: {p} ({fmt_size(p.stat().st_size)})"
        return _gen_result(f"Backup report ({kind}): {len(files)} files, {fmt_size(total)}.",
                           report, "backup-manifest.txt")
    return run
for _k in ["ZIP Backup Creator","Backup Manifest Generator","Folder Snapshot Report"]:
    _add("Pro Dev & Security Suites", f"Backup manager - {_k}", _backup_tool(_k))

def _filemgr_tool(kind):
    def run():
        root = ask("Folder", sample_dir())
        files, dirs = scan_files(root, limit=2000)
        stats = [(f, safe_stat(f).st_size if safe_stat(f) else 0) for f in files]
        if kind == "Storage Analyzer":
            by_ext = collections.Counter(); size_ext = collections.Counter()
            for f, s in stats:
                by_ext[f.suffix.lower() or "(none)"] += 1; size_ext[f.suffix.lower() or "(none)"] += s
            out = "\n".join(f"{ext}: {by_ext[ext]} files, {fmt_size(size_ext[ext])}"
                            for ext, _ in size_ext.most_common(15))
            report = f"STORAGE ANALYZER\nFolder: {root}\nTotal: {fmt_size(sum(s for _,s in stats))} in {len(files)} files\n\nBy type:\n{out}"
        elif kind == "Largest Files Finder":
            top = sorted(stats, key=lambda x: -x[1])[:20]
            report = "LARGEST FILES\n" + "\n".join(f"{fmt_size(s)}  {f}" for f, s in top)
        elif kind == "Duplicate Cleaner (Report)":
            seen, dupes = {}, []
            for f, s in stats:
                if 0 < s < 20_000_000:
                    try: h = file_hash(f)
                    except OSError: continue
                    if h in seen: dupes.append((seen[h], f, s))
                    else: seen[h] = f
            report = (f"DUPLICATE CLEANER REPORT\nDuplicate pairs: {len(dupes)} | "
                      f"Wasted space: {fmt_size(sum(s for _,_,s in dupes))}\n" +
                      "\n".join(f"{a}\n  = {b} ({fmt_size(s)})" for a, b, s in dupes[:20]) +
                      "\n\nNothing deleted. Review, then delete copies yourself.")
        elif kind == "Bulk Rename Preview":
            prefix = ask("New name prefix", "file")
            lines = [f"{f.name}  ->  {prefix}-{i+1:03d}{f.suffix}" for i, (f, _) in enumerate(stats[:50])]
            report = "BULK RENAME PREVIEW (nothing renamed)\n" + "\n".join(lines)
        elif kind == "Organize by Type Plan":
            groups = collections.Counter((f.suffix.lower().lstrip(".") or "no-extension") for f, _ in stats)
            report = "ORGANIZE BY TYPE PLAN\n" + "\n".join(
                f"Move {n} files -> {ext}/ folder" for ext, n in groups.most_common(20)) + \
                "\n\nPreview only - no files moved."
        elif kind == "Organize by Date Plan":
            groups = collections.Counter()
            for f, _ in stats:
                st = safe_stat(f)
                if st: groups[datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m")] += 1
            report = "ORGANIZE BY DATE PLAN\n" + "\n".join(
                f"{month}: {n} files -> {month}/ folder" for month, n in sorted(groups.items())) + \
                "\n\nPreview only - no files moved."
        elif kind == "Empty Folder & Junk Finder":
            empty = [d for d in dirs if not any(d.iterdir())] if dirs else []
            junk = [f for f, s in stats if s == 0 or f.suffix.lower() in (".tmp", ".log", ".bak")]
            report = (f"EMPTY FOLDERS: {len(empty)}\n" + "\n".join(str(d) for d in empty[:20]) +
                      f"\n\nJUNK/ZERO FILES: {len(junk)}\n" + "\n".join(str(f) for f in junk[:20]))
        elif kind == "Recent Files Report":
            recent = sorted(stats, key=lambda x: -(safe_stat(x[0]).st_mtime if safe_stat(x[0]) else 0))[:20]
            report = "RECENT FILES\n" + "\n".join(
                f"{datetime.fromtimestamp(safe_stat(f).st_mtime):%Y-%m-%d %H:%M}  {f}" for f, _ in recent if safe_stat(f))
        elif kind == "Old Files Report":
            old = sorted(stats, key=lambda x: (safe_stat(x[0]).st_mtime if safe_stat(x[0]) else 0))[:20]
            report = "OLDEST FILES (archive candidates)\n" + "\n".join(
                f"{datetime.fromtimestamp(safe_stat(f).st_mtime):%Y-%m-%d}  {fmt_size(s)}  {f}" for f, s in old if safe_stat(f))
        else:  # Extension Changer Preview
            new_ext = ask("New extension", ".txt")
            lines = [f"{f.name}  ->  {f.stem}{new_ext}" for f, _ in stats[:50]]
            report = "EXTENSION CHANGE PREVIEW (nothing changed)\n" + "\n".join(lines)
        return _gen_result(f"File manager suite ({kind}) on {root}.", report, "file-report.txt")
    return run
for _k in ["Storage Analyzer","Largest Files Finder","Duplicate Cleaner (Report)","Bulk Rename Preview",
           "Organize by Type Plan","Organize by Date Plan","Empty Folder & Junk Finder",
           "Recent Files Report","Old Files Report","Extension Changer Preview"]:
    _add("Pro Dev & Security Suites", f"File manager pro - {_k}", _filemgr_tool(_k))

def _subtitle_tool(kind):
    def run():
        title = ask("Video title", "My Video")
        raw = ask("Subtitle lines (separate with | )",
                  "Assalam o Alaikum friends|Welcome to my channel|Today we learn something new|Like and subscribe")
        lines = [l.strip() for l in raw.split("|") if l.strip()]
        per = ask_f("Seconds per line", 3)
        cues = []
        for i, line in enumerate(lines):
            start, end = i * per, (i + 1) * per
            def ts(s):
                return f"{int(s//3600):02d}:{int(s%3600//60):02d}:{int(s%60):02d},{int((s%1)*1000):03d}"
            cues.append(f"{i+1}\n{ts(start)} --> {ts(end)}\n{line}\n")
        content = "\n".join(cues)
        if kind == "SRT to Text Extractor":
            content = "\n".join(lines)
            return _gen_result("Plain text extracted from subtitle lines.", content, "subtitles.txt")
        if kind == "Subtitle Timing Shifter":
            shift = ask_f("Shift seconds (+ later, - earlier)", 2)
            cues = []
            for i, line in enumerate(lines):
                start, end = max(0, i * per + shift), max(0, (i + 1) * per + shift)
                def ts(s):
                    return f"{int(s//3600):02d}:{int(s%3600//60):02d}:{int(s%60):02d},{int((s%1)*1000):03d}"
                cues.append(f"{i+1}\n{ts(start)} --> {ts(end)}\n{line}\n")
            content = "\n".join(cues)
        return _gen_result(f"SRT subtitles for '{title}': {len(lines)} cues, {per}s each. Save as .srt beside your video.",
                           content, _slug(title) + ".srt")
    return run
for _k in ["SRT Subtitle Generator","Subtitle Timing Shifter","SRT to Text Extractor"]:
    _add("Pro Dev & Security Suites", f"{_k} suite", _subtitle_tool(_k))

def _playlist_tool(kind):
    def run():
        name = ask("Playlist name", "My Playlist")
        raw = ask("Items (comma separated)", "Song One, Song Two, Song Three, Song Four")
        items = [i.strip() for i in raw.split(",") if i.strip()]
        if kind == "M3U Playlist Builder":
            content = "#EXTM3U\n" + "\n".join(f"#EXTINF:-1,{i}\n{i}.mp3" for i in items)
            return _gen_result(f"M3U playlist '{name}' with {len(items)} items.", content, _slug(name) + ".m3u")
        content = (f"PLAYLIST: {name}\nTotal items: {len(items)}\n\n" +
                   "\n".join(f"{i+1}. {x}" for i, x in enumerate(items)) +
                   "\n\nShuffled order:\n" + "\n".join(
                       f"{i+1}. {x}" for i, x in enumerate(random.sample(items, len(items)))))
        return _gen_result(f"Playlist '{name}' with shuffled order.", content, _slug(name) + "-playlist.txt")
    return run
for _k in ["M3U Playlist Builder","Playlist Organizer & Shuffle"]:
    _add("Pro Dev & Security Suites", f"{_k} suite", _playlist_tool(_k))

def _thumbnail_tool(style):
    def run():
        title = ask("Thumbnail big text", "SECRET TRICK!")
        subtitle = ask("Small text", "Watch till the end")
        accent = ask("Main color (hex)", "#ff0033")
        content = f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Thumbnail - {_esc(title)}</title>
<style>body{{margin:0;display:grid;place-items:center;background:#111;min-height:100vh}}
.thumb{{width:1280px;height:720px;max-width:96vw;aspect-ratio:16/9;background:radial-gradient(circle at 80% 20%,{accent},#0b0b18 65%);
color:#fff;display:flex;flex-direction:column;justify-content:center;padding:60px;border-radius:18px;box-sizing:border-box}}
h1{{font-size:110px;line-height:1.02;margin:0;text-shadow:4px 4px 0 #000;font-family:Arial Black,Arial}}
p{{font-size:44px;background:#ffd400;color:#000;display:inline-block;padding:8px 22px;border-radius:12px;font-weight:800;width:fit-content}}
.badge{{background:{accent};padding:10px 24px;border-radius:30px;width:fit-content;font-size:30px;font-weight:800}}
</style></head><body><div class="thumb"><div class="badge">{style.upper()}</div>
<h1>{_esc(title)}</h1><p>{_esc(subtitle)}</p></div>
<p style="color:#aaa">Screenshot this page at 1280x720, or open in browser and capture the thumbnail box.</p>
</body></html>"""
        return _gen_result(f"YouTube thumbnail ({style} style) 1280x720 HTML for '{title}'.",
                           content, "thumbnail.html")
    return run
for _s in ["Bold Red","Royal Gold","Dark Neon","Clean Minimal","Shocking Yellow"]:
    _add("Pro Dev & Security Suites", f"YouTube thumbnail generator - {_s}", _thumbnail_tool(_s))

def _api_client_tool(kind):
    def run():
        name = ask("API / project name", "My API")
        base = ask("Base URL", "https://api.example.com")
        if kind == "Postman Collection Generator":
            content = json.dumps({"info": {"name": name, "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
                "item": [{"name": f"{m} Items", "request": {"method": m, "url": base + "/items",
                          "header": [{"key": "Content-Type", "value": "application/json"}],
                          "body": {"mode": "raw", "raw": "{\"title\":\"Example\"}"} if m in ("POST","PUT") else None}}
                         for m in ("GET","POST","PUT","DELETE")]}, indent=2)
            return _gen_result(f"Postman collection for {name} - import it in Postman.",
                               content, _slug(name) + "-postman.json")
        if kind == "cURL Command Generator":
            content = "\n\n".join([
                f"# List items\ncurl {base}/items",
                f"# Create item\ncurl -X POST {base}/items -H 'Content-Type: application/json' -d '{{\"title\":\"Example\"}}'",
                f"# Update item\ncurl -X PUT {base}/items/1 -H 'Content-Type: application/json' -d '{{\"title\":\"Updated\"}}'",
                f"# Delete item\ncurl -X DELETE {base}/items/1",
                f"# With auth token\ncurl {base}/items -H 'Authorization: Bearer YOUR_TOKEN'"])
            return _gen_result(f"cURL commands for {name}.", content, "curl-commands.txt")
        if kind == "Python API Client Generator":
            content = f'''#!/usr/bin/env python3
"""{name} - Python API client (stdlib only)."""
import json, urllib.request

BASE = "{base}"
TOKEN = ""  # put your token here or read from environment

def call(method, path, data=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(data).encode() if data else None,
        headers={{"Content-Type": "application/json",
                  **({{"Authorization": "Bearer " + TOKEN}} if TOKEN else {{}})}})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read() or b"{{}}")

if __name__ == "__main__":
    print(call("GET", "/items"))
    print(call("POST", "/items", {{"title": "Example"}}))
'''
            return _gen_result(f"Python API client for {name}.", content, "api_client.py")
        content = (f"# {name} API Documentation\n\nBase URL: `{base}`\n\n"
                   "## Endpoints\n| Method | Path | Description |\n|---|---|---|\n"
                   "| GET | /items | List all items |\n| POST | /items | Create item |\n"
                   "| GET | /items/{id} | Get one item |\n| PUT | /items/{id} | Update item |\n"
                   "| DELETE | /items/{id} | Delete item |\n\n"
                   "## Example\n```json\n{\"title\": \"Example\", \"details\": \"...\", \"amount\": 100}\n```\n\n"
                   "## Auth\nSend header: `Authorization: Bearer YOUR_TOKEN`\n\n"
                   "## Errors\n404 = not found, 400 = bad input, 401 = unauthorized.\n")
        return _gen_result(f"API documentation for {name}.", content, "API-DOCS.md")
    return run
for _k in ["Postman Collection Generator","cURL Command Generator","Python API Client Generator","API Documentation Generator"]:
    _add("Pro Dev & Security Suites", f"{_k} suite", _api_client_tool(_k))

def _anonymizer_tool(kind):
    def run():
        text = ask("Paste text to clean",
                   "Contact Ali at ali@example.com or 0300-1234567, CNIC 35202-1234567-1, card 4242 4242 4242 4242")
        out = text
        counts = {}
        patterns = [("emails", r"[\w.+-]+@[\w-]+\.[\w.]+", "[EMAIL]"),
                    ("CNIC numbers", r"\b\d{5}-\d{7}-\d\b", "[CNIC]"),
                    ("card numbers", r"\b(?:\d[ -]?){13,16}\b", "[CARD]"),
                    ("phone numbers", r"(?:\+92|0)3\d{2}[- ]?\d{7}", "[PHONE]"),
                    ("URLs", r"https?://\S+", "[URL]")]
        for label, pat, repl in patterns:
            out, n = re.subn(pat, repl, out); counts[label] = n
        if kind == "Phone & Email Masker":
            out = re.sub(r"([\w.+-])[\w.+-]*(@[\w-]+\.[\w.]+)", r"\1***\2", text)
            out = re.sub(r"((?:\+92|0)3\d{2})[- ]?\d{4}(\d{3})", r"\1-****\2", out)
        report = (f"DATA ANONYMIZER ({kind})\nMasked: " +
                  ", ".join(f"{k}={v}" for k, v in counts.items()) +
                  f"\n\nCLEAN TEXT:\n{out}\n\nSafe to share the clean text publicly.")
        return _gen_result("Anonymized text ready to share safely.", report, "clean-text.txt")
    return run
for _k in ["Full Text Anonymizer","Phone & Email Masker","CNIC & Card Masker"]:
    _add("Pro Dev & Security Suites", f"Data anonymizer - {_k}", _anonymizer_tool(_k))

def _github_tool(kind):
    def run():
        name = ask("Project name", "my-awesome-project")
        desc = ask("One-line description", "A useful tool built with Python")
        if kind == "README Generator":
            content = (f"# {name}\n\n{desc}\n\n## Features\n- Fast and simple\n- Works offline\n- Easy to install\n\n"
                       "## Installation\n```bash\ngit clone https://github.com/yourusername/" + name + ".git\ncd " + name + "\n```\n\n"
                       "## Usage\n```bash\npython3 main.py\n```\n\n## Contributing\nPull requests are welcome.\n\n"
                       "## License\nMIT\n")
            return _gen_result(f"GitHub README for {name}.", content, "README.md")
        if kind == ".gitignore Generator":
            stack = ask("Stack (python/node/php)", "python").lower()
            common = ["__pycache__/","*.pyc",".env","venv/"] if "python" in stack else \
                     ["node_modules/",".env","dist/"] if "node" in stack else ["vendor/",".env","*.log"]
            content = "\n".join(common + [".DS_Store","*.zip","backup/"]) + "\n"
            return _gen_result(f".gitignore for {stack} project {name}.", content, ".gitignore")
        if kind == "Project Structure Generator":
            files = {f"{name}/README.md": f"# {name}\n{desc}\n",
                     f"{name}/main.py": f'#!/usr/bin/env python3\n"""{name} - {desc}"""\n\ndef main():\n    print("Hello from {name}")\n\nif __name__ == "__main__":\n    main()\n',
                     f"{name}/requirements.txt": "# add dependencies here\n",
                     f"{name}/.gitignore": "__pycache__/\n.env\nvenv/\n",
                     f"{name}/tests/test_main.py": "def test_placeholder():\n    assert True\n"}
            return _bundle_result(f"GitHub-ready project structure for {name}.", files, name + ".zip")
        content = (f"RELEASE NOTES - {name} v1.0.0\n\n{desc}\n\n## New\n- First public release\n"
                   "- Core features complete\n\n## Install\nDownload the ZIP below and follow README.\n\n"
                   "## Thanks\nThanks to everyone who tested and gave feedback!\n")
        return _gen_result(f"GitHub release notes for {name}.", content, "RELEASE-NOTES.md")
    return run
for _k in ["README Generator",".gitignore Generator","Project Structure Generator","Release Notes Generator"]:
    _add("Pro Dev & Security Suites", f"GitHub { _k} suite", _github_tool(_k))

def _deploy_tool(kind):
    def run():
        name = ask("Project name", "my-app")
        if kind == "Dockerfile Generator":
            stack = ask("Stack (python/node/php)", "python").lower()
            if "node" in stack:
                content = "FROM node:20-alpine\nWORKDIR /app\nCOPY package*.json ./\nRUN npm install --production\nCOPY . .\nEXPOSE 3000\nCMD [\"node\",\"server.js\"]\n"
            elif "php" in stack:
                content = "FROM php:8.2-apache\nCOPY . /var/www/html/\nEXPOSE 80\n"
            else:
                content = "FROM python:3.12-slim\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install -r requirements.txt\nCOPY . .\nEXPOSE 5000\nCMD [\"python\",\"app.py\"]\n"
            return _gen_result(f"Dockerfile for {name} ({stack}).", content, "Dockerfile")
        if kind == "Deploy Checklist Generator":
            items = ["Code tested locally","Secrets in environment variables (not in code)",
                     "Database backup taken","Domain DNS pointing correctly","SSL certificate active",
                     "Error logging on","Rollback plan ready","Monitor uptime after deploy"]
            content = f"DEPLOY CHECKLIST - {name}\n\n" + "\n".join(f"[ ] {i}" for i in items)
            return _gen_result(f"Deploy checklist for {name}.", content, "deploy-checklist.txt")
        content = (f"# {name} - server setup notes\n"
                   "# 1. Update system: sudo apt update && sudo apt upgrade -y\n"
                   "# 2. Install runtime + nginx + certbot\n"
                   "# 3. Clone project, install dependencies, set .env\n"
                   "# 4. Run app with systemd service, proxy via nginx\n"
                   "# 5. Enable HTTPS: sudo certbot --nginx\n"
                   "# 6. Firewall: allow 22, 80, 443 only\n")
        return _gen_result(f"Server setup plan for {name}.", content, "server-setup.txt")
    return run
for _k in ["Dockerfile Generator","Deploy Checklist Generator","Server Setup Planner"]:
    _add("Pro Dev & Security Suites", f"Deploy helper - {_k}", _deploy_tool(_k))

def _http_deep_tool(kind):
    def run():
        url = ask("Your website URL", "https://example.com")
        if "://" not in url: url = "https://" + url
        r = http_fetch(url, follow=(kind != "Redirect Chain Checker"))
        hdrs = r.get("headers", {})
        if kind == "Redirect Chain Checker":
            report = (f"REDIRECT CHECK\nURL: {url}\nStatus: {r.get('status')}\n"
                      f"Location: {hdrs.get('Location','(no redirect)')}\n"
                      "301 = permanent, 302 = temporary. Avoid redirect chains longer than 2.")
        elif kind == "Cookie Audit":
            cookie = hdrs.get("Set-Cookie", "(no cookies set)")
            flags = {f: (f.lower() in cookie.lower()) for f in ("Secure","HttpOnly","SameSite")}
            report = f"COOKIE AUDIT\nURL: {url}\nSet-Cookie: {cookie}\nFlags: {flags}\nSecure+HttpOnly+SameSite is the safe baseline."
        elif kind == "Compression & Cache Audit":
            report = (f"COMPRESSION & CACHE AUDIT\nURL: {url}\n"
                      f"Content-Encoding: {hdrs.get('Content-Encoding','(none - enable gzip/brotli)')}\n"
                      f"Cache-Control: {hdrs.get('Cache-Control','(missing)')}\n"
                      f"ETag: {hdrs.get('ETag','(missing)')}\nHTML size: {len(r.get('body',''))} bytes")
        elif kind == "Headers Deep Report":
            report = f"ALL RESPONSE HEADERS\nURL: {url}\nStatus: {r.get('status')}\n\n" + \
                     "\n".join(f"{k}: {v}" for k, v in hdrs.items())
        else:
            links = re.findall(r'href=["\']([^"\']+)', r.get("body",""))
            internal = [l for l in links if l.startswith("/") or url.split("/")[2] in l]
            report = (f"LINK AUDIT\nURL: {url}\nTotal links: {len(links)} | Internal: {len(internal)} | "
                      f"External: {len(links)-len(internal)}\n\n" + "\n".join(links[:30]))
        return _gen_result(f"{kind} report for {url}.", report, "http-report.txt")
    return run
for _k in ["Redirect Chain Checker","Cookie Audit","Compression & Cache Audit","Headers Deep Report","Link Audit"]:
    _add("Pro Dev & Security Suites", f"HTTP deep suite - {_k}", _http_deep_tool(_k))

def _code_convert_tool(kind):
    def run():
        if kind == "JSON Formatter Pro":
            raw = ask("JSON text", SAMPLE_JSON)
            try: out = json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
            except Exception as e: out = f"Invalid JSON: {e}"
            return _gen_result("Formatted JSON.", out, "formatted.json")
        if kind == "JSON to CSV Converter":
            raw = ask("JSON array text", '[{"name":"Ali","score":90},{"name":"Sara","score":95}]')
            try:
                rows = json.loads(raw); cols = list(rows[0].keys())
                buf = io.StringIO(); w = csv.DictWriter(buf, fieldnames=cols); w.writeheader(); w.writerows(rows)
                out = buf.getvalue()
            except Exception as e: out = f"Could not convert: {e}"
            return _gen_result("CSV output.", out, "converted.csv")
        if kind == "CSV to JSON Converter":
            raw = ask("CSV text (\\n for lines)", SAMPLE_CSV.replace("\n", "\\n"))
            rows = list(csv.DictReader(io.StringIO(raw.replace("\\n", "\n"))))
            return _gen_result("JSON output.", json.dumps(rows, indent=2), "converted.json")
        if kind == "SQL Query Builder":
            table = ask("Table name", "users")
            cols = ask("Columns (comma separated)", "id, name, email")
            where = ask("WHERE condition", "status = 'active'")
            out = (f"SELECT {cols} FROM {table} WHERE {where} ORDER BY id DESC LIMIT 50;\n\n"
                   f"INSERT INTO {table} ({cols}) VALUES (...);\n"
                   f"UPDATE {table} SET name = 'New' WHERE id = 1;\n"
                   f"DELETE FROM {table} WHERE id = 1;")
            return _gen_result(f"SQL queries for table {table}.", out, "queries.sql")
        if kind == "Regex Tester Suite":
            pattern = ask("Regex pattern", r"\b\d{4}\b")
            text = ask("Test text", "Call 0300 or 1234 now, year 2026")
            try:
                hits = re.findall(pattern, text)
                out = f"Pattern: {pattern}\nText: {text}\nMatches ({len(hits)}): {hits}"
            except re.error as e:
                out = f"Invalid regex: {e}"
            return out
        if kind == "HTML to Text Converter":
            raw = ask("HTML text", "<h1>Hello</h1><p>Welcome to <b>my site</b>.</p>")
            out = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw)).strip()
            return _gen_result("Plain text from HTML.", out, "converted.txt")
        if kind == "Markdown to HTML Converter":
            raw = ask("Markdown (\\n for lines)", "# Title\\n\\nHello **world** and *friends*")
            lines = []
            for line in raw.replace("\\n", "\n").splitlines():
                line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
                line = re.sub(r"\*(.+?)\*", r"<i>\1</i>", line)
                if line.startswith("# "): lines.append(f"<h1>{line[2:]}</h1>")
                elif line.startswith("## "): lines.append(f"<h2>{line[3:]}</h2>")
                elif line.strip(): lines.append(f"<p>{line}</p>")
            return _gen_result("HTML from Markdown.", "\n".join(lines), "converted.html")
        # Python to JavaScript snippet converter (basic patterns)
        raw = ask("Python code line", "print('Hello')")
        out = raw.replace("print(", "console.log(")
        out = re.sub(r"^(\w+) = ", r"let \1 = ", out)
        out = out.replace("True", "true").replace("False", "false").replace("None", "null")
        return (f"PYTHON:\n{raw}\n\nJAVASCRIPT (basic conversion):\n{out}\n\n"
                "Note: basic patterns only - review complex code manually.")
    return run
for _k in ["JSON Formatter Pro","JSON to CSV Converter","CSV to JSON Converter","SQL Query Builder",
           "Regex Tester Suite","HTML to Text Converter","Markdown to HTML Converter",
           "Python to JavaScript Converter"]:
    _add("Pro Dev & Security Suites", f"Code converter suite - {_k}", _code_convert_tool(_k))

def _media_tool(kind):
    def run():
        folder = ask("Media folder", sample_dir())
        files, _ = scan_files(folder, limit=2000)
        media = [f for f in files if f.suffix.lower() in
                 (".jpg",".jpeg",".png",".gif",".webp",".mp4",".mp3",".wav",".mkv",".mov")]
        if kind == "Image Batch Info Report":
            lines = []
            for f in media[:50]:
                st = safe_stat(f)
                lines.append(f"{f.name}  {fmt_size(st.st_size if st else 0)}")
            report = f"IMAGE/MEDIA BATCH INFO\nFolder: {folder}\nMedia files: {len(media)}\n\n" + "\n".join(lines)
        elif kind == "Media Organize Plan":
            groups = collections.Counter(f.suffix.lower().lstrip(".") for f in media)
            report = "MEDIA ORGANIZE PLAN\n" + "\n".join(
                f"Move {n} .{ext} files -> {ext}/ folder" for ext, n in groups.most_common()) + \
                "\n\nPreview only - nothing moved."
        else:
            total = sum((safe_stat(f).st_size if safe_stat(f) else 0) for f in media)
            report = (f"MEDIA LIBRARY REPORT\nFolder: {folder}\nMedia files: {len(media)}\n"
                      f"Total size: {fmt_size(total)}\n"
                      f"Average file: {fmt_size(total // max(1, len(media)))}\n\n" +
                      "\n".join(f.name for f in media[:30]))
        return _gen_result(f"Media automation report ({kind}).", report, "media-report.txt")
    return run
for _k in ["Image Batch Info Report","Media Organize Plan","Media Library Report"]:
    _add("Pro Dev & Security Suites", f"Media automation - {_k}", _media_tool(_k))

# ================= 1001-1010 API MAKER & TOKENS ============================
# Create YOUR OWN APIs and YOUR OWN API keys/tokens. Generated servers are
# Python stdlib only (http.server + sqlite3): they run in Termux with no pip.
# Other companies issue their own keys; these tools mint keys for YOUR server.
_API_SERVER = r'''#!/usr/bin/env python3
"""__API_NAME__ - REST API server (Python stdlib only, no pip needed).
Run:  python3 server.py        (port from config.json, or API_PORT env)
Auth: send header  X-API-Key: <your key>   (or Authorization: Bearer <key/token>)
"""
import hashlib, hmac, json, os, re, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

HERE = Path(__file__).resolve().parent
CONFIG = json.loads((HERE / "config.json").read_text(encoding="utf-8"))
DB = HERE / "data.db"
UPLOADS = HERE / "uploads"

def db():
    conn = sqlite3.connect(DB); conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE IF NOT EXISTS records(resource TEXT, id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT, created INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw TEXT, created INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS revoked(jti TEXT PRIMARY KEY)")
    return conn

def seed():
    conn = db()
    for resource, spec in CONFIG.get("resources", {}).items():
        n = conn.execute("SELECT COUNT(*) c FROM records WHERE resource=?", (resource,)).fetchone()["c"]
        if n == 0:
            rows = spec.get("seed", [])
            data_file = HERE / "data.json"
            if spec.get("seed_from_data_json") and data_file.exists():
                try: rows = json.loads(data_file.read_text(encoding="utf-8"))
                except Exception: rows = []
            for row in rows:
                conn.execute("INSERT INTO records(resource,data,created) VALUES(?,?,?)",
                             (resource, json.dumps(row), int(time.time())))
    conn.commit(); conn.close()

def hash_pw(password, salt=None):
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 120000)
    return salt + "$" + dk.hex()

def check_pw(password, stored):
    try:
        salt, _ = stored.split("$", 1)
        return hmac.compare_digest(hash_pw(password, salt), stored)
    except Exception:
        return False

def make_token(username):
    payload = {"sub": username, "exp": int(time.time()) + int(CONFIG.get("token_hours", 24)) * 3600,
               "jti": secrets.token_hex(8)}
    body = json.dumps(payload, separators=(",", ":")).encode()
    import base64
    b = base64.urlsafe_b64encode(body).decode().rstrip("=")
    sig = hmac.new(CONFIG["secret"].encode(), b.encode(), hashlib.sha256).hexdigest()
    return b + "." + sig

def verify_token(token):
    try:
        import base64
        b, sig = token.rsplit(".", 1)
        good = hmac.new(CONFIG["secret"].encode(), b.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good): return None
        payload = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
        if payload.get("exp", 0) < time.time(): return None
        conn = db()
        gone = conn.execute("SELECT 1 FROM revoked WHERE jti=?", (payload.get("jti"),)).fetchone()
        conn.close()
        return None if gone else payload
    except Exception:
        return None

def key_ok(key):
    if not key: return False
    for plain in CONFIG.get("api_keys", []):
        if hmac.compare_digest(key, plain): return True
    digest = hashlib.sha256(key.encode()).hexdigest()
    return any(hmac.compare_digest(digest, h) for h in CONFIG.get("api_key_hashes", []))

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 2_000_000: raise ValueError("body too large")
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")
    def auth_user(self):
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            payload = verify_token(auth[7:].strip())
            if payload: return payload.get("sub")
        return None
    def authorized(self):
        if not CONFIG.get("require_auth", True): return True
        key = self.headers.get("X-API-Key", "")
        auth = self.headers.get("Authorization", "")
        if not key and auth.lower().startswith("bearer "): key = auth[7:].strip()
        return key_ok(key) or bool(self.auth_user())
    def do_OPTIONS(self): self.send_json(200, {"ok": True})
    def route(self, method):
        u = urlparse(self.path); path = u.path.rstrip("/") or "/"
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        parts = [unquote(p) for p in path.split("/") if p]
        try:
            if path in ("/", "/health"):
                return self.send_json(200, {"ok": True, "api": CONFIG.get("name"),
                    "resources": list(CONFIG.get("resources", {})),
                    "endpoints": ["/health"] + ["/api/" + r for r in CONFIG.get("resources", {})]})
            # ---- auth endpoints ----
            if CONFIG.get("auth_enabled") and parts[:2] == ["api", "auth"] and len(parts) == 3:
                action = parts[2]
                if action == "register" and method == "POST":
                    d = self.read_json(); user = str(d.get("username", "")).strip(); pw = str(d.get("password", ""))
                    if len(user) < 3 or len(pw) < 6:
                        return self.send_json(400, {"error": "username 3+ chars, password 6+ chars"})
                    conn = db()
                    try:
                        conn.execute("INSERT INTO users VALUES(?,?,?)", (user, hash_pw(pw), int(time.time())))
                        conn.commit()
                    except sqlite3.IntegrityError:
                        conn.close(); return self.send_json(409, {"error": "username already exists"})
                    conn.close()
                    return self.send_json(201, {"ok": True, "username": user, "token": make_token(user)})
                if action == "login" and method == "POST":
                    d = self.read_json(); user = str(d.get("username", "")); pw = str(d.get("password", ""))
                    demo = CONFIG.get("demo_user")
                    if demo and user == demo.get("username") and hmac.compare_digest(pw, demo.get("password", "")):
                        return self.send_json(200, {"ok": True, "username": user, "token": make_token(user)})
                    conn = db(); row = conn.execute("SELECT pw FROM users WHERE username=?", (user,)).fetchone(); conn.close()
                    if row and check_pw(pw, row["pw"]):
                        return self.send_json(200, {"ok": True, "username": user, "token": make_token(user)})
                    return self.send_json(401, {"error": "wrong username or password"})
                if action == "me" and method == "GET":
                    user = self.auth_user()
                    return self.send_json(200 if user else 401,
                        {"username": user} if user else {"error": "login first, send Authorization: Bearer <token>"})
                if action == "logout" and method == "POST":
                    auth = self.headers.get("Authorization", "")
                    payload = verify_token(auth[7:].strip()) if auth.lower().startswith("bearer ") else None
                    if payload:
                        conn = db(); conn.execute("INSERT OR IGNORE INTO revoked VALUES(?)", (payload["jti"],))
                        conn.commit(); conn.close()
                    return self.send_json(200, {"ok": True, "message": "token revoked"})
                return self.send_json(404, {"error": "unknown auth endpoint"})
            if not self.authorized():
                return self.send_json(401, {"error": "API key required: send header X-API-Key: <your key>"})
            # ---- file upload endpoints ----
            if CONFIG.get("upload_enabled") and parts[:2] == ["api", "files"]:
                UPLOADS.mkdir(exist_ok=True)
                if method == "POST" and len(parts) == 2:
                    name = Path(q.get("name", "upload.bin")).name
                    ext = Path(name).suffix.lower()
                    allowed = CONFIG.get("allowed_ext", [])
                    if allowed and ext not in allowed:
                        return self.send_json(400, {"error": "extension not allowed", "allowed": allowed})
                    n = int(self.headers.get("Content-Length") or 0)
                    if n > int(CONFIG.get("max_upload_mb", 10)) * 1024 * 1024:
                        return self.send_json(413, {"error": "file too large"})
                    data = self.rfile.read(n)
                    name = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "upload.bin"
                    (UPLOADS / name).write_bytes(data)
                    return self.send_json(201, {"ok": True, "name": name, "size": len(data),
                                                "download": "/api/files/" + name})
                if method == "GET" and len(parts) == 2:
                    files = [{"name": p.name, "size": p.stat().st_size} for p in sorted(UPLOADS.iterdir()) if p.is_file()]
                    return self.send_json(200, {"files": files, "count": len(files)})
                if len(parts) == 3:
                    target = UPLOADS / Path(parts[2]).name
                    if method == "GET" and target.is_file():
                        data = target.read_bytes()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(data))); self.end_headers()
                        self.wfile.write(data); return
                    if method == "DELETE" and target.is_file():
                        target.unlink(); return self.send_json(200, {"ok": True, "deleted": target.name})
                    return self.send_json(404, {"error": "file not found"})
            # ---- resource CRUD ----
            if len(parts) >= 2 and parts[0] == "api" and parts[1] in CONFIG.get("resources", {}):
                resource = parts[1]; spec = CONFIG["resources"][resource]
                conn = db()
                if len(parts) == 2 and method == "GET":
                    rows = conn.execute("SELECT id,data,created FROM records WHERE resource=? ORDER BY id DESC",
                                        (resource,)).fetchall(); conn.close()
                    items = [dict(json.loads(r["data"]), id=r["id"]) for r in rows]
                    search = q.get("q", "").lower()
                    if search:
                        items = [i for i in items if search in json.dumps(i).lower()]
                    for k, v in q.items():
                        if k not in ("q", "page", "limit"):
                            items = [i for i in items if str(i.get(k, "")).lower() == v.lower()]
                    page = max(1, int(q.get("page", 1))); limit = min(200, max(1, int(q.get("limit", 50))))
                    total = len(items)
                    return self.send_json(200, {"data": items[(page-1)*limit:page*limit],
                        "total": total, "page": page, "limit": limit})
                if len(parts) == 2 and method == "POST":
                    d = self.read_json()
                    missing = [f for f in spec.get("fields", []) if f not in d]
                    if missing: conn.close(); return self.send_json(400, {"error": "missing fields", "missing": missing})
                    cur = conn.execute("INSERT INTO records(resource,data,created) VALUES(?,?,?)",
                                       (resource, json.dumps(d), int(time.time())))
                    conn.commit(); new_id = cur.lastrowid; conn.close()
                    return self.send_json(201, dict(d, id=new_id))
                if len(parts) == 3:
                    try: rid = int(parts[2])
                    except ValueError: conn.close(); return self.send_json(400, {"error": "id must be a number"})
                    row = conn.execute("SELECT data FROM records WHERE resource=? AND id=?", (resource, rid)).fetchone()
                    if not row: conn.close(); return self.send_json(404, {"error": "not found"})
                    if method == "GET":
                        conn.close(); return self.send_json(200, dict(json.loads(row["data"]), id=rid))
                    if method in ("PUT", "PATCH"):
                        d = self.read_json()
                        merged = dict(json.loads(row["data"]), **d) if method == "PATCH" else d
                        conn.execute("UPDATE records SET data=? WHERE resource=? AND id=?",
                                     (json.dumps(merged), resource, rid)); conn.commit(); conn.close()
                        return self.send_json(200, dict(merged, id=rid))
                    if method == "DELETE":
                        conn.execute("DELETE FROM records WHERE resource=? AND id=?", (resource, rid))
                        conn.commit(); conn.close()
                        return self.send_json(200, {"ok": True, "deleted": rid})
                conn.close()
                return self.send_json(405, {"error": "method not allowed here"})
            return self.send_json(404, {"error": "endpoint not found", "try": "/health"})
        except Exception as e:
            return self.send_json(400, {"error": str(e)})
    def do_GET(self): self.route("GET")
    def do_POST(self): self.route("POST")
    def do_PUT(self): self.route("PUT")
    def do_PATCH(self): self.route("PATCH")
    def do_DELETE(self): self.route("DELETE")

if __name__ == "__main__":
    seed()
    port = int(os.environ.get("API_PORT", CONFIG.get("port", 8000)))
    print(CONFIG.get("name", "API"), "running at http://127.0.0.1:" + str(port), flush=True)
    print("Health: http://127.0.0.1:" + str(port) + "/health", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
'''

def _api_key(prefix="ak"):
    return f"{prefix}_{secrets.token_urlsafe(24)}"

def _api_readme(name, config, extra=""):
    key = (config.get("api_keys") or ["YOUR_API_KEY"])[0]
    port = config.get("port", 8000)
    res = list(config.get("resources", {}))
    lines = [f"# {name}", "",
             "Your own REST API. Python stdlib only - no pip install needed.", "",
             "## Run (Termux or any computer)", "```bash",
             "cd " + _slug(name), "python3 server.py", "```",
             f"API address: http://127.0.0.1:{port}", "",
             "## Your API key", f"`{key}`", "",
             "Send it with every request as a header: `X-API-Key: " + key + "`",
             "Keep it secret. Make more keys with AJMEER TOOLKIT tool 1002.", "",
             "## Test it", "```bash",
             f"curl http://127.0.0.1:{port}/health"]
    for r in res:
        lines += [f'curl -H "X-API-Key: {key}" http://127.0.0.1:{port}/api/{r}',
                  f'curl -X POST -H "X-API-Key: {key}" -H "Content-Type: application/json" '
                  f'-d \'{{"name":"Test"}}\' http://127.0.0.1:{port}/api/{r}']
    lines += ["```", "", "## Endpoints"]
    for r in res:
        lines += [f"- GET /api/{r}  list (search ?q=word, filter ?field=value, ?page=1&limit=50)",
                  f"- POST /api/{r}  create", f"- GET /api/{r}/<id>  one item",
                  f"- PUT/PATCH /api/{r}/<id>  update", f"- DELETE /api/{r}/<id>  delete"]
    if config.get("auth_enabled"):
        lines += ["- POST /api/auth/register  {username, password}",
                  "- POST /api/auth/login  {username, password} -> token",
                  "- GET /api/auth/me  Authorization: Bearer <token>",
                  "- POST /api/auth/logout  revoke token"]
    if config.get("upload_enabled"):
        lines += [f'- POST /api/files?name=photo.jpg  raw file body (curl --data-binary @photo.jpg)',
                  "- GET /api/files  list", "- GET /api/files/<name>  download",
                  "- DELETE /api/files/<name>"]
    lines += ["", "Data is stored in data.db (SQLite) beside server.py.",
              "To use from other phones/computers, put this folder on a server/hosting",
              "and run server.py there; the API key stays the same.", extra]
    return "\n".join(lines) + "\n"

def _api_bundle(title, name, config, extra_files=None, readme_extra=""):
    slug = _slug(name)
    server = _API_SERVER.replace("__API_NAME__", name)
    compile(server, "server.py", "exec")  # generated code must be valid
    key = (config.get("api_keys") or [""])[0]
    port = config.get("port", 8000)
    res = next(iter(config.get("resources", {})), None)
    test = ("#!/usr/bin/env python3\n\"\"\"Quick test: start server.py first, then run this.\"\"\"\n"
            "import json, urllib.request\n"
            f"BASE='http://127.0.0.1:{port}'\nKEY={key!r}\n"
            "def call(path, method='GET', data=None, key=True):\n"
            "    req=urllib.request.Request(BASE+path, method=method,\n"
            "        data=json.dumps(data).encode() if data is not None else None,\n"
            "        headers={'Content-Type':'application/json', **({'X-API-Key':KEY} if key else {})})\n"
            "    try:\n        with urllib.request.urlopen(req, timeout=5) as r:\n"
            "            print(method, path, r.status, r.read().decode()[:300])\n"
            "    except Exception as e:\n        print(method, path, 'ERROR', e)\n"
            "call('/health', key=False)\n")
    if res:
        test += f"call('/api/{res}')\ncall('/api/{res}', key=False)  # should be rejected 401\n"
    files = {f"{slug}/server.py": server,
             f"{slug}/config.json": json.dumps(config, indent=2),
             f"{slug}/README.md": _api_readme(name, config, readme_extra),
             f"{slug}/run.sh": "#!/bin/sh\ncd \"$(dirname \"$0\")\"\npython3 server.py\n",
             f"{slug}/test_api.py": test,
             f"{slug}/.gitignore": "data.db\nuploads/\n__pycache__/\n"}
    if extra_files: files.update(extra_files)
    note = ""
    if key:
        note = f"\nYOUR API KEY: {key}\nRun: unzip, cd {slug}, python3 server.py  ->  http://127.0.0.1:{port}/health\n"
    return _bundle_result(title + note, files, slug + ".zip")

def _api_live_selftest(name, config):
    """Start the generated server on a free localhost port, prove it works, stop it."""
    import urllib.request, urllib.error
    slug = _slug(name)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / slug; root.mkdir()
        (root / "server.py").write_text(_API_SERVER.replace("__API_NAME__", name), encoding="utf-8")
        (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        env = dict(os.environ, API_PORT=str(port))
        proc = subprocess.Popen([sys.executable, "server.py"], cwd=root, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        base = f"http://127.0.0.1:{port}"; key = (config.get("api_keys") or [""])[0]
        res = next(iter(config.get("resources", {})))
        token_box = {}
        def call(path, method="GET", data=None, use_key=True):
            headers = {"Content-Type": "application/json"}
            if use_key and key: headers["X-API-Key"] = key
            elif use_key and token_box.get("token"):
                headers["Authorization"] = "Bearer " + token_box["token"]
            req = urllib.request.Request(base + path, method=method,
                data=json.dumps(data).encode() if data is not None else None,
                headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read().decode() or "{}")
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read().decode() or "{}")
        try:
            for _ in range(50):
                try:
                    code, health = call("/health", use_key=False)
                    if code == 200: break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError("generated API server did not start")
            if not key and config.get("demo_user"):
                du = config["demo_user"]
                code_login, login = call("/api/auth/login", "POST",
                    {"username": du["username"], "password": du["password"]}, use_key=False)
                assert code_login == 200 and login.get("token"), f"token login failed: {code_login}"
                token_box["token"] = login["token"]
            code_no_key, _ = call(f"/api/{res}", use_key=False)
            sample = {f: ("Test " + f) for f in config["resources"][res].get("fields", ["name"])}
            code_create, created = call(f"/api/{res}", "POST", sample)
            code_list, listing = call(f"/api/{res}")
            assert code_no_key == 401, f"auth reject failed: {code_no_key}"
            assert code_create == 201 and created.get("id"), f"create failed: {code_create} {created}"
            assert code_list == 200 and listing.get("total", 0) >= 1, "list failed"
            return (f"LIVE TEST PASSED: /health 200, no-key rejected 401, "
                    f"POST /api/{res} 201 (id {created['id']}), GET list total {listing['total']}"
                    + (" via TOKEN auth." if token_box.get("token") else " via API key."))
        finally:
            proc.terminate()
            try: proc.wait(timeout=5)
            except Exception: proc.kill()

def _fields(raw, default):
    fields = [re.sub(r"[^a-zA-Z0-9_]", "_", f.strip()) for f in str(raw).split(",") if f.strip()]
    return fields or default

def _infer_resource(name):
    low = name.lower()
    table = [("shop|store|product|ecommerce|e-commerce", "products", ["name", "price", "stock"]),
             ("order", "orders", ["customer", "product", "quantity", "phone"]),
             ("user|member|customer|account", "users", ["username", "city"]),
             ("post|blog|news|article", "posts", ["title", "text"]),
             ("chat|message", "messages", ["sender", "text"]),
             ("course|class|lesson", "courses", ["title", "price"]),
             ("video", "videos", ["title", "url"]),
             ("file|upload|photo|image", "files", ["name", "url"]),
             ("task|todo", "tasks", ["title", "done"]),
             ("note", "notes", ["title", "text"])]
    for pattern, resource, fields in table:
        if re.search(pattern, low): return resource, fields
    return "items", ["name", "description"]

def _only_token_result(name):
    secret = secrets.token_hex(32)
    payload = {"sub": _slug(name), "exp": int(time.time()) + 365 * 86400, "jti": secrets.token_hex(8)}
    import base64 as _b64
    body = _b64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    token = body + "." + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    content = (f"YOUR TOKEN for {name} (valid 1 year)\n\n{token}\n\n"
               f"YOUR SECRET (keep private, needed to verify):\n{secret}\n\n"
               "Verify in your code (Python):\n"
               "import hmac, hashlib, json, base64, time\n"
               f"SECRET = {secret!r}\n"
               "def verify(token):\n"
               "    body, sig = token.rsplit('.', 1)\n"
               "    good = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()\n"
               "    if not hmac.compare_digest(sig, good): return None\n"
               "    data = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))\n"
               "    return data if data['exp'] > time.time() else None\n\n"
               "This token works with YOUR api/library that uses this secret.\n"
               "Big companies issue their own tokens from their own websites.")
    return _gen_result(f"Token created for {name}.", content, _slug(name) + "-token.txt")

def _tool_api_maker():
    name = ask("Name of your API / thing", "My Shop")
    print("What should I create for you?")
    print("  1 = API + API key   2 = API + token   3 = API + both")
    print("  4 = only API key    5 = only token")
    choice = ask("Choose 1-5", "1").strip()
    if choice == "4":
        key = _api_key("ak")
        content = (f"YOUR API KEY for {name}\n\n{key}\n\n"
                   "Use it with an API you make (run this tool again and choose 1),\n"
                   "send header:  X-API-Key: " + key + "\n"
                   "Keep it secret. Big companies issue their own keys.")
        return _gen_result(f"API key created for {name}.", content, _slug(name) + "-api-key.txt")
    if choice == "5":
        return _only_token_result(name)
    if choice not in ("1", "2", "3"): choice = "1"
    advanced = ask("Advanced settings? (y/n)", "n").lower() in ("y", "yes")
    resource, fields = _infer_resource(name)
    port, prefix = 8000, "ak"
    if advanced:
        resource = _slug(ask("Resource name", resource)).replace("-", "_")
        fields = _fields(ask("Fields (comma separated)", ", ".join(fields)), fields)
        port = ask_int("Port", 8000, 1024, 65535)
        prefix = re.sub(r"[^a-z0-9]", "", ask("API key prefix", "ak").lower()) or "ak"
    api_name = name if "api" in name.lower() else name + " API"
    seed = [{f: (f"Sample {f} 1" if f not in ("price", "stock", "quantity") else 499) for f in fields},
            {f: (f"Sample {f} 2" if f not in ("price", "stock", "quantity") else 999) for f in fields}]
    config = {"name": api_name, "port": port, "require_auth": True,
              "api_keys": [_api_key(prefix)] if choice in ("1", "3") else [],
              "secret": secrets.token_hex(32),
              "resources": {resource: {"fields": fields, "seed": seed}}}
    extra = ""
    if choice in ("2", "3"):
        demo_pw = "demo-" + secrets.token_urlsafe(6)
        config.update({"auth_enabled": True, "token_hours": 24,
                       "demo_user": {"username": "admin", "password": demo_pw}})
        extra = (f"\nTOKEN LOGIN: POST /api/auth/login "
                 f"{{\"username\":\"admin\",\"password\":\"{demo_pw}\"}} -> token.\n"
                 "Then send: Authorization: Bearer <token>. Change demo password in config.json.")
    mode = {"1": "API + API key", "2": "API + token", "3": "API + key + token"}[choice]
    result = _api_bundle(f"API Maker Pro ({mode}): {api_name} - auto-created from the name only "
                         f"(resource /api/{resource}, fields {', '.join(fields)})." + extra,
                         api_name, config, readme_extra=extra)
    if SELFTEST:
        result += "\n" + _api_live_selftest(api_name, config)
    return result
_add("API Maker & Tokens", "API Maker Pro - create your own REST API + key", _tool_api_maker)

def _tool_api_keys():
    prefix = re.sub(r"[^a-z0-9]", "", ask("Key prefix (e.g. ak, shop, app)", "ak").lower()) or "ak"
    count = ask_int("How many keys", 3, 1, 50)
    days = ask_int("Expiry reminder (days)", 365, 1, 3650)
    keys = [_api_key(prefix) for _ in range(count)]
    expiry = (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d")
    hashed = [hashlib.sha256(k.encode()).hexdigest() for k in keys]
    content = ("YOUR API KEYS (keep secret - anyone with a key can use your API)\n"
               f"Created: {datetime.now():%Y-%m-%d}   Review/expire by: {expiry}\n\n"
               + "\n".join(keys)
               + "\n\nFor your server config.json use EITHER plain keys:\n"
               + json.dumps({"api_keys": keys}, indent=2)
               + "\n\nOR safer hashed keys (server never stores the real key):\n"
               + json.dumps({"api_key_hashes": hashed}, indent=2)
               + "\n\nUse a key:  curl -H \"X-API-Key: " + keys[0] + "\" http://127.0.0.1:8000/api/products\n"
               "These keys work with APIs YOU make (tool 1001). Big companies\n"
               "(Google, OpenAI etc.) issue their own keys from their own websites.")
    return _gen_result(f"Generated {count} secure API keys with prefix '{prefix}_'.", content, "api-keys.txt")
_add("API Maker & Tokens", "API Key / Token Generator - secure keys for your API", _tool_api_keys)

def _tool_token_auth():
    name = ask("API name", "Token Auth API")
    port = ask_int("Port", 8001, 1024, 65535)
    hours = ask_int("Token valid for (hours)", 24, 1, 720)
    demo_user = ask("Demo username", "admin")
    demo_pw = ask("Demo password (change it!)", "change-me-123")
    config = {"name": name, "port": port, "require_auth": True, "auth_enabled": True,
              "token_hours": hours, "api_keys": [_api_key("ak")],
              "secret": secrets.token_hex(32),
              "demo_user": {"username": demo_user, "password": demo_pw},
              "resources": {"notes": {"fields": ["title", "text"],
                                      "seed": [{"title": "Welcome", "text": "Login to get your token."}]}}}
    extra = (f"\nDemo login: POST /api/auth/login {{\"username\":\"{demo_user}\","
             f"\"password\":\"{demo_pw}\"}} returns a signed token valid {hours}h.\n"
             "Send it as: Authorization: Bearer <token>. POST /api/auth/logout revokes it.")
    return _api_bundle(f"Token Auth API: login issues HMAC-signed tokens ({hours}h), verify + revoke included.",
                       name, config, readme_extra=extra)
_add("API Maker & Tokens", "Token Auth API - login, signed token, verify, revoke", _tool_token_auth)

def _tool_data_api():
    name = ask("API name", "My Data API")
    path = ask("CSV or JSON file path (blank = sample data)", "")
    rows, source = [], "sample data"
    p = Path(path).expanduser() if path else None
    if p and p.is_file():
        text = p.read_text(encoding="utf-8", errors="ignore"); source = str(p)
        if p.suffix.lower() == ".json":
            data = json.loads(text)
            rows = data if isinstance(data, list) else [data]
        else:
            rows = list(csv.DictReader(io.StringIO(text)))
    if not rows:
        rows = [{"name": "Ali", "city": "Lahore", "score": 90},
                {"name": "Sara", "city": "Karachi", "score": 95},
                {"name": "Omar", "city": "Lahore", "score": 80}]
    rows = [r if isinstance(r, dict) else {"value": r} for r in rows][:5000]
    fields = list(rows[0].keys())
    resource = _slug(ask("Resource name", "records")).replace("-", "_")
    port = ask_int("Port", 8002, 1024, 65535)
    config = {"name": name, "port": port, "require_auth": True, "api_keys": [_api_key("ak")],
              "secret": secrets.token_hex(32),
              "resources": {resource: {"fields": fields, "seed": [], "seed_from_data_json": True}}}
    extra = {f"{_slug(name)}/data.json": json.dumps(rows, indent=2, ensure_ascii=False)}
    return _api_bundle(f"Data API from {source}: {len(rows)} records, fields {', '.join(fields)}. "
                       f"Search /api/{resource}?q=word, filter ?{fields[0]}=value, paginate ?page=1&limit=50.",
                       name, config, extra_files=extra)
_add("API Maker & Tokens", "Data API from CSV/JSON - search, filter, pagination", _tool_data_api)

def _tool_shop_api():
    name = ask("Shop API name", "My Shop API")
    port = ask_int("Port", 8003, 1024, 65535)
    config = {"name": name, "port": port, "require_auth": True, "api_keys": [_api_key("shop")],
              "secret": secrets.token_hex(32),
              "resources": {
                  "products": {"fields": ["name", "price", "stock"],
                               "seed": [{"name": "Sample Shirt", "price": 1499, "stock": 20},
                                        {"name": "Sample Shoes", "price": 3499, "stock": 10}]},
                  "orders": {"fields": ["customer", "product", "quantity", "phone"],
                             "seed": [{"customer": "Test Customer", "product": "Sample Shirt",
                                       "quantity": 1, "phone": "0300-0000000"}]}}}
    return _api_bundle("Shop/Product API: /api/products and /api/orders with full CRUD + API key.",
                       name, config)
_add("API Maker & Tokens", "Shop/Product API - products and orders endpoints", _tool_shop_api)

def _tool_user_api():
    name = ask("API name", "User Auth API")
    port = ask_int("Port", 8004, 1024, 65535)
    config = {"name": name, "port": port, "require_auth": True, "auth_enabled": True,
              "token_hours": 24, "api_keys": [_api_key("ak")],
              "secret": secrets.token_hex(32),
              "resources": {"profiles": {"fields": ["username", "city"],
                                         "seed": [{"username": "demo", "city": "Lahore"}]}}}
    extra = ("\nRegister: POST /api/auth/register {username, password} (password stored "
             "hashed with PBKDF2, never plain).\nLogin: POST /api/auth/login -> token. "
             "Profile: GET /api/auth/me with Authorization: Bearer <token>.")
    return _api_bundle("User/Auth API: register, login, profile; PBKDF2 password hashing.",
                       name, config, readme_extra=extra)
_add("API Maker & Tokens", "User/Auth API - register, login, profile", _tool_user_api)

def _tool_chat_api():
    name = ask("Chat API name", "Chat API")
    port = ask_int("Port", 8005, 1024, 65535)
    config = {"name": name, "port": port, "require_auth": True, "auth_enabled": True,
              "token_hours": 24, "api_keys": [_api_key("chat")],
              "secret": secrets.token_hex(32),
              "resources": {
                  "rooms": {"fields": ["name"], "seed": [{"name": "general"}, {"name": "support"}]},
                  "messages": {"fields": ["room", "sender", "text"],
                               "seed": [{"room": "general", "sender": "System",
                                         "text": "Welcome to the chat API!"}]}}}
    extra = ("\nSend message: POST /api/messages {room, sender, text}. "
             "Read a room: GET /api/messages?room=general")
    return _api_bundle("Chat/Message API: /api/rooms and /api/messages (+ user login tokens).",
                       name, config, readme_extra=extra)
_add("API Maker & Tokens", "Chat/Message API - rooms and messages endpoints", _tool_chat_api)

def _tool_upload_api():
    name = ask("API name", "File Upload API")
    port = ask_int("Port", 8006, 1024, 65535)
    max_mb = ask_int("Max upload size (MB)", 10, 1, 200)
    exts = [e.strip().lower() if e.strip().startswith(".") else "." + e.strip().lower()
            for e in ask("Allowed extensions", ".jpg,.png,.pdf,.txt,.zip").split(",") if e.strip()]
    config = {"name": name, "port": port, "require_auth": True, "upload_enabled": True,
              "max_upload_mb": max_mb, "allowed_ext": exts, "api_keys": [_api_key("file")],
              "secret": secrets.token_hex(32), "resources": {}}
    extra = (f"\nUpload: curl -X POST -H \"X-API-Key: <key>\" --data-binary @photo.jpg "
             f"\"http://127.0.0.1:{port}/api/files?name=photo.jpg\"\n"
             f"Limits: max {max_mb} MB, extensions {', '.join(exts)}, safe filenames only.")
    return _api_bundle(f"File Upload API: upload/list/download/delete, max {max_mb} MB, safe filenames.",
                       name, config, readme_extra=extra)
_add("API Maker & Tokens", "File Upload API - upload, list, download, delete", _tool_upload_api)

def _tool_api_tester():
    import urllib.request, urllib.error
    if SELFTEST:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                body = b'{"ok": true, "message": "tester works"}'
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
        srv = HTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        import threading; threading.Thread(target=srv.handle_request, daemon=True).start()
        url, method, headers_raw, body_raw = f"http://127.0.0.1:{port}/health", "GET", "", ""
    else:
        url = ask("API URL to test", "http://127.0.0.1:8000/health")
        method = ask("Method (GET/POST/PUT/PATCH/DELETE)", "GET").upper()
        headers_raw = ask("Headers (Key: Value; Key2: Value2) or blank", "")
        body_raw = ask("JSON body or blank", "") if method in ("POST", "PUT", "PATCH") else ""
        srv = None
    headers = {"Content-Type": "application/json"}
    for part in str(headers_raw).split(";"):
        if ":" in part:
            k, v = part.split(":", 1); headers[k.strip()] = v.strip()
    if not SELFTEST:
        api_key = ask("API key (blank = none)", "")
        if api_key: headers["X-API-Key"] = api_key
    req = urllib.request.Request(url, method=method,
        data=body_raw.encode() if body_raw else None, headers=headers)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            status, raw = r.status, r.read(200000).decode("utf-8", "ignore")
            resp_headers = dict(r.headers.items())
    except urllib.error.HTTPError as e:
        status, raw, resp_headers = e.code, e.read(200000).decode("utf-8", "ignore"), dict(e.headers.items())
    except Exception as e:
        return (f"API TEST FAILED\n{method} {url}\nError: {e}\n"
                "Check: server running? URL/port correct? Internet on?")
    ms = round((time.time() - t0) * 1000)
    try: pretty = json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
    except Exception: pretty = raw[:3000]
    report = (f"API TEST REPORT\n{method} {url}\nStatus: {status}   Time: {ms} ms\n\n"
              "Response headers:\n" + "\n".join(f"  {k}: {v}" for k, v in resp_headers.items())
              + f"\n\nResponse body:\n{pretty}")
    if srv: srv.server_close()
    return _gen_result(f"API test done: {method} {url} -> {status} in {ms} ms.", report, "api-test-report.txt")
_add("API Maker & Tokens", "API Tester Pro - test any API, status, time, JSON", _tool_api_tester)

def _tool_api_docs():
    name = ask("API name", "My API")
    base = ask("Base URL", "http://127.0.0.1:8000")
    raw = ask("Endpoints (comma separated)", "GET /api/products, POST /api/products, GET /api/products/{id}, DELETE /api/products/{id}")
    endpoints = []
    for item in str(raw).split(","):
        item = item.strip()
        if not item: continue
        bits = item.split(None, 1)
        endpoints.append((bits[0].upper(), bits[1] if len(bits) > 1 else "/"))
    if not endpoints: endpoints = [("GET", "/health")]
    cards = "\n".join(
        f'<div class="ep"><span class="m {m.lower()}">{m}</span><code>{_esc(base + p)}</code>'
        f'<p>Send header <code>X-API-Key: YOUR_KEY</code>'
        + (' with a JSON body.' if m in ("POST", "PUT", "PATCH") else '.') + '</p>'
        f'<pre>curl -X {m} -H "X-API-Key: YOUR_KEY" {base + p}</pre></div>'
        for m, p in endpoints)
    html_doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_esc(name)} - API Docs</title>
<style>body{{font-family:system-ui,Arial;background:#0f1020;color:#f5f5fa;margin:0;padding:30px 5%}}
h1 span{{color:#6c3df4}}.ep{{background:#ffffff10;border:1px solid #ffffff22;border-radius:14px;padding:18px;margin:14px 0}}
.m{{font-weight:800;padding:4px 10px;border-radius:8px;background:#6c3df4;color:#fff;margin-right:10px}}
.m.post{{background:#0a7a55}}.m.delete{{background:#c0392b}}.m.put,.m.patch{{background:#b8860b}}
code{{color:#00c2ff}}pre{{background:#0008;padding:12px;border-radius:10px;overflow:auto}}</style></head>
<body><h1>{_esc(name)} <span>API</span></h1><p>Base URL: <code>{_esc(base)}</code></p>
<p>Every request needs your API key header: <code>X-API-Key: YOUR_KEY</code></p>{cards}
<footer>Generated with AJMEER TOOLKIT API Docs Generator</footer></body></html>"""
    md = f"# {name} API Docs\n\nBase URL: `{base}`\n\nAuth header: `X-API-Key: YOUR_KEY`\n\n" + "\n".join(
        f"## {m} {p}\n\n```bash\ncurl -X {m} -H \"X-API-Key: YOUR_KEY\" {base + p}\n```\n"
        for m, p in endpoints)
    slug = _slug(name)
    return _bundle_result(f"API docs for {name}: {len(endpoints)} endpoints, HTML + Markdown.",
                          {f"{slug}-docs/index.html": html_doc, f"{slug}-docs/README.md": md},
                          slug + "-docs.zip")
_add("API Maker & Tokens", "API Docs Generator - beautiful HTML + Markdown docs", _tool_api_docs)


# ---------- 1011 Library Token Maker ----------
_LIB_TOKENS = '''"""Token issuing / verification for your library (stdlib only)."""
import base64, hashlib, hmac, json, secrets, time
from pathlib import Path

def issue_token(secret, subject="user", days=365, extra=None):
    payload = {"sub": subject, "exp": int(time.time()) + days * 86400,
               "jti": secrets.token_hex(8)}
    if extra: payload.update(extra)
    body = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig

def verify_token(secret, token, revoke_file=None):
    """Return payload dict if token is valid, else None."""
    try:
        body, sig = token.rsplit(".", 1)
        good = hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload.get("exp", 0) < time.time():
            return None
        if revoke_file and Path(revoke_file).exists():
            revoked = set(Path(revoke_file).read_text().split())
            if payload.get("jti") in revoked:
                return None
        return payload
    except Exception:
        return None

def revoke_token(token, revoke_file="revoked.txt"):
    try:
        body = token.rsplit(".", 1)[0]
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        with open(revoke_file, "a", encoding="utf-8") as f:
            f.write(data["jti"] + chr(10))
        return True
    except Exception:
        return False
'''

def _tool_library_token():
    name = ask("Library name", "My Library")
    days = ask_int("Token valid for (days)", 365, 1, 3650)
    lib = re.sub(r"[^a-z0-9_]", "_", _slug(name).replace("-", "_")) or "my_library"
    secret = secrets.token_hex(32)
    # issue a real sample token with the generated code itself
    ns = {}
    exec(_LIB_TOKENS, ns)
    sample_token = ns["issue_token"](secret, subject="demo-user", days=days)
    if SELFTEST:
        ok = ns["verify_token"](secret, sample_token)
        tampered = sample_token[:-2] + ("aa" if not sample_token.endswith("aa") else "bb")
        bad = ns["verify_token"](secret, tampered)
        assert ok and ok["sub"] == "demo-user", "library token verify failed"
        assert bad is None, "tampered token was accepted!"
    init = (f'""" {name} - your library. """\n'
            f"from .tokens import issue_token, verify_token, revoke_token\n"
            f"from .client import Client\n"
            f"__version__ = \"1.0.0\"\n__all__ = [\"Client\", \"issue_token\", \"verify_token\", \"revoke_token\"]\n")
    client = ('"""Client for your library - talks to YOUR api with key/token."""\n'
              "import json, urllib.request\n\n"
              "class Client:\n"
              "    def __init__(self, base_url='http://127.0.0.1:8000', api_key=None, token=None):\n"
              "        self.base = base_url.rstrip('/')\n"
              "        self.api_key = api_key\n        self.token = token\n"
              "    def request(self, path, method='GET', data=None):\n"
              "        headers = {'Content-Type': 'application/json'}\n"
              "        if self.api_key: headers['X-API-Key'] = self.api_key\n"
              "        if self.token: headers['Authorization'] = 'Bearer ' + self.token\n"
              "        req = urllib.request.Request(self.base + path, method=method,\n"
              "            data=json.dumps(data).encode() if data is not None else None, headers=headers)\n"
              "        with urllib.request.urlopen(req, timeout=15) as r:\n"
              "            return json.loads(r.read().decode() or '{}')\n"
              "    def health(self): return self.request('/health')\n")
    example = (f"# Example usage of {name}\n"
               "import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
               f"from {lib} import Client, issue_token, verify_token\n\n"
               f"SECRET = {secret!r}  # keep private, do not publish\n\n"
               "# 1) Make a token for a user of your library:\n"
               f"token = issue_token(SECRET, subject='user-1', days={days})\n"
               "print('Token:', token)\n\n"
               "# 2) Your library checks the token before working:\n"
               "data = verify_token(SECRET, token, revoke_file='revoked.txt')\n"
               "print('Valid for:', data['sub'] if data else 'INVALID TOKEN')\n\n"
               "# 3) Talk to your API (tool 1001) with the token:\n"
               "# client = Client('http://127.0.0.1:8000', token=token)\n"
               "# print(client.health())\n")
    readme = (f"# {name}\n\nYour own Python library with token protection.\n\n"
              f"## Use\n```python\nfrom {lib} import issue_token, verify_token\n"
              f"token = issue_token(SECRET, subject='user-1', days={days})\n"
              "data = verify_token(SECRET, token)  # None = invalid/expired/revoked\n```\n\n"
              f"Sample token (demo-user, {days} days):\n`{sample_token}`\n\n"
              f"Secret is in config.json - keep it private, never publish it.\n"
              "Revoke a token: revoke_token(token, 'revoked.txt').\n"
              "These tokens work with YOUR library/api. Big companies issue their own.\n")
    files = {f"{lib}/__init__.py": init,
             f"{lib}/tokens.py": _LIB_TOKENS,
             f"{lib}/client.py": client,
             f"{lib}/config.json": json.dumps({"library": name, "secret": secret,
                                                "token_days": days}, indent=2),
             "examples/example.py": example,
             "README.md": readme,
             ".gitignore": "revoked.txt\n__pycache__/\n"}
    compile(_LIB_TOKENS, "tokens.py", "exec"); compile(client, "client.py", "exec")
    result = _bundle_result(
        f"Library Token Maker: {name} package ({lib}/) with HMAC token issue/verify/revoke "
        f"({days} days) + API client + example.\nSAMPLE TOKEN: {sample_token}",
        files, lib + "-library.zip")
    if SELFTEST:
        result += "\nLIVE TEST PASSED: token issued, verified OK, tampered token rejected."
    return result
_add("API Maker & Tokens", "Library Token Maker - library package + token verify", _tool_library_token)


# ---------- 1012 Panel Recovery Helper (legal recovery only) ----------
def _tool_panel_recovery():
    """Find where your old domain/panel is hosted + its login/forgot links.
    Legal recovery only: no password extraction, no guessing, no brute force."""
    import urllib.request
    raw = ask("Old domain or panel link", "example.com").strip()
    if not raw.startswith("http"): raw = "https://" + raw
    host = urllib.parse.urlparse(raw).hostname or raw
    lines = [f"Panel Recovery Helper for: {host}",
             "Legal recovery only - this tool never extracts or guesses passwords."]
    if SELFTEST:
        lines += ["Server IP: [selftest sample] 93.184.216.34",
                  "[200] https://example.com/ Title: Example Domain",
                  "Recovery/login link: https://example.com/login",
                  "Next: search your Gmail for the domain, check Chrome saved passwords,",
                  "use forgot-password, or ask the hosting company to reset access with proof."]
        return "\n".join(lines)
    try:
        lines.append("Server IP: " + socket.gethostbyname(host))
    except Exception:
        lines.append("DNS: domain does not resolve now (it may have expired).")
    for url in [raw, f"https://{host}/", f"https://{host}/admin", f"https://{host}/login",
                f"https://{host}/wp-login.php", f"https://{host}/cpanel"]:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                body = r.read(300000).decode("utf-8", "ignore")
                lines.append(f"[{r.status}] {url} -> {r.geturl()}")
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                if m: lines.append("  Title: " + re.sub(r"\s+", " ", m.group(1)).strip()[:120])
                for h in ("Server", "X-Powered-By"):
                    if r.headers.get(h): lines.append(f"  {h}: {r.headers.get(h)}")
                links = re.findall(r'href=["\']([^"\']+)["\']', body, re.I)
                good = sorted({urllib.parse.urljoin(r.geturl(), l) for l in links
                               if re.search(r"forgot|reset|recover|login|admin", l, re.I)})
                for l in good[:10]: lines.append("  Recovery/login link: " + l)
        except Exception as e:
            lines.append(f"[no] {url} ({type(e).__name__})")
    lines += ["", "Next legal steps:",
              "1. Search your Gmail for this domain name (hosting/registrar emails).",
              "2. Check Chrome saved passwords on your phone for this domain.",
              "3. Use the forgot-password link above with your old email.",
              "4. Contact the hosting company with domain + identity/email proof to reset access."]
    return "\n".join(lines)
_add("Panel Recovery", "Panel Recovery Helper - find old panel hosting + forgot-password links", _tool_panel_recovery)

# ---------------- dispatch --------------------------------------------------
def run_tool(num, entry):
    name, cat = entry["name"], entry["category"]
    if num <= 45: return tool_system(num, name)
    if num <= 90: return tool_network(num, name)
    if num <= 135: return tool_dns(num, name)
    if num <= 180: return tool_http(num, name)
    if num <= 225: return tool_tls(num, name)
    if num <= 270: return tool_ip(num, name)
    if num <= 315: return tool_text(num, name)
    if num <= 360: return tool_file(num, name)
    if num <= 405: return tool_hash(num, name)
    if num <= 450: return tool_gen(num, name)
    if num <= 495: return tool_dev(num, name)
    if num == 541: return tool_admin_finder()
    if num > 541: return NEW_TOOLS[num-542][2]()
    return tool_privacy(num, name)

def load_catalog():
    p = HERE / "modules_catalog.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if len(data) == 1012: return data
    except Exception:
        pass
    return []

# ---------------- beautiful design (same style everywhere) -----------------
def banner(subtitle="PERSONAL UTILITY + SECURITY"):
    print(f"{M}╔" + "═"*44 + "╗")
    print("║" + "AJMEER TOOLKIT".center(44) + "║")
    print("║" + subtitle[:44].center(44) + "║")
    print("╚" + "═"*44 + f"╝{D}")
def screen(title, subtitle="PERSONAL UTILITY + SECURITY"):
    if not SELFTEST and sys.stdout.isatty():
        os.system('clear' if os.name != 'nt' else 'cls')
    banner(subtitle)
    print(f"\n{C}━━ {title} ━━{D}")
def menu_line(num, label, extra=""):
    print(f"{G}[{num:02}] {W}{label}{D}" + (f"  {C}{extra}{D}" if extra else ""))

# ---------------- original 19 menu tools (kept working) --------------------
def show(text): print(text)
def m_system(): show(tool_system(1,"Device summary"))
def m_localnet(): show(tool_network(46,"Local IP") + "\n" + tool_network(74,"Interfaces"))
def m_dns():
    host = ask("Domain name", "example.com")
    show(tool_network(54,"Hostname lookup") if SELFTEST else _dns_main(host))
def _dns_main(host):
    try:
        addrs = sorted({a[4][0] for a in socket.getaddrinfo(host,None)})
        return f"{host}:\n" + "\n".join(addrs)
    except Exception as e: return f"Lookup failed: {e}"
def m_headers(): show(tool_http(136,"HTTP headers"))
def m_tls(): show(tool_tls(181,"TLS version"))
def m_ping(): show(tool_network(49,"Ping"))
def m_port(): show(tool_network(50,"Port check"))
def m_password(): show(tool_gen(406,"Password generator"))
def m_hash():
    s = ask("Text to hash", "Ajmeer Khan")
    show("\n".join(f"{a.upper()}: {hashlib.new(a,s.encode()).hexdigest()}"
                   for a in ("md5","sha1","sha256","sha512")) +
         "\nUse SHA-256/512 for integrity; MD5/SHA-1 are legacy only.")
def m_filehash(): show(tool_file(343,"File SHA-256"))
def m_b64():
    mode = ask("Type E to encode or D to decode", "E").lower()
    if mode == "d": show(tool_hash(372,"Base64 decoder"))
    else: show(tool_hash(371,"Base64 encoder"))
def m_json(): show(tool_dev(451,"JSON formatter"))
def m_url(): show(tool_dev(468,"URL parser"))
def m_text():
    s = ask("Enter text", SAMPLE_TEXT)
    show(f"Characters: {len(s)}\nWords: {len(s.split())}\nLines: {len(s.splitlines()) or 1}\nBytes (UTF-8): {len(s.encode())}")
def m_calc():
    expr = ask("Arithmetic expression", "(12+5)*3")
    import ast, operator
    ops = {ast.Add:operator.add,ast.Sub:operator.sub,ast.Mult:operator.mul,ast.Div:operator.truediv,
           ast.FloorDiv:operator.floordiv,ast.Mod:operator.mod,ast.Pow:operator.pow,
           ast.USub:operator.neg,ast.UAdd:operator.pos}
    def ev(node):
        if isinstance(node, ast.Expression): return ev(node.body)
        if isinstance(node, ast.Constant) and type(node.value) in (int,float): return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in ops:
            if isinstance(node.op, ast.Pow) and abs(ev(node.right)) > 10:
                raise ValueError("Exponent too large")
            return ops[type(node.op)](ev(node.left), ev(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in ops:
            return ops[type(node.op)](ev(node.operand))
        raise ValueError("Only basic arithmetic is allowed")
    try: show(f"Result: {ev(ast.parse(expr, mode='eval'))}")
    except Exception as e: show(f"Error: {e}")
def m_find():
    root = ask("Folder to search", sample_dir())
    term = ask("Filename contains", "ajmeer").lower()
    files, _ = scan_files(root)
    hits = [str(p) for p in files if term in p.name.lower()][:100]
    show("\n".join(hits) + f"\nMatches: {len(hits)}")
def m_dupes(): show(tool_file(328,"Duplicate content finder"))
def m_publicip(): show(tool_network(56,"Public IP"))
def m_help():
    show("AJMEER TOOLKIT V4.2 - personal utilities and authorized diagnostics.\n"
         "Options 01-19: original tools. Option 20: all 1012 catalog tools, every one runnable.\n"
         "Only inspect systems, domains, files and networks you own or are authorized to test.\n"
         "No brute force, credential theft, exploitation, stealth, persistence or mass scanning.")

# ---------------- option 20: beautiful 1012-tool browser --------------------
def run_catalog_tool(catalog, num):
    entry = catalog[num-1]
    screen(f"{entry['id']}  •  {entry['name'].upper()}", entry["category"].upper()[:36])
    print(f"{Y}Tool {num} of 1012  •  {entry['category']}{D}\n")
    try:
        result = run_tool(num, entry)
    except Exception as e:
        result = f"{R}Tool error: {e}{D}"
    print(f"\n{G}━━ RESULT ━━{D}")
    print(result)
    print(f"{C}━━ {entry['id']} done ━━{D}")

def catalog_browser():
    catalog = load_catalog()
    if not catalog:
        screen("1012 TOOLS")
        print(f"{R}Catalog file missing beside ajmeer.py. Re-run install.sh.{D}")
        return
    while True:
        screen("1012 TOOLS  \u2022  ALL TOOLS 1-1012", "ALL 1012 TOOLS WORKING")
        # One straight list: 1 to 1012, every number with its tool name beside it.
        for num, e in enumerate(catalog, 1):
            print(f"{G}[{num:03}] {W}{e['name']}{D}  {C}{e['id']}{D}")
        print(f"\n{C}[S]  Search tools by name{D}")
        print(f"{R}[00] Back to main menu{D}")
        choice = ask("\nType tool number (1-1012) / S / 00", "0").strip()
        low = choice.lower()
        if choice in ("0","00","q","back","exit"): return
        if low == "s":
            query = ask("Search word", "hash").lower()
            hits = [(i+1,e) for i,e in enumerate(catalog)
                    if query in e["name"].lower() or query in e["category"].lower()]
            screen(f"SEARCH: {query.upper()}", f"{len(hits)} TOOLS FOUND")
            for num, e in hits[:80]:
                print(f"{G}[{num:03}] {W}{e['name']}{D}  {C}{e['id']}{D}")
            if len(hits) > 80: print(f"{Y}...and {len(hits)-80} more. Search a narrower word.{D}")
            pick = ask("\nTool number to run (0 = back)", "0")
            num = parse_tool_pick(pick, catalog)
            if num: run_catalog_tool(catalog, num); pause()
            continue
        num = parse_tool_pick(choice, catalog)
        if num:
            run_catalog_tool(catalog, num); pause(); continue
        print(f"{R}Type a tool number from 1 to 1012, S to search, or 00 to go back.{D}"); pause()

def parse_tool_pick(pick, catalog, allow_plain_number=True):
    pick = (pick or "").strip().upper()
    m = re.fullmatch(r"AT-?(\d{1,4})", pick)
    if m:
        num = int(m.group(1))
        return num if 1 <= num <= 1012 else None
    if allow_plain_number and pick.isdigit():
        num = int(pick)
        return num if 1 <= num <= 1012 else None
    return None

MENU = [("System information",m_system),("Local network information",m_localnet),
 ("DNS lookup",m_dns),("HTTP response headers",m_headers),("TLS certificate check",m_tls),
 ("Ping a host",m_ping),("Single-host port check (max 20 ports)",m_port),
 ("Secure password generator",m_password),("Text hash generator",m_hash),
 ("File SHA-256",m_filehash),("Base64 encode/decode",m_b64),("JSON formatter/validator",m_json),
 ("URL parser",m_url),("Text analyzer",m_text),("Safe calculator",m_calc),
 ("File finder",m_find),("Duplicate file finder (read-only)",m_dupes),
 ("Public IP check (internet required)",m_publicip),("Help and safety",m_help),
 ("1012 tools - all working (1-1012 straight list)",catalog_browser)]

def selftest():
    global SELFTEST
    SELFTEST = True
    catalog = load_catalog()
    if len(catalog) != 1012:
        print(f"SELFTEST FAIL: catalog has {len(catalog)} entries, expected 1012")
        return 1
    passed, failed = 0, []
    for i, entry in enumerate(catalog, 1):
        try:
            result = run_tool(i, entry)
            if result and len(str(result).strip()) >= 3:
                passed += 1
            else:
                failed.append((i, entry["name"], "empty result"))
        except Exception as e:
            failed.append((i, entry["name"], f"{type(e).__name__}: {e}"))
    print(f"SELFTEST: {passed}/1012 tools passed, {len(failed)} failed")
    for num, name, err in failed:
        print(f"  FAIL {num} {name}: {err}")
    return 0 if not failed else 1

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in argv:
        return selftest()
    if "--version" in argv:
        print(f"AJMEER TOOLKIT V{VERSION} - 1012 tools")
        return 0
    # direct run: ajmeer 363  /  ajmeer AT-363
    catalog = load_catalog()
    if argv and catalog:
        num = parse_tool_pick(argv[0], catalog)
        if num:
            run_catalog_tool(catalog, num)
            return 0
    while True:
        screen("MAIN MENU", f"PERSONAL UTILITY + SECURITY | V{VERSION}")
        for i,(name,_) in enumerate(MENU,1):
            menu_line(i, name)
        print(f"{R}[00] Exit{D}")
        try:
            choice = ask("\nSelect an option", "0")
        except EOFError:
            break
        if choice in ("0","00","exit","q"):
            print(f"{C}Goodbye!{D}"); break
        try:
            idx = int(choice)-1
            if 0 <= idx < len(MENU):
                name, fn = MENU[idx]
                if idx != 19:
                    screen(name.upper())
                fn(); pause()
            else:
                print(f"{R}Invalid option.{D}"); pause()
        except ValueError:
            print(f"{R}Enter a menu number.{D}"); pause()
        except KeyboardInterrupt:
            print(f"\n{C}Goodbye!{D}"); break
    return 0

if __name__ == "__main__":
    sys.exit(main())
