"""
StrikeBack Linux Detection Engine
DEMO_MODE = OFF — only real external attacks trigger events.

WHAT IS IGNORED (never flagged):
  - 127.x.x.x  = localhost/loopback
  - 172.16-31.x = Docker bridge networks (internal Docker traffic)
  - DEFENDER_IP = the Kali machine's own IP

WHAT IS ALLOWED (all real attacker IPs):
  - 192.168.x.x  = home/office LAN — ALWAYS logged
  - 10.x.x.x     = corporate LAN / VPN — ALWAYS logged (was wrongly blocked before)
  - Any public IP = ALWAYS logged

Detection sources:
  1. HTTP honeypot log  (/var/log/honeypot/events.log)
  2. Cowrie SSH bridge
  3. /var/log/auth.log  — SSH brute force on host
  4. Nginx/Apache access logs
  5. /proc/net/tcp      — port scan heuristic (disabled inside Docker)
  6. Scapy sniffer      — SYN flood, NULL/XMAS/FIN, ICMP flood, ARP spoof
"""

import asyncio
import json
import logging
import os
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Tuple

import httpx

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] detection: %(message)s"
)
logger = logging.getLogger("detection")

# Inside Docker, use the service name "backend" — not localhost or 127.0.0.1
# docker-compose creates DNS: http://backend:8000 resolves correctly
API_BASE     = os.getenv("API_BASE",     "http://backend:8000")
HONEYPOT_LOG = os.getenv("HONEYPOT_LOG", "/var/log/honeypot/events.log")
AUTH_LOG     = os.getenv("AUTH_LOG",     "/var/log/auth.log")
NGINX_LOG    = os.getenv("NGINX_LOG",    "/var/log/nginx/access.log")
APACHE_LOG   = os.getenv("APACHE_LOG",   "/var/log/apache2/access.log")
DEFENDER_IP  = os.getenv("DEFENDER_IP",  "127.0.0.1")

# ─── IPs that must NEVER be flagged as attackers ──────────────────────────────
# ONLY block Docker-internal bridge IPs (172.16-31.x) and loopback.
# DO NOT block 10.x.x.x or 192.168.x.x — those are real attacker machines on LAN.
IGNORED_PREFIXES = (
    "127.",      # loopback — always self
    "0.",        # unroutable
    "::1",       # IPv6 loopback
    "172.16.",   # Docker bridge
    "172.17.",   # docker0 default bridge
    "172.18.",   # docker-compose bridge (was causing false positives)
    "172.19.",
    "172.20.",
    "172.21.",
    "172.22.",
    "172.23.",
    "172.24.",
    "172.25.",
    "172.26.",
    "172.27.",
    "172.28.",
    "172.29.",
    "172.30.",
    "172.31.",
    # NOTE: 10.x.x.x and 192.168.x.x are NOT blocked here
    # Those are real LAN machines that could be attackers
)


def is_internal(ip: str) -> bool:
    """
    Returns True ONLY for Docker-internal IPs or the defender's own IP.
    192.168.x.x and 10.x.x.x are ALLOWED — they are real attacker machines.
    """
    if not ip or ip == DEFENDER_IP:
        return True
    for prefix in IGNORED_PREFIXES:
        if ip.startswith(prefix):
            return True
    return False


logger.info(f"Detection engine starting — DEMO_MODE=OFF")
logger.info(f"API_BASE={API_BASE}  DEFENDER_IP={DEFENDER_IP}")
logger.info("Attacker IP ranges ALLOWED: 192.168.x.x, 10.x.x.x, public IPs")
logger.info("Attacker IP ranges BLOCKED from logging: 127.x, 172.16-31.x (Docker bridge)")

# ─── Local dedup ──────────────────────────────────────────────────────────────
_local_dedup: Dict[Tuple[str, str], float] = {}
DEDUP_TTL = 10


def local_dedup_ok(src_ip: str, attack_type: str) -> bool:
    key = (src_ip, attack_type)
    now = time.monotonic()
    if now - _local_dedup.get(key, 0) < DEDUP_TTL:
        return False
    _local_dedup[key] = now
    if len(_local_dedup) > 2000:
        cutoff = now - DEDUP_TTL * 3
        for k in [k for k, v in _local_dedup.items() if v < cutoff]:
            del _local_dedup[k]
    return True


async def emit(client: httpx.AsyncClient, src_ip: str, attack_type: str,
               severity: str, summary: str, payload: str = ""):
    """Send detected attack event to backend API."""
    if is_internal(src_ip):
        logger.debug(f"Skipped internal IP: {src_ip}")
        return
    if not local_dedup_ok(src_ip, attack_type):
        return
    try:
        r = await client.post(
            f"{API_BASE}/internal/event",
            json={
                "src_ip":      src_ip,
                "attack_type": attack_type,
                "severity":    severity,
                "summary":     summary,
                "raw_payload": payload[:1000],
            },
            timeout=5,
        )
        if r.status_code == 201 and r.json().get("status") == "inserted":
            logger.info(f"[DETECTED] {attack_type} from {src_ip} [{severity}]")
        elif r.status_code == 201 and r.json().get("status") == "duplicate_skipped":
            pass  # normal dedup
        else:
            logger.debug(f"emit response: {r.status_code} {r.text[:100]}")
    except Exception as e:
        logger.error(f"emit error: {e}")


# ─── OWASP Top 10 + extended attack patterns ──────────────────────────────────
ATTACK_PATTERNS: List[Tuple] = [
    # SQLi
    (re.compile(
        r"(?i)(\bunion\b.{0,30}\bselect\b|select.{0,30}\bfrom\b|insert\s+into|drop\s+table"
        r"|--|;--|or\s+1\s*=\s*1|benchmark\s*\(|sleep\s*\(|waitfor\s+delay"
        r"|xp_cmdshell|exec\s*\(|char\s*\(|0x[0-9a-f]{4,})"
    ), "SQL_INJECTION", "high"),
    # XSS
    (re.compile(
        r"(?i)(<script[\s>]|javascript\s*:|on(load|click|error|mouseover|focus|blur|submit"
        r"|input|change|keydown|keyup)\s*=|alert\s*\(|document\.(cookie|write|location)"
        r"|<iframe|<svg.{0,20}on)"
    ), "XSS_ATTEMPT", "medium"),
    # LFI
    (re.compile(
        r"(\.\./){2,}|/etc/(passwd|shadow|hosts|crontab|sudoers)"
        r"|/proc/self|/var/www|c:\\windows|c:\\users",
        re.I
    ), "LFI_ATTEMPT", "high"),
    # XXE
    (re.compile(
        r"(?i)(<!ENTITY\s|SYSTEM\s+['\"]file:|<!DOCTYPE\s+\w+\s+\[|SYSTEM\s+['\"]http:)"
    ), "XXE_ATTEMPT", "high"),
    # Dir brute force
    (re.compile(
        r"(?i)(\.git/|\.env$|\.htpasswd|wp-admin/?|phpmyadmin|/admin\.php"
        r"|/config\.php|/backup\.sql|/dump\.sql|/\.DS_Store|/server-status)"
    ), "DIR_BRUTEFORCE", "medium"),
    # Scanner UA
    (re.compile(
        r"(?i)(nikto|sqlmap|nmap|masscan|burpsuite|acunetix|nessus|openvas"
        r"|w3af|zaproxy|dirbuster|gobuster|ffuf|hydra|medusa|metasploit"
        r"|wfuzz|nuclei|feroxbuster|whatweb|dirb)"
    ), "SCANNER_DETECTED", "medium"),
    # Deserialization
    (re.compile(
        r"(?i)(java\.lang\.|Runtime\.getRuntime|ObjectInputStream"
        r"|rO0AB|aced0005|__php_incomplete_class|O:\d+:|phpggc)"
    ), "DESERIALIZATION", "critical"),
    # RFI
    (re.compile(
        r"(?i)(https?://[^\s]{3,}\.(php|txt|pl|py|sh|asp|jsp)\??)"
    ), "RFI_ATTEMPT", "high"),
    # SSRF
    (re.compile(
        r"(?i)(https?://(localhost|127\.0\.0\.1|0\.0\.0\.0"
        r"|169\.254\.169\.254|metadata\.google\.internal|fd00:|::1))"
    ), "SSRF_ATTEMPT", "high"),
    # Command injection
    (re.compile(
        r"(;|\||&&|\$\(|`)[\s]*(ls|cat|id|whoami|uname|wget|curl|bash"
        r"|sh|dash|nc|ncat|python\d?|perl|ruby|php|touch|mkdir|chmod|rm\s+-rf)",
        re.I
    ), "COMMAND_INJECTION", "critical"),
    # NoSQL
    (re.compile(
        r"(?i)(\$where|\$gt|\$lt|\$ne|\$regex|\$exists|\$or|\$and|\$nin|\$in)"
        r"[\s]*[\[:{]"
    ), "NOSQL_INJECTION", "high"),
    # SSTI
    (re.compile(r"(\{\{.{0,50}\}\}|\{%.{0,50}%\}|\$\{.{0,50}\}|#\{.{0,50}\})"), "SSTI_ATTEMPT", "high"),
    # JWT
    (re.compile(r'(?i)("alg"\s*:\s*"none"|algorithm.*none)'), "JWT_ATTACK", "high"),
    # Open redirect
    (re.compile(
        r"(?i)[\?&](redirect|url|next|return|goto|redir|dest|destination)\s*=\s*https?://"
    ), "OPEN_REDIRECT", "low"),
    # API abuse
    (re.compile(
        r"(?i)/api/v?\d*/(admin|internal|secret|config|debug|token|auth|users|keys|credentials|env)"
    ), "API_ABUSE", "medium"),
    # Brute force creds
    (re.compile(
        r"(?i)(password=|passwd=|pwd=|pass=).{0,50}(admin|root|test|1234|qwerty|letmein)",
        re.I
    ), "BRUTE_FORCE", "high"),
]


def classify_payload(payload: str) -> Tuple[str, str]:
    for pattern, attack_type, severity in ATTACK_PATTERNS:
        if pattern.search(payload):
            return attack_type, severity
    return None, None


# ─── Log tailer (starts at EOF — only reads NEW lines written after startup) ──
class LogTailer:
    def __init__(self, path: str):
        self.path = path
        self._pos = 0
        if Path(path).exists():
            self._pos = Path(path).stat().st_size  # start at end = only new lines

    def read_new_lines(self) -> List[str]:
        if not Path(self.path).exists():
            return []
        try:
            with open(self.path, "r", errors="replace") as f:
                f.seek(self._pos)
                data = f.readlines()
                self._pos = f.tell()
            return [ln.rstrip("\n") for ln in data if ln.strip()]
        except Exception as e:
            logger.error(f"LogTailer {self.path}: {e}")
            return []


# ─── Source 1: HTTP honeypot log ──────────────────────────────────────────────
_honeypot_tailer = LogTailer(HONEYPOT_LOG)


async def process_honeypot_log(client: httpx.AsyncClient):
    for line in _honeypot_tailer.read_new_lines():
        try:
            ev      = json.loads(line)
            src_ip  = ev.get("ip", "unknown")
            payload = ev.get("payload", "")
            etype   = ev.get("type", "probe")
            path    = ev.get("path", "/")

            if is_internal(src_ip):
                continue

            type_map = {
                "brute_force":       ("BRUTE_FORCE",      "high"),
                "ssh_command":       ("SSH_COMMAND",       "medium"),
                "sql_injection":     ("SQL_INJECTION",     "high"),
                "command_injection": ("COMMAND_INJECTION", "critical"),
                "xss":               ("XSS_ATTEMPT",       "medium"),
                "lfi":               ("LFI_ATTEMPT",       "high"),
                "ssrf":              ("SSRF_ATTEMPT",      "high"),
                "xxe":               ("XXE_ATTEMPT",       "high"),
                "ssti":              ("SSTI_ATTEMPT",      "high"),
                "nosql_injection":   ("NOSQL_INJECTION",   "high"),
                "jwt_attack":        ("JWT_ATTACK",        "high"),
                "scanner":           ("SCANNER_DETECTED",  "medium"),
            }

            if etype in type_map:
                at, sev = type_map[etype]
                await emit(client, src_ip, at, sev,
                           f"{at} on {path}: {payload[:200]}", payload)
            else:
                at, sev = classify_payload(payload + " " + path)
                if at:
                    await emit(client, src_ip, at, sev,
                               f"{at} on {path}: {payload[:200]}", payload)
                elif path not in ("/", "/health", "/favicon.ico", "/robots.txt"):
                    await emit(client, src_ip, "HONEYPOT_HIT", "low",
                               f"Probe: {path}")
        except (json.JSONDecodeError, KeyError):
            pass
        except Exception as e:
            logger.error(f"honeypot_log error: {e}")


# ─── Source 2: SSH auth log ───────────────────────────────────────────────────
_auth_tailer  = LogTailer(AUTH_LOG)
_fail_counts: Dict[str, list] = defaultdict(list)
BRUTE_THRESHOLD = 5


async def process_auth_log(client: httpx.AsyncClient):
    for line in _auth_tailer.read_new_lines():
        if any(kw in line for kw in
               ("Failed password", "Invalid user", "authentication failure", "FAILED LOGIN")):
            ip = _extract_ip(line)
            if ip and not is_internal(ip):
                now = time.monotonic()
                _fail_counts[ip] = [t for t in _fail_counts[ip] if now - t < 60]
                _fail_counts[ip].append(now)
                if len(_fail_counts[ip]) >= BRUTE_THRESHOLD:
                    await emit(client, ip, "BRUTE_FORCE", "high",
                               f"SSH brute force: {len(_fail_counts[ip])} failures/60s",
                               line[:500])


IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


def _extract_ip(line: str) -> str:
    for m in IP_RE.finditer(line):
        ip = m.group(1)
        parts = ip.split(".")
        if all(0 <= int(p) <= 255 for p in parts) and not is_internal(ip):
            return ip
    return None


# ─── Source 3: HTTP access logs ───────────────────────────────────────────────
_nginx_tailer  = LogTailer(NGINX_LOG)
_apache_tailer = LogTailer(APACHE_LOG)
HTTP_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[.*?\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d+)'
)
_http_404: Dict[str, list] = defaultdict(list)
DIR_BRUTE_THRESHOLD = 10


async def process_http_log(client: httpx.AsyncClient, tailer: LogTailer):
    for line in tailer.read_new_lines():
        m = HTTP_LOG_RE.match(line)
        if not m:
            continue
        ip, method, path, status = (
            m.group(1), m.group(2), m.group(3), int(m.group(4))
        )
        if is_internal(ip):
            continue
        at, sev = classify_payload(f"{method} {path} {line}")
        if at:
            await emit(client, ip, at, sev, f"{at}: {method} {path[:300]}", path)
            continue
        if status == 404:
            now = time.monotonic()
            _http_404[ip] = [t for t in _http_404[ip] if now - t < 30]
            _http_404[ip].append(now)
            if len(_http_404[ip]) >= DIR_BRUTE_THRESHOLD:
                await emit(client, ip, "DIR_BRUTEFORCE", "medium",
                           f"Dir bruteforce: {len(_http_404[ip])} x 404 in 30s", path)


# ─── Source 4: /proc/net/tcp — DISABLED inside Docker ────────────────────────
# Inside Docker containers /proc/net/tcp shows container-internal connections,
# not host connections. This caused Docker bridge IPs to appear as port scans.
PROC_NET_ENABLED = os.getenv("PROC_NET_ENABLED", "false").lower() == "true"


async def process_proc_net(client: httpx.AsyncClient):
    if not PROC_NET_ENABLED:
        return


# ─── Source 5: Scapy packet sniffer ──────────────────────────────────────────
_scapy_ok = False
try:
    from scapy.all import sniff, IP, TCP, ICMP, ARP as ScapyARP
    _scapy_ok = True
    logger.info("Scapy loaded — packet sniffing active")
except ImportError:
    logger.warning("Scapy not available — install scapy for packet-level detection")

_pkt_queue:    asyncio.Queue = asyncio.Queue(maxsize=20000)
_syn_tracker:  Dict[str, list] = defaultdict(list)
_icmp_tracker: Dict[str, list] = defaultdict(list)
_arp_seen:     Dict[str, str]  = {}
_syn_ports:    Dict[str, set]  = defaultdict(set)


def _scapy_cb(pkt):
    try:
        if IP in pkt:
            src = pkt[IP].src
            if is_internal(src):
                return
            if TCP in pkt:
                flags = int(pkt[TCP].flags)
                dport = pkt[TCP].dport
                if flags == 0x002:
                    _pkt_queue.put_nowait(("SYN",       src, dport))
                elif flags == 0x000:
                    _pkt_queue.put_nowait(("NULL_SCAN", src, dport))
                elif flags == 0x029:
                    _pkt_queue.put_nowait(("XMAS_SCAN", src, dport))
                elif flags == 0x001:
                    _pkt_queue.put_nowait(("FIN_SCAN",  src, dport))
            if ICMP in pkt and pkt[ICMP].type == 8:
                _pkt_queue.put_nowait(("ICMP", src, 0))
        if ScapyARP in pkt:
            src_arp = pkt[ScapyARP].psrc
            if not is_internal(src_arp):
                _pkt_queue.put_nowait(("ARP", src_arp, 0, pkt[ScapyARP].hwsrc))
    except Exception:
        pass


def _start_scapy():
    import threading
    def _run():
        try:
            sniff(prn=_scapy_cb, store=False, filter="tcp or icmp or arp")
        except Exception as e:
            logger.error(f"Scapy sniffer crashed: {e}")
    threading.Thread(target=_run, daemon=True, name="scapy").start()
    logger.info("Scapy sniffer thread started")


async def process_packets(client: httpx.AsyncClient):
    now = time.monotonic()
    n = 0
    while not _pkt_queue.empty() and n < 1000:
        try:
            item = _pkt_queue.get_nowait()
        except asyncio.QueueEmpty:
            break
        n += 1
        ptype, src = item[0], item[1]

        if ptype == "SYN":
            dport = item[2]
            _syn_tracker[src] = [t for t in _syn_tracker[src] if now - t < 5]
            _syn_tracker[src].append(now)
            _syn_ports[src].add(dport)
            if len(_syn_tracker[src]) > 150:
                await emit(client, src, "SYN_FLOOD", "critical",
                           f"SYN flood: {len(_syn_tracker[src])} pkts/5s from {src}")
                _syn_tracker[src] = []
            elif len(_syn_ports[src]) >= 20:
                ports = sorted(_syn_ports[src])[:20]
                await emit(client, src, "PORT_SCAN", "medium",
                           f"Nmap/port scan: {len(_syn_ports[src])} ports from {src}",
                           str(ports))
                _syn_ports[src] = set()

        elif ptype in ("NULL_SCAN", "XMAS_SCAN", "FIN_SCAN"):
            await emit(client, src, "PORT_SCAN", "medium",
                       f"Stealth scan ({ptype}) from {src}")

        elif ptype == "ICMP":
            _icmp_tracker[src] = [t for t in _icmp_tracker[src] if now - t < 10]
            _icmp_tracker[src].append(now)
            if len(_icmp_tracker[src]) > 50:
                await emit(client, src, "ICMP_FLOOD", "high",
                           f"ICMP flood: {len(_icmp_tracker[src])} pings/10s from {src}")
                _icmp_tracker[src] = []

        elif ptype == "ARP" and len(item) > 3:
            mac = item[3]
            if src in _arp_seen and _arp_seen[src] != mac:
                await emit(client, src, "ARP_SPOOFING", "critical",
                           f"ARP spoofing: {src} MAC changed {_arp_seen[src]} -> {mac}")
            _arp_seen[src] = mac


# ─── Main loop ────────────────────────────────────────────────────────────────
async def main():
    logger.info("StrikeBack Linux Detection Engine starting")
    logger.info(f"Sending events to: {API_BASE}")
    logger.info("DEMO_MODE=OFF — dashboard stays empty until real attacks arrive")

    # Wait for backend API to be ready
    async with httpx.AsyncClient() as client:
        for i in range(60):
            try:
                r = await client.get(f"{API_BASE}/health", timeout=3)
                if r.status_code == 200:
                    logger.info(f"Backend API ready at {API_BASE}")
                    break
            except Exception as e:
                pass
            logger.info(f"Waiting for backend at {API_BASE} ... ({i+1}/60)")
            await asyncio.sleep(2)
        else:
            logger.warning(f"Backend at {API_BASE} never became ready — continuing anyway")

    if _scapy_ok:
        _start_scapy()

    tick = 0
    async with httpx.AsyncClient() as client:
        while True:
            try:
                await process_honeypot_log(client)
                await process_auth_log(client)
                if tick % 2 == 0:
                    await process_http_log(client, _nginx_tailer)
                    await process_http_log(client, _apache_tailer)
                if tick % 3 == 0:
                    await process_proc_net(client)
                if _scapy_ok:
                    await process_packets(client)
            except Exception as e:
                logger.error(f"Detection loop error: {e}")
            await asyncio.sleep(1)
            tick += 1


if __name__ == "__main__":
    asyncio.run(main())
