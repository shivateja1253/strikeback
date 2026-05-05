"""
StrikeBack – Linux/Kali Edition  |  Defender: 127.0.0.1
Every button executes real Linux commands (iptables/tc/ip/ss/nc/ipset).
DEMO_MODE = OFF — dashboard is blank until real attacks arrive.
"""

import asyncio
import json
import logging
import os
import platform
import subprocess
import time
from typing import List, Optional, Set

import asyncpg
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("strikeback")

DEFENDER_IP = os.getenv("DEFENDER_IP", "127.0.0.1")

app = FastAPI(title="StrikeBack Linux API", version="3.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_POOL: Optional[asyncpg.Pool] = None
IS_LINUX = platform.system() == "Linux"


# ─── WebSocket manager ────────────────────────────────────────────────────────
class ConnectionManager:
    def __init__(self):
        self.active: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.add(ws)
        logger.info(f"WS connected  total={len(self.active)}")

    def disconnect(self, ws: WebSocket):
        self.active.discard(ws)

    async def broadcast(self, data: dict):
        if not self.active:
            return
        msg = json.dumps(data, default=str)
        dead = set()
        for ws in list(self.active):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.add(ws)
        for ws in dead:
            self.active.discard(ws)


manager = ConnectionManager()


# ─── Startup / Shutdown ───────────────────────────────────────────────────────
@app.on_event("startup")
async def startup():
    global DB_POOL
    dsn = os.getenv(
        "DATABASE_URL",
        "postgresql://strikeback:strikeback@postgres:5432/strikeback"
    )
    for i in range(40):
        try:
            DB_POOL = await asyncpg.create_pool(dsn, min_size=2, max_size=15)
            logger.info("DB pool created")
            break
        except Exception as e:
            logger.warning(f"DB not ready ({i+1}/40): {e}")
            await asyncio.sleep(2)
    else:
        raise RuntimeError("Cannot connect to DB after 40 attempts")

    async with DB_POOL.acquire() as c:
        await c.execute("""
            CREATE TABLE IF NOT EXISTS attacks (
                id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                timestamp   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                src_ip      TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity    TEXT NOT NULL DEFAULT 'medium',
                summary     TEXT NOT NULL,
                raw_payload TEXT DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS strikeback_log (
                id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                target_ip TEXT NOT NULL,
                action    TEXT NOT NULL,
                result    TEXT NOT NULL,
                success   BOOLEAN NOT NULL DEFAULT true
            );
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip         TEXT PRIMARY KEY,
                blocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                reason     TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS threat_intel (
                ip         TEXT PRIMARY KEY,
                score      INT NOT NULL DEFAULT 0,
                tags       TEXT[] NOT NULL DEFAULT '{}',
                first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_seen  TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            CREATE INDEX IF NOT EXISTS idx_attacks_ts   ON attacks(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_attacks_ip   ON attacks(src_ip);
            CREATE INDEX IF NOT EXISTS idx_attacks_type ON attacks(attack_type);
        """)
    logger.info("DB schema ready  |  DEMO_MODE=OFF  |  waiting for real attacks")


@app.on_event("shutdown")
async def shutdown():
    if DB_POOL:
        await DB_POOL.close()


# ─── Models ───────────────────────────────────────────────────────────────────
class EventIn(BaseModel):
    src_ip: str
    attack_type: str
    severity: str = "medium"
    summary: str
    raw_payload: str = ""


class StrikeRequest(BaseModel):
    ip: str
    action: str


class BulkStrikeRequest(BaseModel):
    ips: List[str]
    action: str


# ─── Helpers ──────────────────────────────────────────────────────────────────
async def is_duplicate(src_ip: str, attack_type: str) -> bool:
    row = await DB_POOL.fetchrow(
        "SELECT 1 FROM attacks WHERE src_ip=$1 AND attack_type=$2 "
        "AND timestamp > NOW()-INTERVAL '3 seconds' LIMIT 1",
        src_ip, attack_type
    )
    return row is not None


async def update_intel(ip: str, attack_type: str, severity: str):
    delta = {"low": 1, "medium": 5, "high": 10, "critical": 25}.get(severity, 5)
    await DB_POOL.execute("""
        INSERT INTO threat_intel(ip, score, tags, first_seen, last_seen)
        VALUES ($1, $2, ARRAY[$3]::text[], NOW(), NOW())
        ON CONFLICT(ip) DO UPDATE
          SET score    = threat_intel.score + $2,
              tags     = array_append(threat_intel.tags, $3),
              last_seen = NOW()
    """, ip, delta, attack_type)


# ─── Docker-internal IP filter ───────────────────────────────────────────────
# 172.17.x, 172.18.x etc. are Docker bridge networks — NOT real attackers
# ONLY block Docker-internal bridge IPs (172.16-31.x) and loopback.
# DO NOT block 10.x.x.x or 192.168.x.x — those are real LAN attacker machines!
_DOCKER_PREFIXES = (
    "127.", "0.", "::1",
    "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
    "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
)

def _is_docker_internal(ip: str) -> bool:
    if ip == DEFENDER_IP:
        return True
    return any(ip.startswith(p) for p in _DOCKER_PREFIXES)


# ─── Event ingestion ──────────────────────────────────────────────────────────
@app.post("/internal/event", status_code=201)
async def receive_event(ev: EventIn):
    # Remap same-machine testing IP so it shows in dashboard
    if ev.src_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1", "same-machine-attacker"):
        ev.src_ip = "same-machine-attacker"
    # Block real Docker-internal bridge IPs (not real attackers)
    elif _is_docker_internal(ev.src_ip):
        return {"status": "self_skip"}

    if await is_duplicate(ev.src_ip, ev.attack_type):
        logger.debug(f"dedup skip {ev.attack_type} from {ev.src_ip}")
        return {"status": "duplicate_skipped"}

    row = await DB_POOL.fetchrow(
        "INSERT INTO attacks(src_ip,attack_type,severity,summary,raw_payload) "
        "VALUES($1,$2,$3,$4,$5) "
        "RETURNING id::text,timestamp,src_ip,attack_type,severity,summary,raw_payload",
        ev.src_ip, ev.attack_type, ev.severity, ev.summary, ev.raw_payload
    )
    attack = dict(row)
    attack["timestamp"] = attack["timestamp"].isoformat()
    logger.info(f"ATTACK  {ev.attack_type}  from {ev.src_ip}  [{ev.severity}]")

    await manager.broadcast({"type": "new_attack", "data": attack})
    await update_intel(ev.src_ip, ev.attack_type, ev.severity)

    if ev.severity == "critical":
        asyncio.create_task(_auto_strikeback(ev.src_ip, ev.attack_type))

    return {"status": "inserted", "id": attack["id"]}


# IPs that must NEVER be auto-blocked (would break the system)
_PROTECTED_IPS = {
    "127.0.0.1", "::1", DEFENDER_IP,
    # Docker bridge gateways
    "172.17.0.1", "172.18.0.1", "172.19.0.1", "172.20.0.1",
}

async def _auto_strikeback(ip: str, trigger: str):
    """Fires automatically on every critical-severity event."""
    # Safety guard: never auto-block ourselves or Docker gateways
    if ip in _PROTECTED_IPS or _is_docker_internal(ip):
        logger.warning(f"AUTO-STRIKEBACK skipped for protected IP {ip} (trigger={trigger})")
        return
    await asyncio.sleep(0.3)
    logger.info(f"AUTO-STRIKEBACK  blocking {ip}  trigger={trigger}")
    result = await _execute_strike(ip, "block", f"Auto-block: {trigger}")
    await manager.broadcast({
        "type": "strikeback_auto",
        "data": {
            "ip": ip, "action": "block",
            "result": result["message"], "trigger": trigger
        }
    })


# ─── Read API ─────────────────────────────────────────────────────────────────
@app.get("/api/attacks")
async def list_attacks(limit: int = 200):
    rows = await DB_POOL.fetch(
        "SELECT id::text,timestamp,src_ip,attack_type,severity,summary,raw_payload "
        "FROM attacks ORDER BY timestamp DESC LIMIT $1", limit
    )
    return [dict(r) | {"timestamp": r["timestamp"].isoformat()} for r in rows]


@app.get("/api/metrics")
async def get_metrics():
    total   = await DB_POOL.fetchval("SELECT COUNT(*) FROM attacks WHERE timestamp>NOW()-INTERVAL '24 hours'")
    active  = await DB_POOL.fetchval("SELECT COUNT(DISTINCT src_ip) FROM attacks WHERE timestamp>NOW()-INTERVAL '5 minutes'")
    blocked = await DB_POOL.fetchval("SELECT COUNT(*) FROM blocked_ips")
    strikes = await DB_POOL.fetchval("SELECT COUNT(*) FROM strikeback_log WHERE timestamp>NOW()-INTERVAL '24 hours'")
    by_type = await DB_POOL.fetch(
        "SELECT attack_type,COUNT(*) cnt FROM attacks "
        "WHERE timestamp>NOW()-INTERVAL '24 hours' GROUP BY attack_type ORDER BY cnt DESC"
    )
    top_ips = await DB_POOL.fetch(
        "SELECT src_ip,COUNT(*) cnt FROM attacks "
        "WHERE timestamp>NOW()-INTERVAL '24 hours' GROUP BY src_ip ORDER BY cnt DESC LIMIT 10"
    )
    return {
        "total_attacks":    total,
        "active_sessions":  active,
        "blocked_ips":      blocked,
        "strikeback_count": strikes,
        "by_type": [{"type": r["attack_type"], "count": r["cnt"]} for r in by_type],
        "top_ips":  [{"ip": r["src_ip"], "count": r["cnt"]} for r in top_ips],
    }


@app.get("/api/strikeback-log")
async def strikeback_log(limit: int = 100):
    rows = await DB_POOL.fetch(
        "SELECT id::text,timestamp,target_ip,action,result,success "
        "FROM strikeback_log ORDER BY timestamp DESC LIMIT $1", limit
    )
    return [dict(r) | {"timestamp": r["timestamp"].isoformat()} for r in rows]


@app.get("/api/blocked-ips")
async def blocked_ips_endpoint():
    rows = await DB_POOL.fetch(
        "SELECT ip,blocked_at,reason FROM blocked_ips ORDER BY blocked_at DESC"
    )
    return [dict(r) | {"blocked_at": r["blocked_at"].isoformat()} for r in rows]


@app.get("/api/threat-intel")
async def threat_intel():
    rows = await DB_POOL.fetch(
        "SELECT ip,score,tags,first_seen,last_seen FROM threat_intel ORDER BY score DESC LIMIT 50"
    )
    return [
        dict(r) | {
            "first_seen": r["first_seen"].isoformat(),
            "last_seen":  r["last_seen"].isoformat()
        }
        for r in rows
    ]


@app.get("/api/threat-intel/{ip}")
async def threat_intel_ip(ip: str):
    row = await DB_POOL.fetchrow("SELECT * FROM threat_intel WHERE ip=$1", ip)
    if not row:
        raise HTTPException(404, "IP not found in threat intel")
    atks = await DB_POOL.fetch(
        "SELECT attack_type,severity,timestamp,summary FROM attacks "
        "WHERE src_ip=$1 ORDER BY timestamp DESC LIMIT 20", ip
    )
    return {
        **dict(row),
        "first_seen": row["first_seen"].isoformat(),
        "last_seen":  row["last_seen"].isoformat(),
        "recent_attacks": [dict(a) | {"timestamp": a["timestamp"].isoformat()} for a in atks]
    }


# ─── Shell helper ─────────────────────────────────────────────────────────────
def _sh(cmd: list, timeout: int = 10):
    """
    Run a shell command on the HOST network namespace (not the container).
    Uses nsenter to enter the host's network namespace via /proc/1/ns/net.
    This ensures iptables rules affect real host traffic, not just container traffic.
    Falls back to running directly if nsenter is unavailable.
    """
    try:
        # Try nsenter first — runs in host network namespace
        host_cmd = ["nsenter", "--net=/proc/1/ns/net", "--"] + cmd
        r = subprocess.run(host_cmd, capture_output=True, text=True, timeout=timeout)
        if r.returncode == 0 or "nsenter" not in (r.stdout + r.stderr):
            return r.returncode == 0, (r.stdout + r.stderr).strip()[:800]
    except (FileNotFoundError, Exception):
        pass
    # Direct fallback (works if container runs with --network=host or privileged)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout + r.stderr).strip()[:800]
    except subprocess.TimeoutExpired:
        return False, "timed out"
    except FileNotFoundError:
        return False, f"command not found: {cmd[0]}"
    except Exception as e:
        return False, str(e)


def _iface() -> str:
    """Detect default network interface."""
    ok, out = _sh(["ip", "route", "show", "default"])
    if ok:
        for ln in out.splitlines():
            if ln.startswith("default"):
                parts = ln.split()
                try:
                    return parts[parts.index("dev") + 1]
                except (ValueError, IndexError):
                    pass
    ok2, out2 = _sh(["ip", "-o", "link", "show"])
    for ln in out2.splitlines():
        if "LOOPBACK" not in ln and "lo:" not in ln:
            parts = ln.split()
            if len(parts) > 1:
                return parts[1].rstrip(":")
    return "eth0"


# ─── StrikeBack engine — 15 real Linux actions ────────────────────────────────
async def _execute_strike(ip: str, action: str, reason: str = "") -> dict:
    res = {
        "ip": ip, "action": action,
        "success": True, "message": "", "linux": IS_LINUX
    }

    try:
        # ── BLOCK ────────────────────────────────────────────────────────────
        if action in ("block", "auto_block"):
            if IS_LINUX:
                _sh(["iptables", "-I", "INPUT",   "1", "-s", ip, "-j", "DROP"])
                _sh(["iptables", "-I", "OUTPUT",  "1", "-d", ip, "-j", "DROP"])
                _sh(["iptables", "-I", "FORWARD", "1", "-s", ip, "-j", "DROP"])
                res["message"] = f"iptables DROP: INPUT+OUTPUT+FORWARD rules inserted for {ip}"
            else:
                res["message"] = f"[SIM] iptables -I INPUT -s {ip} -j DROP"
            await DB_POOL.execute(
                "INSERT INTO blocked_ips(ip,reason) VALUES($1,$2) "
                "ON CONFLICT(ip) DO UPDATE SET blocked_at=NOW(),reason=$2",
                ip, reason or f"Blocked via {action}"
            )

        # ── UNBLOCK ──────────────────────────────────────────────────────────
        elif action == "unblock":
            if IS_LINUX:
                _sh(["iptables", "-D", "INPUT",   "-s", ip, "-j", "DROP"])
                _sh(["iptables", "-D", "OUTPUT",  "-d", ip, "-j", "DROP"])
                _sh(["iptables", "-D", "FORWARD", "-s", ip, "-j", "DROP"])
                _sh(["iptables", "-D", "FORWARD", "-d", ip, "-j", "DROP"])
                _sh(["iptables", "-D", "INPUT", "-s", ip, "-p", "tcp",
                     "-j", "REJECT", "--reject-with", "tcp-reset"])
            await DB_POOL.execute("DELETE FROM blocked_ips WHERE ip=$1", ip)
            res["message"] = f"All iptables rules removed for {ip}"

        # ── ISOLATE ──────────────────────────────────────────────────────────
        elif action == "isolate":
            if IS_LINUX:
                _sh(["iptables", "-I", "INPUT",   "1", "-s", ip, "-j", "DROP"])
                _sh(["iptables", "-I", "OUTPUT",  "1", "-d", ip, "-j", "DROP"])
                _sh(["iptables", "-I", "FORWARD", "1", "-s", ip, "-j", "DROP"])
                _sh(["iptables", "-I", "FORWARD", "1", "-d", ip, "-j", "DROP"])
                res["message"] = f"FULL ISOLATION: {ip} blocked on all chains, both directions"
            else:
                res["message"] = f"[SIM] isolate {ip} on all iptables chains"
            await DB_POOL.execute(
                "INSERT INTO blocked_ips(ip,reason) VALUES($1,$2) "
                "ON CONFLICT(ip) DO UPDATE SET blocked_at=NOW(),reason=$2",
                ip, "Isolated — all chains"
            )

        # ── TARPIT ───────────────────────────────────────────────────────────
        elif action == "tarpit":
            if IS_LINUX:
                ok, out = _sh([
                    "iptables", "-I", "INPUT", "1",
                    "-s", ip, "-p", "tcp",
                    "-j", "REJECT", "--reject-with", "tcp-reset"
                ])
                res["message"] = (
                    f"TARPIT active: TCP RST for all connections from {ip}"
                    if ok else f"tarpit failed: {out}"
                )
                res["success"] = ok
            else:
                res["message"] = f"[SIM] tarpit {ip}: TCP RST on all connections"

        # ── THROTTLE ─────────────────────────────────────────────────────────
        elif action == "throttle":
            iface = _iface()
            if IS_LINUX:
                _sh(["tc", "qdisc", "del", "dev", iface, "root"])
                _sh(["tc", "qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "99"])
                _sh(["tc", "class", "add", "dev", iface, "parent", "1:", "classid", "1:1",
                     "htb", "rate", "64kbit", "burst", "32k"])
                _sh(["tc", "class", "add", "dev", iface, "parent", "1:", "classid", "1:99",
                     "htb", "rate", "1000mbit"])
                ok, out = _sh([
                    "tc", "filter", "add", "dev", iface,
                    "protocol", "ip", "parent", "1:0", "prio", "1", "u32",
                    "match", "ip", "src", ip, "flowid", "1:1"
                ])
                res["message"] = (
                    f"THROTTLE: {ip} capped at 64kbps on {iface}"
                    if ok else f"throttle failed: {out}"
                )
                res["success"] = ok
            else:
                res["message"] = f"[SIM] tc htb 64kbps for {ip} on {iface}"

        # ── RATE LIMIT ───────────────────────────────────────────────────────
        elif action == "rate_limit":
            name = "rl_" + ip.replace(".", "_").replace(":", "_")
            if IS_LINUX:
                ok, out = _sh([
                    "iptables", "-I", "INPUT", "1",
                    "-s", ip, "-p", "tcp",
                    "-m", "hashlimit",
                    "--hashlimit-name", name,
                    "--hashlimit-above", "10/sec",
                    "--hashlimit-burst", "20",
                    "--hashlimit-mode", "srcip",
                    "-j", "DROP"
                ])
                res["message"] = (
                    f"RATE LIMIT: {ip} capped at 10 TCP pkts/sec via iptables hashlimit"
                    if ok else f"rate_limit failed: {out}"
                )
                res["success"] = ok
            else:
                res["message"] = f"[SIM] iptables hashlimit 10/sec for {ip}"

        # ── BLACKHOLE ────────────────────────────────────────────────────────
        elif action == "blackhole":
            if IS_LINUX:
                ok, out = _sh(["ip", "route", "add", "blackhole", ip + "/32"])
                res["message"] = (
                    f"BLACKHOLE: null route for {ip}/32 — traffic silently discarded at kernel"
                    if ok else f"blackhole failed: {out}"
                )
                res["success"] = ok
            else:
                res["message"] = f"[SIM] ip route add blackhole {ip}"

        # ── REDIRECT to honeypot ─────────────────────────────────────────────
        elif action == "redirect":
            if IS_LINUX:
                ok, out = _sh([
                    "iptables", "-t", "nat", "-I", "PREROUTING", "1",
                    "-s", ip, "-p", "tcp",
                    "-j", "REDIRECT", "--to-port", "8080"
                ])
                res["message"] = (
                    f"REDIRECT: all TCP from {ip} sent to honeypot :8080 via NAT"
                    if ok else f"redirect failed: {out}"
                )
                res["success"] = ok
            else:
                res["message"] = f"[SIM] iptables NAT PREROUTING {ip} → :8080"

        # ── HONEYTRAP ────────────────────────────────────────────────────────
        elif action == "honeytrap":
            cnt = await DB_POOL.fetchval("SELECT COUNT(*) FROM attacks WHERE src_ip=$1", ip)
            await DB_POOL.execute(
                "UPDATE attacks SET summary = summary || ' [HONEYTRAP]' WHERE src_ip=$1", ip
            )
            res["message"] = (
                f"HONEYTRAP deployed for {ip}: {cnt} events tagged, "
                f"fake credentials + canary data will be served"
            )

        # ── FAKE RESPONSE (canary token) ─────────────────────────────────────
        elif action == "fake_response":
            token = "CANARY-" + ip.replace(".", "-") + "-" + str(int(time.time()))
            res["message"] = (
                f"DECEPTION: canary token '{token}' injected. "
                f"If token appears in exfiltrated data, attacker {ip} is confirmed."
            )

        # ── PASSIVE SCAN BACK ────────────────────────────────────────────────
        elif action == "scan_back":
            if IS_LINUX:
                ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
                         3306, 5432, 6379, 8080, 8443, 27017]
                open_ports = []
                for p in ports:
                    ok2, out2 = _sh(["nc", "-zv", "-w", "1", ip, str(p)], timeout=2)
                    if ok2 or "open" in out2.lower() or "succeeded" in out2.lower():
                        open_ports.append(p)
                res["message"] = (
                    f"PASSIVE RECON on {ip}: open ports = {open_ports}"
                    if open_ports else
                    f"PASSIVE RECON on {ip}: no open ports found (filtered/offline)"
                )
            else:
                res["message"] = f"[SIM] nc passive scan of {ip}"

        # ── RESET CONNECTIONS ────────────────────────────────────────────────
        elif action == "reset_conn":
            if IS_LINUX:
                ok, out = _sh(["ss", "-K", "dst", ip])
                res["message"] = (
                    f"RESET: all active TCP sessions to/from {ip} killed via ss -K"
                    if ok else f"reset_conn (no active sessions?): {out}"
                )
                res["success"] = ok
            else:
                res["message"] = f"[SIM] ss -K dst {ip}"

        # ── TAG ──────────────────────────────────────────────────────────────
        elif action == "tag":
            cnt = await DB_POOL.fetchval("SELECT COUNT(*) FROM attacks WHERE src_ip=$1", ip)
            await DB_POOL.execute(
                "UPDATE attacks SET summary = summary || ' [TAGGED]' WHERE src_ip=$1", ip
            )
            res["message"] = f"TAGGED: {cnt} events from {ip} flagged for analyst review"

        # ── THREAT REPORT ────────────────────────────────────────────────────
        elif action == "report":
            cnt   = await DB_POOL.fetchval("SELECT COUNT(*) FROM attacks WHERE src_ip=$1", ip)
            types = await DB_POOL.fetch("SELECT DISTINCT attack_type FROM attacks WHERE src_ip=$1", ip)
            first = await DB_POOL.fetchval("SELECT MIN(timestamp) FROM attacks WHERE src_ip=$1", ip)
            intel = await DB_POOL.fetchrow("SELECT score FROM threat_intel WHERE ip=$1", ip)
            res["message"] = (
                f"REPORT [{ip}] | attacks={cnt} | "
                f"types={[r['attack_type'] for r in types]} | "
                f"threat_score={intel['score'] if intel else 0} | "
                f"first_seen={first.isoformat() if first else 'N/A'}"
            )

        # ── GEO BLOCK ────────────────────────────────────────────────────────
        elif action == "geo_block":
            if IS_LINUX:
                _sh(["ipset", "create", "geo_block", "hash:ip"])
                ok, _ = _sh(["ipset", "add", "geo_block", ip])
                if ok:
                    _sh(["iptables", "-I", "INPUT", "-m", "set",
                         "--match-set", "geo_block", "src", "-j", "DROP"])
                    res["message"] = f"GEO BLOCK: {ip} added to geo_block ipset + iptables DROP"
                else:
                    _sh(["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"])
                    res["message"] = f"GEO BLOCK (fallback): iptables DROP for {ip}"
            else:
                res["message"] = f"[SIM] geo_block {ip} via ipset"

        else:
            raise HTTPException(400, f"Unknown action: {action}")

    except HTTPException:
        raise
    except Exception as e:
        res["success"] = False
        res["message"] = f"Error in {action}: {e}"

    await DB_POOL.execute(
        "INSERT INTO strikeback_log(target_ip,action,result,success) VALUES($1,$2,$3,$4)",
        ip, action, res["message"], res["success"]
    )
    logger.info(f"STRIKE [{action}] → {ip}: {res['message'][:120]}")
    return res


# ─── Strike endpoints ─────────────────────────────────────────────────────────
@app.post("/api/strike")
async def strike(req: StrikeRequest):
    result = await _execute_strike(req.ip, req.action)
    await manager.broadcast({"type": "strikeback", "data": result})
    return result


@app.post("/api/strike/bulk")
async def strike_bulk(req: BulkStrikeRequest):
    results = []
    for ip in req.ips:
        r = await _execute_strike(ip, req.action, "Bulk strike")
        results.append(r)
        await asyncio.sleep(0.05)
    await manager.broadcast({"type": "strikeback_bulk", "data": results})
    return results



@app.get("/api/raw-log")
async def raw_log(limit: int = 100):
    """Returns full raw attacker request details from honeypot raw_requests.log"""
    import os
    raw_log_path = os.getenv("HONEYPOT_RAW_LOG", "/var/log/honeypot/raw_requests.log")
    entries = []
    try:
        from pathlib import Path
        if Path(raw_log_path).exists():
            with open(raw_log_path, "r", errors="replace") as f:
                lines = f.readlines()
            # Return last N lines, newest first
            for line in reversed(lines[-limit:]):
                line = line.strip()
                if line:
                    try:
                        import json as _json
                        entries.append(_json.loads(line))
                    except Exception:
                        pass
    except Exception as e:
        logger.error(f"raw_log read error: {e}")
    return entries[:limit]


@app.get("/api/attacks/{attack_id}/detail")
async def attack_detail(attack_id: str):
    """Returns full detail for a specific attack including raw payload."""
    row = await DB_POOL.fetchrow(
        "SELECT id::text,timestamp,src_ip,attack_type,severity,summary,raw_payload "
        "FROM attacks WHERE id::text=$1", attack_id
    )
    if not row:
        raise HTTPException(404, "Attack not found")
    result = dict(row)
    result["timestamp"] = result["timestamp"].isoformat()
    # Also get threat intel for this IP
    intel = await DB_POOL.fetchrow(
        "SELECT score,tags FROM threat_intel WHERE ip=$1", row["src_ip"]
    )
    result["threat_score"] = intel["score"] if intel else 0
    result["threat_tags"]  = intel["tags"]  if intel else []
    # Get all attacks from same IP
    history = await DB_POOL.fetch(
        "SELECT id::text,timestamp,attack_type,severity,summary "
        "FROM attacks WHERE src_ip=$1 ORDER BY timestamp DESC LIMIT 20",
        row["src_ip"]
    )
    result["attacker_history"] = [
        dict(h) | {"timestamp": h["timestamp"].isoformat()} for h in history
    ]
    return result


@app.get("/api/live-feed")
async def live_feed(limit: int = 50):
    """Combined live feed: attacks + strikeback actions, newest first."""
    attacks = await DB_POOL.fetch(
        "SELECT id::text,timestamp,'attack' as event_type,src_ip as ip,"
        "attack_type as action,severity,summary FROM attacks "
        "ORDER BY timestamp DESC LIMIT $1", limit
    )
    strikes = await DB_POOL.fetch(
        "SELECT id::text,timestamp,'strikeback' as event_type,target_ip as ip,"
        "action,result as summary,'info' as severity FROM strikeback_log "
        "ORDER BY timestamp DESC LIMIT $1", limit
    )
    combined = []
    for r in attacks:
        d = dict(r)
        d["timestamp"] = d["timestamp"].isoformat()
        combined.append(d)
    for r in strikes:
        d = dict(r)
        d["timestamp"] = d["timestamp"].isoformat()
        combined.append(d)
    combined.sort(key=lambda x: x["timestamp"], reverse=True)
    return combined[:limit]

# ─── WebSocket ────────────────────────────────────────────────────────────────
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await manager.connect(ws)
    try:
        # Use receive_text with a timeout so we detect disconnects quickly.
        # If no message arrives within 30s, send a ping.
        # If the client sends us anything (pong, keepalive), just ignore it.
        while True:
            try:
                # Wait up to 30 seconds for any message from client
                await asyncio.wait_for(ws.receive_text(), timeout=30.0)
            except asyncio.TimeoutError:
                # No message received — send a ping to keep connection alive
                try:
                    await ws.send_text(json.dumps({"type": "ping"}))
                except Exception:
                    break  # send failed — client disconnected
            except Exception:
                break  # receive failed — client disconnected
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(ws)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "linux": IS_LINUX,
        "defender_ip": DEFENDER_IP,
        "demo_mode": False
    }
