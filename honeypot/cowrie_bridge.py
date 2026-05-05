"""
Cowrie Log Bridge
Reads Cowrie JSON log and writes normalized events to shared events.log
"""

import asyncio, json, logging, os
from pathlib import Path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [cowrie-bridge] %(message)s")
logger = logging.getLogger("cowrie_bridge")

COWRIE_LOG = os.getenv("COWRIE_LOG", "/cowrie/var/log/cowrie/cowrie.json")
OUT_LOG    = os.getenv("OUT_LOG",    "/var/log/honeypot/events.log")
_pos = 0

def map_event(ev: dict) -> dict | None:
    src  = ev.get("src_ip", ev.get("peerIP", "unknown"))
    # Same-machine SSH: substitute so attacks show in dashboard
    if src in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        src = "same-machine-attacker"
    eid  = ev.get("eventid", "")
    if eid == "cowrie.login.failed":
        return {"ip": src, "type": "brute_force", "path": "/ssh",
                "payload": f"user={ev.get('username','')} pass={ev.get('password','')}"}
    if eid == "cowrie.command.input":
        return {"ip": src, "type": "ssh_command", "path": "/ssh/shell",
                "payload": ev.get("input", "")}
    if eid == "cowrie.session.connect":
        return {"ip": src, "type": "brute_force", "path": "/ssh",
                "payload": f"SSH connect from {src}:{ev.get('src_port','')}"}
    return None

def tail_and_bridge():
    global _pos
    Path(OUT_LOG).parent.mkdir(parents=True, exist_ok=True)
    if not Path(COWRIE_LOG).exists():
        return
    try:
        with open(COWRIE_LOG) as f:
            f.seek(_pos)
            lines = f.readlines()
            _pos = f.tell()
        for line in lines:
            line = line.strip()
            if not line: continue
            try:
                ev = json.loads(line)
                mapped = map_event(ev)
                if mapped:
                    with open(OUT_LOG, "a") as out:
                        out.write(json.dumps(mapped) + "\n")
                    logger.info(f"Bridged: {mapped['type']} from {mapped['ip']}")
            except json.JSONDecodeError:
                pass
    except Exception as e:
        logger.error(f"Bridge error: {e}")

async def main():
    logger.info("Cowrie bridge starting...")
    while True:
        tail_and_bridge()
        await asyncio.sleep(2)

if __name__ == "__main__":
    asyncio.run(main())
