#!/bin/bash
# StrikeBack Linux — Installer
# Usage: sudo bash install.sh

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

echo -e "${BOLD}${CYAN}"
echo "╔══════════════════════════════════════════════════════╗"
echo "║   StrikeBack — Linux/Kali Installer                 ║"
echo "╚══════════════════════════════════════════════════════╝"
echo -e "${NC}"

[ "$EUID" -ne 0 ] && { echo -e "${RED}Run as root: sudo bash install.sh${NC}"; exit 1; }

# ── Step 1: Detect best IP ────────────────────────────────────────────────────
echo -e "${YELLOW}[1/7] Detecting network interfaces...${NC}"

# Show all IPs to user
echo ""
echo "  Detected IPs:"
ip addr show | grep "inet " | grep -v "127.0.0.1" | while read -r line; do
    echo "    $line"
done
echo ""

# Priority order for IP selection:
# 1. 192.168.56.x  — VirtualBox Host-Only (best for lab)
# 2. 192.168.x.x   — real LAN
# 3. 10.x.x.x      — corporate/VPN LAN (but NOT 10.0.2.x VirtualBox NAT)
# 4. anything else

KALI_IP=""

# First choice: 192.168.56.x (VirtualBox Host-Only — attacker VMs can reach this)
KALI_IP=$(ip addr show | grep "inet " | grep -oP "inet \K192\.168\.56\.[0-9]+" | head -1)

# Second choice: any other 192.168.x.x (real LAN)
if [ -z "$KALI_IP" ]; then
    KALI_IP=$(ip addr show | grep "inet " | grep -oP "inet \K192\.168\.[0-9]+\.[0-9]+" | grep -v "192\.168\.56\." | head -1)
fi

# Third choice: 10.x.x.x but NOT 10.0.2.x (VirtualBox NAT — useless for remote attacks)
if [ -z "$KALI_IP" ]; then
    KALI_IP=$(ip addr show | grep "inet " | grep -oP "inet \K10\.[0-9]+\.[0-9]+\.[0-9]+" | grep -v "^10\.0\.2\." | head -1)
fi

# Last resort: whatever ip route says (may be NAT)
if [ -z "$KALI_IP" ]; then
    KALI_IP=$(ip route get 8.8.8.8 2>/dev/null | grep -oP "src \K[\d.]+" | head -1)
fi

# Still nothing
if [ -z "$KALI_IP" ]; then
    KALI_IP="127.0.0.1"
fi

echo -e "${GREEN}  Selected IP: ${BOLD}${KALI_IP}${NC}"

if echo "$KALI_IP" | grep -qE "^10\.0\.2\."; then
    echo ""
    echo -e "${RED}  ⚠  Using VirtualBox NAT IP — remote machines cannot reach you directly."
    echo -e "     Add a Host-Only adapter in VirtualBox for a proper two-machine lab.${NC}"
elif echo "$KALI_IP" | grep -qE "^192\.168\.56\."; then
    echo -e "${GREEN}  ✓  VirtualBox Host-Only adapter detected — attacker VMs can reach this IP${NC}"
fi
echo ""

# ── Step 2: Install packages ──────────────────────────────────────────────────
echo -e "${YELLOW}[2/7] Installing system packages...${NC}"
apt-get update -qq 2>/dev/null
apt-get install -y -qq docker.io docker-compose curl wget iptables \
    iproute2 ipset netcat-openbsd python3 util-linux 2>/dev/null || true

# ── Step 3: Start Docker ──────────────────────────────────────────────────────
echo -e "${YELLOW}[3/7] Starting Docker...${NC}"
systemctl start docker  2>/dev/null || service docker start 2>/dev/null || true
systemctl enable docker 2>/dev/null || true

# ── Step 4: IP forwarding ─────────────────────────────────────────────────────
echo -e "${YELLOW}[4/7] Enabling IP forwarding...${NC}"
sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "net.ipv4.ip_forward=1" >> /etc/sysctl.conf 2>/dev/null || true

# ── Step 5: Kernel modules ────────────────────────────────────────────────────
echo -e "${YELLOW}[5/7] Loading iptables modules...${NC}"
modprobe ip_tables    2>/dev/null || true
modprobe iptable_nat  2>/dev/null || true
modprobe ip_conntrack 2>/dev/null || true

# ── Step 6: Write DEFENDER_IP into docker-compose ────────────────────────────
echo -e "${YELLOW}[6/7] Writing config with DEFENDER_IP=${KALI_IP}...${NC}"
cd "$(dirname "$0")/.."

# Replace whatever DEFENDER_IP currently is with the detected IP
sed -i "s|DEFENDER_IP:.*|DEFENDER_IP:  \"${KALI_IP}\"   # auto-detected by install.sh|" docker-compose.yml
echo -e "${GREEN}  DEFENDER_IP = ${KALI_IP}${NC}"

# ── Step 7: Build and start ───────────────────────────────────────────────────
echo -e "${YELLOW}[7/7] Building and starting StrikeBack...${NC}"
docker-compose down 2>/dev/null || true
docker-compose up --build -d

echo ""
echo -e "${YELLOW}Waiting for services to become healthy...${NC}"
for i in $(seq 1 40); do
    if curl -sf http://127.0.0.1:8000/health >/dev/null 2>&1; then
        echo -e "${GREEN}  ✓ Backend ready!${NC}"; break
    fi
    printf "."
    sleep 3
done
echo ""

# ── Print summary ─────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${GREEN}╔════════════════════════════════════════════════════════════╗"
echo        "║   StrikeBack is RUNNING                                    ║"
echo        "╠════════════════════════════════════════════════════════════╣"
printf     "║  Kali IP (defender)  : %-37s ║\n" "$KALI_IP"
echo        "╠════════════════════════════════════════════════════════════╣"
echo        "║  On this Kali machine:                                     ║"
echo        "║    Dashboard  → http://127.0.0.1:3000                      ║"
echo        "║    API Docs   → http://127.0.0.1:8000/docs                 ║"
echo        "╠════════════════════════════════════════════════════════════╣"
echo        "║  From attacker machine (same network):                     ║"
printf     "║    Honeypot   → http://%-37s ║\n" "${KALI_IP}:8080"
printf     "║    Dashboard  → http://%-37s ║\n" "${KALI_IP}:3000"
printf     "║    SSH Trap   → ssh root@%s -p 2222%-7s ║\n" "$KALI_IP" ""
echo        "╠════════════════════════════════════════════════════════════╣"
echo        "║  Dashboard is EMPTY until attacks arrive                   ║"
echo        "║  Test: sudo bash scripts/test_attacks.sh                   ║"
echo -e     "╚════════════════════════════════════════════════════════════╝${NC}"
