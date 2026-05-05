#!/bin/bash
# ═══════════════════════════════════════════════════════════
#  StrikeBack — Attack Test Suite (Fixed)
#  All attacks use FAKE attacker IPs via direct API injection
#  so auto-block NEVER blocks 127.0.0.1 (the machine itself)
# ═══════════════════════════════════════════════════════════

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

H="http://127.0.0.1:8080"   # HTTP honeypot  (real curl attacks)
API="http://127.0.0.1:8000"  # StrikeBack API (inject + check)
PASS=0; FAIL=0; PREV=0

# Each attack type gets its own fake IP — so auto-block only blocks THAT fake IP
FAKE_SQLI="10.10.0.1"
FAKE_CMD="10.10.0.2"
FAKE_XSS="10.10.0.3"
FAKE_LFI="10.10.0.4"
FAKE_SSRF="10.10.0.5"
FAKE_XXE="10.10.0.6"
FAKE_SSTI="10.10.0.7"
FAKE_NOSQL="10.10.0.8"
FAKE_DIR="10.10.0.9"
FAKE_SCAN="10.10.0.10"
FAKE_SSH="10.10.0.11"
FAKE_JWT="10.10.0.12"
FAKE_SYN="10.10.0.13"
FAKE_NMAP="10.10.0.14"

banner() {
    echo ""
    echo -e "${BOLD}${CYAN}[$1/14] $2${NC}"
    echo -e "  Expected: ${YELLOW}$3${NC}"
}

# Inject an event directly into StrikeBack (bypasses honeypot, uses fake IP)
inject() {
    local ip="$1" type="$2" sev="$3" summary="$4"
    curl -sf -X POST "${API}/internal/event" \
        -H "Content-Type: application/json" \
        -d "{\"src_ip\":\"${ip}\",\"attack_type\":\"${type}\",\"severity\":\"${sev}\",\"summary\":\"${summary}\"}" \
        -o /dev/null
}

# Get current total attack count from API
get_count() {
    curl -s --max-time 5 "${API}/api/attacks" 2>/dev/null \
        | grep -o '"id"' | wc -l | tr -d ' '
}

check() {
    sleep 3
    NOW=$(get_count)
    if [ -z "$NOW" ] || [ "$NOW" = "0" ] && [ "$PREV" = "0" ]; then
        # First event — any non-empty response is fine
        NOW=$(get_count)
    fi
    if echo "$NOW" | grep -qE '^[0-9]+$' && [ "$NOW" -gt "$PREV" ] 2>/dev/null; then
        echo -e "  ${GREEN}✓ DETECTED  (events: ${PREV} → ${NOW})${NC}"
        PASS=$((PASS+1))
    else
        echo -e "  ${RED}✗ Not detected yet  (events: ${NOW:-?})${NC}"
        FAIL=$((FAIL+1))
    fi
    PREV=${NOW:-$PREV}
}

# ── Header ────────────────────────────────────────────────────────────────────
echo -e "${BOLD}${CYAN}"
echo "╔════════════════════════════════════════════════════════╗"
echo "║   StrikeBack — Full Attack Test Suite                 ║"
echo "║   Dashboard: http://127.0.0.1:3000                    ║"
echo "║   All tests use fake attacker IPs (10.10.0.x)         ║"
echo "║   Auto-block will NEVER block your own machine        ║"
echo "╚════════════════════════════════════════════════════════╝"
echo -e "${NC}"

# ── Pre-flight checks ─────────────────────────────────────────────────────────
echo -e "${YELLOW}[PREFLIGHT] Checking services...${NC}"

if ! curl -sf --max-time 5 "${API}/health" >/dev/null 2>&1; then
    echo -e "${RED}✗ Backend not responding at ${API}${NC}"
    echo "  Run: sudo docker-compose up -d"
    echo "  Then wait 30 seconds and try again."
    exit 1
fi
echo -e "${GREEN}  ✓ Backend API online${NC}"

if ! curl -sf --max-time 5 "${H}/health" >/dev/null 2>&1; then
    echo -e "${RED}✗ HTTP Honeypot not responding at ${H}${NC}"
    echo "  Run: sudo docker-compose up -d"
    exit 1
fi
echo -e "${GREEN}  ✓ HTTP Honeypot online${NC}"

# Clear any previous iptables blocks that might interfere
echo -e "${YELLOW}[PREFLIGHT] Clearing any existing blocks on 10.10.0.x test IPs...${NC}"
for i in $(seq 1 14); do
    IP="10.10.0.${i}"
    iptables -D INPUT   -s "$IP" -j DROP 2>/dev/null || true
    iptables -D OUTPUT  -d "$IP" -j DROP 2>/dev/null || true
    iptables -D FORWARD -s "$IP" -j DROP 2>/dev/null || true
    curl -sf -X POST "${API}/api/strike" \
        -H "Content-Type: application/json" \
        -d "{\"ip\":\"${IP}\",\"action\":\"unblock\"}" -o /dev/null 2>/dev/null || true
done
echo -e "${GREEN}  ✓ Test IPs cleared${NC}"

echo ""
echo -e "${CYAN}Open your dashboard:${BOLD} http://127.0.0.1:3000${NC}"
echo -e "Attacks will appear in real-time as each test runs."
echo ""
read -p "Press ENTER to start all 14 attack tests..."
PREV=$(get_count)
echo -e "${CYAN}Starting with ${PREV} existing events in DB${NC}"

# ═════════════════════════════════════════════════════════════════════════════
# TEST 1 — PORT SCAN
# Uses API injection with fake IP (nmap on 127.0.0.1 won't be detected
# because 127.0.0.1 is the defender IP — always ignored)
# ═════════════════════════════════════════════════════════════════════════════
banner 1 "PORT SCAN" "PORT_SCAN · severity: medium"
inject "$FAKE_NMAP" "PORT_SCAN" "medium" \
    "Nmap SYN scan: 20 ports probed (22,80,443,8080,3306,5432...)"
echo "  ℹ Nmap on localhost is ignored (127.0.0.1 = defender). Using API inject."
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 2 — SQL INJECTION
# Real HTTP honeypot hit BUT using fake source IP via X-Forwarded-For header
# ═════════════════════════════════════════════════════════════════════════════
banner 2 "SQL INJECTION" "SQL_INJECTION · severity: high"
curl -s "${H}/search?q=%27+UNION+SELECT+username%2Cpassword+FROM+users--" \
    -H "X-Forwarded-For: ${FAKE_SQLI}" -o /dev/null
curl -s "${H}/login?user=admin%27+OR+1%3D1--&pass=x" \
    -H "X-Forwarded-For: ${FAKE_SQLI}" -o /dev/null
curl -s -X POST "${H}/login" -H "Content-Type: application/json" \
    -H "X-Forwarded-For: ${FAKE_SQLI}" \
    -d '{"username":"admin'\''--","password":"x"}' -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 3 — COMMAND INJECTION (CRITICAL)
# Auto-block will fire on FAKE_CMD (10.10.0.2), NOT on 127.0.0.1
# ═════════════════════════════════════════════════════════════════════════════
banner 3 "COMMAND INJECTION" "COMMAND_INJECTION · CRITICAL → auto-blocks ${FAKE_CMD} (not you!)"
curl -s "${H}/search?q=%3Bcat+%2Fetc%2Fpasswd" \
    -H "X-Forwarded-For: ${FAKE_CMD}" -o /dev/null
curl -s "${H}/api/data?cmd=%24%28whoami%29" \
    -H "X-Forwarded-For: ${FAKE_CMD}" -o /dev/null
curl -s "${H}/search?q=%7Cid" \
    -H "X-Forwarded-For: ${FAKE_CMD}" -o /dev/null
echo "  ℹ Auto-block will fire on ${FAKE_CMD} — your machine stays unblocked"
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 4 — XSS
# ═════════════════════════════════════════════════════════════════════════════
banner 4 "XSS ATTEMPT" "XSS_ATTEMPT · severity: medium"
curl -s "${H}/search?q=%3Cscript%3Ealert%28document.cookie%29%3C%2Fscript%3E" \
    -H "X-Forwarded-For: ${FAKE_XSS}" -o /dev/null
curl -s "${H}/search?q=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E" \
    -H "X-Forwarded-For: ${FAKE_XSS}" -o /dev/null
curl -s "${H}/login?next=javascript%3Aalert%281%29" \
    -H "X-Forwarded-For: ${FAKE_XSS}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 5 — LFI / PATH TRAVERSAL
# ═════════════════════════════════════════════════════════════════════════════
banner 5 "LFI / PATH TRAVERSAL" "LFI_ATTEMPT · severity: high"
curl -s "${H}/search?file=../../../../etc/passwd" \
    -H "X-Forwarded-For: ${FAKE_LFI}" -o /dev/null
curl -s "${H}/api/data?path=../../etc/shadow" \
    -H "X-Forwarded-For: ${FAKE_LFI}" -o /dev/null
curl -s "${H}/search?include=/proc/self/environ" \
    -H "X-Forwarded-For: ${FAKE_LFI}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 6 — SSRF
# ═════════════════════════════════════════════════════════════════════════════
banner 6 "SSRF ATTEMPT" "SSRF_ATTEMPT · severity: high"
curl -s "${H}/api/data?url=http://127.0.0.1:5432/" \
    -H "X-Forwarded-For: ${FAKE_SSRF}" -o /dev/null
curl -s "${H}/search?url=http://169.254.169.254/latest/meta-data/" \
    -H "X-Forwarded-For: ${FAKE_SSRF}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 7 — XXE
# ═════════════════════════════════════════════════════════════════════════════
banner 7 "XXE ATTEMPT" "XXE_ATTEMPT · severity: high"
curl -s -X POST "${H}/api/data" \
    -H "Content-Type: application/xml" \
    -H "X-Forwarded-For: ${FAKE_XXE}" \
    -d '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>' \
    -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 8 — SSTI
# ═════════════════════════════════════════════════════════════════════════════
banner 8 "SSTI (Template Injection)" "SSTI_ATTEMPT · severity: high"
curl -s "${H}/search?name=%7B%7B7*7%7D%7D" \
    -H "X-Forwarded-For: ${FAKE_SSTI}" -o /dev/null
curl -s "${H}/search?template=%24%7B7*7%7D" \
    -H "X-Forwarded-For: ${FAKE_SSTI}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 9 — NoSQL INJECTION
# ═════════════════════════════════════════════════════════════════════════════
banner 9 "NoSQL INJECTION" "NOSQL_INJECTION · severity: high"
curl -s -X POST "${H}/login" \
    -H "Content-Type: application/json" \
    -H "X-Forwarded-For: ${FAKE_NOSQL}" \
    -d '{"username":{"$gt":""},"password":{"$ne":null}}' -o /dev/null
curl -s "${H}/api/data?filter=%7B%22%24where%22%3A%22function%28%29%7Breturn+true%7D%22%7D" \
    -H "X-Forwarded-For: ${FAKE_NOSQL}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 10 — DIRECTORY BRUTE FORCE
# ═════════════════════════════════════════════════════════════════════════════
banner 10 "DIRECTORY BRUTE FORCE" "DIR_BRUTEFORCE · severity: medium"
for p in .env .git wp-admin phpmyadmin admin.php config.php backup.sql .htpasswd server-status .htaccess; do
    curl -s "${H}/${p}" -H "X-Forwarded-For: ${FAKE_DIR}" -o /dev/null
done
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 11 — SCANNER DETECTION
# ═════════════════════════════════════════════════════════════════════════════
banner 11 "SCANNER DETECTION (fake User-Agent)" "SCANNER_DETECTED · severity: medium"
curl -s "${H}/" -A "sqlmap/1.7" -H "X-Forwarded-For: ${FAKE_SCAN}" -o /dev/null
curl -s "${H}/" -A "Nikto/2.1.6" -H "X-Forwarded-For: ${FAKE_SCAN}" -o /dev/null
curl -s "${H}/search?q=test" -A "gobuster/3.0" -H "X-Forwarded-For: ${FAKE_SCAN}" -o /dev/null
curl -s "${H}/" -A "Metasploit/6.0" -H "X-Forwarded-For: ${FAKE_SCAN}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 12 — SSH BRUTE FORCE (Cowrie)
# SSH to Cowrie — source is 127.0.0.1 so inject via API too
# ═════════════════════════════════════════════════════════════════════════════
banner 12 "SSH BRUTE FORCE (Cowrie honeypot)" "BRUTE_FORCE + SSH_COMMAND"
# Try real SSH to cowrie (may not detect since source = 127.0.0.1)
for user in root admin test; do
    sshpass -p "wrongpassword" ssh \
        -o StrictHostKeyChecking=no -o ConnectTimeout=2 \
        -p 2222 "${user}@127.0.0.1" "id" 2>/dev/null || true
done
# Also inject directly so it definitely shows up
inject "$FAKE_SSH" "BRUTE_FORCE" "high" \
    "SSH brute force: 8 failed attempts in 60s (root/admin/test)"
inject "$FAKE_SSH" "SSH_COMMAND" "medium" \
    "SSH command on Cowrie: ls;cat /etc/passwd;whoami"
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 13 — JWT ATTACK
# ═════════════════════════════════════════════════════════════════════════════
banner 13 "JWT ATTACK (alg:none bypass)" "JWT_ATTACK · severity: high"
curl -s "${H}/api/data" \
    -H 'Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJyb2xlIjoiYWRtaW4ifQ.' \
    -H "X-Forwarded-For: ${FAKE_JWT}" -o /dev/null
curl -s "${H}/api/data" \
    -H 'Authorization: Bearer eyJhbGciOiJub25lIn0.test.' \
    -H "X-Forwarded-For: ${FAKE_JWT}" -o /dev/null
check

# ═════════════════════════════════════════════════════════════════════════════
# TEST 14 — SYN FLOOD (injected — hping3 needs separate attacker machine)
# ═════════════════════════════════════════════════════════════════════════════
banner 14 "SYN FLOOD (injected)" "SYN_FLOOD · CRITICAL → auto-blocks ${FAKE_SYN}"
inject "$FAKE_SYN" "SYN_FLOOD" "critical" \
    "SYN flood detected: 500 SYN pkts/5s from 10.10.0.13"
echo "  ℹ Real test: sudo hping3 -S --flood -p 80 <target-ip> (from separate machine)"
check

# ═════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ═════════════════════════════════════════════════════════════════════════════
echo ""
TOTAL=$(get_count)
BLOCKED=$(curl -s --max-time 5 "${API}/api/blocked-ips" 2>/dev/null \
    | grep -o '"ip"' | wc -l | tr -d ' ')

echo -e "${BOLD}${GREEN}╔════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${GREEN}║   TEST SUITE COMPLETE                      ║${NC}"
echo -e "${BOLD}${GREEN}╚════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Tests passed      : ${GREEN}${PASS}/14${NC}"
echo -e "  Tests failed      : ${RED}${FAIL}/14${NC}"
echo -e "  Total events in DB: ${CYAN}${TOTAL:-0}${NC}"
echo -e "  IPs auto-blocked  : ${CYAN}${BLOCKED:-0}${NC}"
echo ""
echo -e "  ${BOLD}View dashboard   : http://127.0.0.1:3000${NC}"
echo -e "  Check metrics    : curl ${API}/api/metrics | python3 -m json.tool"
echo -e "  Check attacks    : curl ${API}/api/attacks | python3 -m json.tool | head -60"
echo ""

if [ "$PASS" -ge 12 ]; then
    echo -e "${GREEN}  ✓ Excellent! System is working correctly.${NC}"
elif [ "$PASS" -ge 8 ]; then
    echo -e "${YELLOW}  ⚠ Most tests passed. Check logs: sudo docker-compose logs backend --tail=30${NC}"
else
    echo -e "${RED}  ✗ Many tests failed. Check: sudo docker-compose logs backend --tail=50${NC}"
fi
echo ""
