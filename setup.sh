#!/usr/bin/env bash
# setup.sh - wire Snort 3 + custom rules + alert_json + responder into systemd.
# Usage:  sudo IFACE=eth0 HOME_NET="192.168.1.0/24" ./setup.sh
set -euo pipefail

IFACE="${IFACE:-eth0}"
HOME_NET="${HOME_NET:-192.168.1.0/24}"
SNORT_BIN="${SNORT_BIN:-$(command -v snort || true)}"
SNORT_CONF="${SNORT_CONF:-/usr/local/etc/snort/snort.lua}"   # source-build default
RULES_DIR="${RULES_DIR:-/usr/local/etc/snort/rules}"
LOG_DIR="/var/log/snort"
HERE="$(cd "$(dirname "$0")" && pwd)"

[[ $EUID -eq 0 ]] || { echo "Run as root"; exit 1; }
[[ -x "$SNORT_BIN" ]] || { echo "snort not found. Install Snort 3 first (see README)."; exit 1; }
[[ -f "$SNORT_CONF" ]] || { echo "Config $SNORT_CONF not found. Set SNORT_CONF=..."; exit 1; }

mkdir -p "$RULES_DIR" "$LOG_DIR"
install -m 644 "$HERE/local.rules" "$RULES_DIR/local.rules"
install -m 755 "$HERE/ids_responder.py" /usr/local/bin/ids_responder.py

# --- patch snort.lua (idempotent, with backup) ---
if ! grep -q "NIDS-PROJECT" "$SNORT_CONF"; then
  cp "$SNORT_CONF" "$SNORT_CONF.bak.$(date +%s)"
  sed -i "s|^HOME_NET *=.*|HOME_NET = '${HOME_NET}'  -- NIDS-PROJECT|" "$SNORT_CONF"
  cat >> "$SNORT_CONF" <<EOF

-- ===== NIDS-PROJECT additions =====
ips =
{
    enable_builtin_rules = true,
    variables = default_variables,
    rules = [[ include ${RULES_DIR}/local.rules ]],
}

alert_json =
{
    file = true,
    limit = 100,   -- rotate at 100 MB
    fields = 'timestamp msg src_addr src_port dst_addr dst_port proto sid priority class',
}
EOF
fi

echo "Validating configuration..."
"$SNORT_BIN" -c "$SNORT_CONF" -T >/dev/null && echo "Config OK"

# --- systemd: Snort sensor ---
cat > /etc/systemd/system/snort-ids.service <<EOF
[Unit]
Description=Snort 3 network IDS sensor
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${SNORT_BIN} -c ${SNORT_CONF} -i ${IFACE} -l ${LOG_DIR} -k none
Restart=on-failure
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

# --- systemd: response daemon (DRY-RUN by default; add --enforce when ready) ---
cat > /etc/systemd/system/snort-responder.service <<EOF
[Unit]
Description=Snort automated response daemon
After=snort-ids.service

[Service]
ExecStart=/usr/bin/python3 /usr/local/bin/ids_responder.py \\
  --alert-file ${LOG_DIR}/alert_json.txt \\
  --whitelist 127.0.0.0/8,::1,${HOME_NET%/*} \\
  --threshold 5 --window 60 --block-seconds 3600
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now snort-ids.service snort-responder.service
echo
echo "Running. Watch alerts:   tail -f ${LOG_DIR}/alert_json.txt"
echo "Watch responder:         journalctl -u snort-responder -f"
echo "To enable real blocking, add --enforce to the responder ExecStart and restart it."
echo "IMPORTANT: add your gateway, DNS and admin IPs to --whitelist first."
