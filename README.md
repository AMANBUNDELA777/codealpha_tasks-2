# Snort 3 Network Intrusion Detection System

```
 Network traffic ──► Snort 3 sensor ──► alert_json.txt ──► ids_responder.py ──► iptables DROP (timed)
                     (local.rules)       (alerts/logs)       (threshold logic)     + responder.log
```

| File | Purpose |
|---|---|
| `local.rules` | 18 custom detection rules (recon, brute force, web attacks, DoS) |
| `setup.sh` | Patches `snort.lua`, installs rules, creates systemd services |
| `ids_responder.py` | Tails alerts, blocks repeat/critical offenders, auto-unblocks |

## 1. Install Snort 3
Use your distro package if it ships Snort 3, otherwise build from source following the
official guide at https://www.snort.org (needs libdaq, libpcap, PCRE, hwloc, LuaJIT, OpenSSL, zlib).
Confirm with `snort -V`.

## 2. Deploy
```bash
sudo IFACE=eth0 HOME_NET="192.168.1.0/24" ./setup.sh
```
Place the sensor where it sees the traffic you care about: a SPAN/mirror port on a switch,
a network tap, or on the gateway itself. A sensor on a normal host only sees that host's traffic.

## 3. Test (only on networks you own / are authorised to test)
From a **different** machine against a protected host (`T`):
```bash
ping -c 15 -i 0.2 T                                   # sid 1000004 ping sweep / 1009999 test
nmap -sS -p 1-1000 T                                  # sid 1000001 SYN scan
curl "http://T/?id=1%20UNION%20SELECT%20null"         # sid 1000030 SQLi
curl "http://T/?f=../../etc/passwd"                   # sid 1000033/1000034
for i in $(seq 6); do nc -w1 T 22 </dev/null; done    # sid 1000010 SSH brute force
```
Watch: `tail -f /var/log/snort/alert_json.txt` and `journalctl -u snort-responder -f`.

## 4. Response mechanism
- **Dry-run by default** (logs `WOULD BLOCK`). Once alerts look accurate, edit
  `/etc/systemd/system/snort-responder.service`, add `--enforce`, then
  `systemctl daemon-reload && systemctl restart snort-responder`.
- Block triggers: 5 alerts from one source in 60 s, or a single *critical* rule (SQLi, traversal, SSH/RDP brute force).
- Blocks last 1 hour, are removed automatically, and are cleared on shutdown.
- **Always whitelist** gateway, DNS, admin and monitoring IPs (`--whitelist`). An attacker spoofing
  your gateway's address could otherwise trick the responder into cutting you off.
- Inspect/remove manually: `iptables -L INPUT -n --line-numbers`, `iptables -D INPUT -s <ip> -j DROP`.

## 5. Tuning and hardening
- Run for a few days in dry-run, review false positives, then adjust `count`/`seconds` in `local.rules`
  and delete `sid:1009999` (test rule).
- Add community/registered rulesets and set `include` lines in `snort.lua` for broader coverage.
- Encrypted (HTTPS) traffic can't be inspected by URI rules; place the sensor behind a TLS terminator or use a WAF.
- For true inline prevention use Snort's inline DAQ (`afpacket` inline or NFQ) and `drop`/`reject` rule actions
  instead of an external responder.
- Forward `alert_json.txt` to a SIEM (Wazuh, ELK, Splunk) for long-term retention and dashboards.
- Rotate logs (`logrotate`) and monitor disk usage on `/var/log/snort`.
