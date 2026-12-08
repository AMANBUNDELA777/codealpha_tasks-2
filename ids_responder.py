 #!/usr/bin/env python3
"""
ids_responder.py - automated response for Snort 3 alert_json output.

Tails Snort's alert_json.txt continuously, counts alerts per source IP in a
sliding window, and when a source crosses the threshold (or triggers a
critical rule) it is blocked with iptables for a limited time, then
unblocked automatically.

Safety:
  * Dry-run by default. Nothing is blocked unless you pass --enforce.
  * Whitelisted networks / IPs are never blocked (put your gateway, DNS,
    admin workstation and monitoring hosts there).
  * Blocks expire (default 1 hour) and are removed on shutdown.

Requires: Python 3.8+, root (for iptables), Snort with alert_json enabled.
"""
import argparse
import ipaddress
import json
import logging
import os
import signal
import subprocess
import sys
import time
from collections import defaultdict, deque

# Rules that justify an immediate block on a single hit (SQLi, traversal,
# command injection, SSH/RDP brute force).
CRITICAL_SIDS = {1000010, 1000011, 1000030, 1000031, 1000033, 1000034, 1000035}
# Rules that are informational only and never count toward blocking.
IGNORED_SIDS = {1009999}

running = True


def parse_args():
    p = argparse.ArgumentParser(description="Snort alert -> automated response")
    p.add_argument("--alert-file", default="/var/log/snort/alert_json.txt")
    p.add_argument("--threshold", type=int, default=5,
                   help="alerts from one source inside --window that trigger a block")
    p.add_argument("--window", type=int, default=60, help="sliding window, seconds")
    p.add_argument("--block-seconds", type=int, default=3600, help="block duration")
    p.add_argument("--whitelist", default="127.0.0.0/8,::1",
                   help="comma-separated IPs/CIDRs that are never blocked")
    p.add_argument("--chain", default="INPUT", help="iptables chain to insert DROP rules in")
    p.add_argument("--log-file", default="/var/log/snort/responder.log")
    p.add_argument("--enforce", action="store_true",
                   help="actually block (default is dry-run: log only)")
    return p.parse_args()


def setup_logging(path):
    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        handlers.append(logging.FileHandler(path))
    except OSError as exc:
        print(f"warning: cannot open log file {path}: {exc}", file=sys.stderr)
    logging.basicConfig(level=logging.INFO, handlers=handlers,
                        format="%(asctime)s %(levelname)s %(message)s")


def parse_whitelist(text):
    nets = []
    for item in text.split(","):
        item = item.strip()
        if item:
            nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def is_whitelisted(ip, nets):
    return any(ip in n for n in nets)


def ipt(ip):
    """Return the right iptables binary for the address family."""
    return "ip6tables" if ip.version == 6 else "iptables"


def rule_exists(ip, chain):
    cmd = [ipt(ip), "-C", chain, "-s", str(ip), "-j", "DROP"]
    return subprocess.run(cmd, capture_output=True).returncode == 0


def block(ip, chain):
    if rule_exists(ip, chain):
        return True
    cmd = [ipt(ip), "-I", chain, "1", "-s", str(ip), "-j", "DROP"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        logging.error("iptables block failed for %s: %s", ip, res.stderr.strip())
        return False
    return True


def unblock(ip, chain):
    while rule_exists(ip, chain):
        cmd = [ipt(ip), "-D", chain, "-s", str(ip), "-j", "DROP"]
        if subprocess.run(cmd, capture_output=True).returncode != 0:
            break


def follow(path):
    """Yield new lines from a file forever, surviving rotation/truncation."""
    f = None
    inode = None
    while running:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            time.sleep(1)
            continue
        if f is None or st.st_ino != inode or st.st_size < f.tell():
            if f:
                f.close()
            f = open(path, "r", errors="replace")
            inode = st.st_ino
            f.seek(0, os.SEEK_END)  # only react to new alerts
            logging.info("Following %s", path)
        line = f.readline()
        if line:
            yield line
        else:
            time.sleep(0.5)


def get_src(event):
    src = event.get("src_addr") or event.get("src_ap", "").rsplit(":", 1)[0]
    try:
        return ipaddress.ip_address(src)
    except ValueError:
        return None


def main():
    global running
    args = parse_args()
    setup_logging(args.log_file)

    if args.enforce and os.geteuid() != 0:
        sys.exit("--enforce needs root (iptables)")

    whitelist = parse_whitelist(args.whitelist)
    hits = defaultdict(deque)   # ip -> timestamps of recent alerts
    blocked = {}                # ip -> unblock time

    def shutdown(*_):
        global running
        running = False

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    mode = "ENFORCE" if args.enforce else "DRY-RUN"
    logging.info("Responder started (%s) threshold=%d/%ds block=%ds",
                 mode, args.threshold, args.window, args.block_seconds)

    last_expiry_check = 0.0
    for line in follow(args.alert_file):
        now = time.time()

        # Expire old blocks
        if now - last_expiry_check > 5:
            last_expiry_check = now
            for ip, until in list(blocked.items()):
                if now >= until:
                    if args.enforce:
                        unblock(ip, args.chain)
                    logging.info("UNBLOCK %s (block expired)", ip)
                    del blocked[ip]

        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        sid = ev.get("sid")
        ip = get_src(ev)
        if ip is None or sid in IGNORED_SIDS:
            continue

        msg = ev.get("msg", "")
        logging.warning("ALERT sid=%s src=%s dst=%s msg=%s",
                        sid, ip, ev.get("dst_addr", "?"), msg)

        if ip in blocked or is_whitelisted(ip, whitelist):
            continue

        q = hits[ip]
        q.append(now)
        while q and now - q[0] > args.window:
            q.popleft()

        if sid in CRITICAL_SIDS or len(q) >= args.threshold:
            reason = f"critical rule {sid}" if sid in CRITICAL_SIDS else \
                     f"{len(q)} alerts in {args.window}s"
            if args.enforce:
                ok = block(ip, args.chain)
            else:
                ok = True
            if ok:
                blocked[ip] = now + args.block_seconds
                logging.error("%s %s for %ds (%s)",
                              "BLOCK" if args.enforce else "WOULD BLOCK",
                              ip, args.block_seconds, reason)
            hits.pop(ip, None)

    # Clean shutdown: remove our rules
    if args.enforce:
        for ip in blocked:
            unblock(ip, args.chain)
    logging.info("Responder stopped")


if __name__ == "__main__":
    main()
