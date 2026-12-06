#!/usr/bin/env python3
"""
quantum_btc_alarm.py — a "Q-Day" tripwire for Bitcoin.

Watches for the on-chain and off-chain signs you'd expect to see first if
someone started using a quantum computer to steal coins whose public keys
are already exposed, and pushes an alert to your phone.

Signals checked on every run:
  1. P2PK spends in new blocks   (Satoshi-era coins; ~1.7M BTC, keys exposed since mining)
  2. Bare-multisig (P2MS) spends (another "structurally exposed" script type)
  3. Watchlist addresses          (any address you add: puzzle addresses, dormant whales...)
  4. Sudden BTC price crash       (market reaction is often the first thing you'd notice)
  5. News headlines               (Google News RSS, quantum + theft keywords)

No third-party packages needed (Python 3.8+ standard library only).

Notifications go to ntfy.sh (free phone app, no account) and, optionally, Telegram.

Run it every 5 minutes with cron, e.g.:
  */5 * * * * /usr/bin/python3 /path/to/quantum_btc_alarm.py >> /path/to/alarm.log 2>&1
"""

import json
import os
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

# ───────────────────────────── CONFIG ─────────────────────────────
# Esplora-compatible API. Public mempool.space works; your own node's
# mempool/Esplora instance (Umbrel, Start9, RaspiBlitz...) is better: no rate limits.
API = os.environ.get("BTC_API", "https://mempool.space/api")

# Pick a long, hard-to-guess topic name — anyone who knows it can read/post to it.
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "change-me-q-day-alarm-7f3k2")
NTFY_SERVER = os.environ.get("NTFY_SERVER", "https://ntfy.sh")

# Optional Telegram (leave blank to skip)
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")

STATE_FILE = os.environ.get(
    "ALARM_STATE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "alarm_state.json")
)

# --- Thresholds (tune after watching a few weeks of normal activity) ---
P2PK_BLOCK_BTC_WARN = 500     # 10+ old coins in one block → warning
P2PK_BLOCK_BTC_CRIT = 2000    # 40+ old coins in one block → critical
P2PK_BLOCK_COUNT_CRIT = 40    # number of P2PK inputs in one block → critical
P2PK_24H_BTC_CRIT = 5000      # 100+ old coins in 24 hours → critical
P2MS_BLOCK_BTC_WARN = 50
PRICE_DROP_PCT_1H = 15        # % drop from the 1-hour high
MAX_BLOCKS_PER_RUN = 6        # GitHub runs can be late; catch up on up to 6 blocks

# Addresses whose OUTGOING spends should page you. Add your own, e.g.
#   - Bitcoin "puzzle" addresses whose public keys are already revealed
#   - well-known dormant early-miner addresses
#   - your own cold-storage addresses (to catch theft of *your* coins)
# Only outgoing value is checked, so dust sent *to* an address won't trigger it.
WATCH_ADDRESSES = {
    # "1ExampleAddressGoesHere...": "label, e.g. puzzle #66 / my cold wallet",
}

NEWS_QUERIES = [
    'bitcoin quantum stolen',
    'bitcoin quantum attack',
    '"satoshi" coins moved',
    'ECDSA broken quantum',
    'Shor algorithm secp256k1',
]
# A headline must contain at least one from EACH group to alert.
NEWS_GROUP_A = ["quantum", "shor", "satoshi", "p2pk", "ecdsa", "secp256k1"]
NEWS_GROUP_B = ["stolen", "theft", "hack", "drain", "broken", "cracked",
                "moved", "moving", "compromised", "exploit", "emergency"]
# ──────────────────────────────────────────────────────────────────

UA = {"User-Agent": "quantum-btc-alarm/1.0"}


def http_get(url, as_json=True, timeout=30, retries=4):
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read().decode()
            return json.loads(body) if as_json else body
        except Exception:
            if attempt == retries - 1:
                raise
            time.sleep(5 * (attempt + 1))  # back off on rate limits / hiccups


def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, STATE_FILE)


# ─────────────────────────── notifications ───────────────────────────
def notify(title, message, level="warn", url=None):
    """level: info | warn | crit"""
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {level.upper()}: {title} — {message}")
    prio = {"info": "3", "warn": "4", "crit": "5"}[level]
    tags = {"info": "information_source", "warn": "warning", "crit": "rotating_light"}[level]
    headers = {"Title": title.encode("ascii", "ignore").decode(), "Priority": prio, "Tags": tags}
    if url:
        headers["Click"] = url
    try:
        req = urllib.request.Request(
            f"{NTFY_SERVER}/{NTFY_TOPIC}", data=message.encode(), headers=headers, method="POST"
        )
        urllib.request.urlopen(req, timeout=15).read()
    except Exception as e:
        print(f"  ntfy failed: {e}", file=sys.stderr)

    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        try:
            text = f"{'🚨' if level == 'crit' else '⚠️'} {title}\n{message}" + (f"\n{url}" if url else "")
            data = urllib.parse.urlencode({"chat_id": TELEGRAM_CHAT_ID, "text": text}).encode()
            urllib.request.urlopen(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage", data=data, timeout=15
            ).read()
        except Exception as e:
            print(f"  telegram failed: {e}", file=sys.stderr)


# ─────────────────────── 1 + 2: exposed-key spends ───────────────────────
def scan_block(height):
    """Return stats on P2PK / bare-multisig inputs spent in a block."""
    bhash = http_get(f"{API}/block-height/{height}", as_json=False).strip()
    info = http_get(f"{API}/block/{bhash}")
    n_tx = info["tx_count"]
    stats = {"p2pk_btc": 0.0, "p2pk_n": 0, "p2ms_btc": 0.0, "p2ms_n": 0, "txids": set()}
    for start in range(0, n_tx, 25):
        txs = http_get(f"{API}/block/{bhash}/txs/{start}")
        for tx in txs:
            for vin in tx.get("vin", []):
                if vin.get("is_coinbase"):
                    continue
                prev = vin.get("prevout") or {}
                t = prev.get("scriptpubkey_type")
                v = prev.get("value", 0) / 1e8
                if t == "p2pk":
                    stats["p2pk_btc"] += v
                    stats["p2pk_n"] += 1
                    stats["txids"].add(tx["txid"])
                elif t == "multisig":
                    stats["p2ms_btc"] += v
                    stats["p2ms_n"] += 1
                    stats["txids"].add(tx["txid"])
        time.sleep(0.25)  # be polite to public APIs
    return bhash, stats


def check_blocks(state):
    tip = int(http_get(f"{API}/blocks/tip/height", as_json=False))
    last = state.get("last_height")
    if last is None:
        state["last_height"] = tip
        notify("Q-Day alarm armed", f"Watching from block {tip}.", "info")
        return
    start = max(last + 1, tip - MAX_BLOCKS_PER_RUN + 1)
    history = [h for h in state.get("p2pk_history", []) if h[0] > time.time() - 86400]

    for h in range(start, tip + 1):
        bhash, s = scan_block(h)
        link = f"https://mempool.space/block/{bhash}"
        if s["p2pk_n"]:
            history.append([time.time(), s["p2pk_btc"]])
            msg = (f"Block {h}: {s['p2pk_n']} P2PK inputs, {s['p2pk_btc']:.2f} BTC "
                   f"across {len(s['txids'])} tx. One coin = probably an old miner; many = worry.")
            if s["p2pk_btc"] >= P2PK_BLOCK_BTC_CRIT or s["p2pk_n"] >= P2PK_BLOCK_COUNT_CRIT:
                notify("CRITICAL: mass P2PK (Satoshi-era) spend", msg, "crit", link)
            elif s["p2pk_btc"] >= P2PK_BLOCK_BTC_WARN:
                notify("P2PK coins moved", msg, "warn", link)
        if s["p2ms_btc"] >= P2MS_BLOCK_BTC_WARN:
            notify("Bare-multisig coins moved",
                   f"Block {h}: {s['p2ms_n']} P2MS inputs, {s['p2ms_btc']:.2f} BTC.", "warn", link)
        state["last_height"] = h

    total_24h = sum(v for _, v in history)
    state["p2pk_history"] = history
    if total_24h >= P2PK_24H_BTC_CRIT and not state.get("p2pk_24h_alerted"):
        notify("CRITICAL: P2PK outflow surge",
               f"{total_24h:.1f} BTC of P2PK coins spent in the last 24h.", "crit")
        state["p2pk_24h_alerted"] = True
    elif total_24h < P2PK_24H_BTC_CRIT / 2:
        state["p2pk_24h_alerted"] = False


# ─────────────────────────── 3: watchlist ───────────────────────────
def check_watchlist(state):
    seen = state.setdefault("watch_spent", {})
    for addr, label in WATCH_ADDRESSES.items():
        try:
            d = http_get(f"{API}/address/{addr}")
        except Exception as e:
            print(f"watchlist {addr}: {e}", file=sys.stderr)
            continue
        spent = d["chain_stats"]["spent_txo_sum"] + d["mempool_stats"]["spent_txo_sum"]
        prev = seen.get(addr)
        if prev is not None and spent > prev:
            notify(f"Watched address spent: {label}",
                   f"{addr} sent {(spent - prev) / 1e8:.4f} BTC.",
                   "crit", f"https://mempool.space/address/{addr}")
        seen[addr] = spent
        time.sleep(0.25)


# ─────────────────────────── 4: price crash ───────────────────────────
def check_price(state):
    p = http_get(f"{API}/v1/prices")["USD"]
    now = time.time()
    hist = [x for x in state.get("price_hist", []) if x[0] > now - 3600]
    hist.append([now, p])
    state["price_hist"] = hist
    high = max(x[1] for x in hist)
    drop = (high - p) / high * 100 if high else 0
    if drop >= PRICE_DROP_PCT_1H and now - state.get("price_alert_ts", 0) > 3600:
        notify("BTC price crash", f"${p:,.0f} — down {drop:.1f}% from 1h high ${high:,.0f}.", "warn")
        state["price_alert_ts"] = now


# ─────────────────────────── 5: news ───────────────────────────
def check_news(state):
    seen = set(state.get("news_seen", []))
    first_run = not seen
    for q in NEWS_QUERIES:
        url = ("https://news.google.com/rss/search?hl=en-US&gl=US&ceid=US:en&q="
               + urllib.parse.quote(q + " when:1d"))
        try:
            root = ET.fromstring(http_get(url, as_json=False))
        except Exception as e:
            print(f"news '{q}': {e}", file=sys.stderr)
            continue
        for item in root.iter("item"):
            link = item.findtext("link") or ""
            title = item.findtext("title") or ""
            if link in seen:
                continue
            seen.add(link)
            t = title.lower()
            if not first_run and any(a in t for a in NEWS_GROUP_A) and any(b in t for b in NEWS_GROUP_B):
                notify("News: possible quantum/BTC incident", title, "warn", link)
    state["news_seen"] = list(seen)[-2000:]


def main():
    state = load_state()
    for check in (check_blocks, check_watchlist, check_price, check_news):
        try:
            check(state)
        except Exception as e:
            print(f"{check.__name__} failed: {e}", file=sys.stderr)
        save_state(state)

    # Heartbeat once a day so silence never means "broken"
    if time.time() - state.get("heartbeat_ts", 0) > 86400:
        notify("Q-Day alarm heartbeat",
               f"Alive. Last block checked: {state.get('last_height')}.", "info")
        state["heartbeat_ts"] = time.time()
        save_state(state)


if __name__ == "__main__":
    if "--test" in sys.argv:
        notify("Q-Day alarm test", "If you see this on your phone, notifications work.", "warn")
    else:
        main()
