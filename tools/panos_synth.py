"""Synthetic PAN-OS JSON generator for cd4-public (kit-owned, Apache-2.0).

SYNTHETIC DATA. Every event is invented by this file from a fixed seed: no
real network, user, host or vendor log was used. Field names follow the
ECS-style PAN-OS JSON shape that the Catalog normaliser
(security-siem-panos-normalize) reads; addresses come from RFC 1918 and the
RFC 5737 documentation ranges.

The corpus is deterministic: the same seed and count give byte-identical
JSONL (`corpus_sha256`). Two synthetic firewalls ("feeds") share it. The mix
exercises the reduction classifier, so some events are retained and some are
not:

  Traffic allow            -> aggregate (not retained; accounted)
  GlobalProtect latency    -> filter    (not retained; accounted)
  Traffic deny, URL, GlobalProtect logon, Threat, WildFire -> retain
  (Threat and WildFire are also protected by the kit's guard)

`feed()` publishes the corpus to the file drop in small batches and, in the
silence beat, pauses one feed until the kit's silence monitor alerts at the
mock webhook, then resumes it. Every event is still published exactly once,
so generated = retained + filtered holds for the whole run.
"""
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone

FEEDS = ("fw-edge-01", "fw-dc-01")
BASE_TIME = datetime(2027, 1, 1, 8, 0, 0, tzinfo=timezone.utc)
INTERNAL = ["10.20.1.", "10.20.2.", "10.30.5.", "10.40.8."]
EXTERNAL = ["198.51.100.", "203.0.113."]
USERS = ["svc-backup", "a.analyst", "b.engineer", "c.contractor", "d.operator"]
APPS = [("ssl", 443, "tcp"), ("dns", 53, "udp"), ("web-browsing", 80, "tcp"), ("ssh", 22, "tcp"),
        ("ms-rdp", 3389, "tcp"), ("ldap", 389, "tcp")]
THREATS = [("Suspicious DNS Query", "spyware"), ("SSH Brute Force Attempt", "vulnerability"),
           ("Generic Command and Control Beacon", "spyware"), ("Web Shell Upload Attempt", "vulnerability")]
# (kind, weight). Weights sum to 100.
MIX = [("traffic_allow", 45), ("traffic_deny", 10), ("gp_latency", 10), ("gp_logon", 10),
       ("url", 10), ("threat", 10), ("wildfire", 5)]
# Expected reduction disposition per kind (security-siem-reduction-classify@3 plus the kit's guard).
RETAINED_KINDS = {"traffic_deny", "gp_logon", "url", "threat", "wildfire"}


def _ip(rng, pools):
    return rng.choice(pools) + str(rng.randint(10, 250))


def _event(rng, index, kind, feed, seed):
    when = BASE_TIME + timedelta(seconds=2 * index)
    app, port, proto = rng.choice(APPS)
    src, dst = _ip(rng, INTERNAL), _ip(rng, EXTERNAL + INTERNAL)
    event = {
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "event": {"id": f"synth-panos-{seed}-{index:05d}", "dataset": "panw.panos", "module": "panw"},
        "observer": {"name": feed, "hostname": feed, "vendor": "Palo Alto Networks", "product": "PAN-OS",
                     "type": "firewall"},
        "source": {"ip": src, "port": rng.randint(1024, 65000)},
        "destination": {"ip": dst, "port": port},
        "network": {"application": app, "protocol": proto, "transport": proto,
                    "bytes": rng.randint(200, 90000), "packets": rng.randint(2, 400)},
        "panw": {"panos": {"type": "Traffic", "subtype": "end", "severity": "informational"}},
        "labels": {"synthetic": True, "generator": "kit panos_synth"},
    }
    ev = event["event"]
    pan = event["panw"]["panos"]
    if kind == "traffic_allow":
        ev.update(action="allow", outcome="success", category=["network"])
    elif kind == "traffic_deny":
        ev.update(action=rng.choice(["deny", "drop"]), outcome="failure", category=["network"])
        pan["subtype"] = "deny"
    elif kind == "gp_latency":
        ev.update(action="gateway-latency", outcome="success", category=["network"])
        pan.update(type="GlobalProtect", subtype="latency")
    elif kind == "gp_logon":
        ok = rng.random() < 0.7
        ev.update(action="gateway-auth", outcome="success" if ok else "failure", category=["authentication"])
        pan.update(type="GlobalProtect", subtype="auth")
        event["user"] = {"name": rng.choice(USERS)}
    elif kind == "url":
        blocked = rng.random() < 0.5
        ev.update(action="block-url" if blocked else "alert", outcome="failure" if blocked else "success",
                  category=["web"])
        pan.update(type="URL", subtype="url")
        event["url"] = {"domain": f"site{rng.randint(1, 40)}.example.net"}
    elif kind == "threat":
        name, cat = rng.choice(THREATS)
        ev.update(action="reset-both", outcome="failure", category=["intrusion_detection"])
        pan.update(type="Threat", subtype=cat, severity="high")
        event["threat"] = {"name": name}
    elif kind == "wildfire":
        ev.update(action="block", outcome="failure", category=["malware"])
        pan.update(type="WildFire", subtype="wildfire", severity="high")
        event["file"] = {"name": f"invoice-{rng.randint(100, 999)}.pdf.exe"}
    return event


def corpus(count, seed):
    """Deterministic list of (feed, kind, event). Feeds alternate; kinds follow MIX."""
    rng = random.Random(seed)
    kinds = [k for k, w in MIX for _ in range(w)]
    out = []
    for index in range(count):
        kind = kinds[rng.randrange(len(kinds))]
        feed = FEEDS[index % len(FEEDS)]
        out.append((feed, kind, _event(rng, index, kind, feed, seed)))
    return out


def encode(events):
    return "".join(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n" for e in events).encode()


def summary(rows):
    """Counts the receipt checks against: per kind, per feed and the expected retained/not-retained split."""
    by_kind, by_feed = {}, {}
    for feed, kind, _ in rows:
        by_kind[kind] = by_kind.get(kind, 0) + 1
        by_feed[feed] = by_feed.get(feed, 0) + 1
    retained = sum(n for k, n in by_kind.items() if k in RETAINED_KINDS)
    return {"count": len(rows), "by_kind": dict(sorted(by_kind.items())), "by_feed": by_feed,
            "expected_retained": retained, "expected_not_retained": len(rows) - retained,
            "corpus_sha256": hashlib.sha256(encode(e for _, _, e in rows)).hexdigest()}


def plan(rows, paused_feed=FEEDS[1]):
    """Silence-beat schedule: phase 1 both feeds; phase 2 only the live feed while paused_feed is quiet;
    phase 3 the paused feed resumes. Returns three lists of (feed, kind, event)."""
    half = {f: [r for r in rows if r[0] == f] for f in FEEDS}
    first = {f: half[f][: len(half[f]) // 2] for f in FEEDS}
    rest = {f: half[f][len(half[f]) // 2:] for f in FEEDS}
    phase1 = [r for r in rows if any(r is x for x in first[r[0]])]
    live = [f for f in FEEDS if f != paused_feed][0]
    return phase1, rest[live], rest[paused_feed]


__all__ = ["FEEDS", "corpus", "encode", "summary", "plan", "RETAINED_KINDS"]
