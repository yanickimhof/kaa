"""Deterministic DNS signals. They explain themselves and never block anything.

Three things are looked for, per device:

* generated domains: many random looking names under different parents
  (malware that looks for its server uses these),
* tunnelling: lots of long, unique sub-names under one parent (data hidden in DNS),
* new destinations: a connected device (camera, plug, lock...) that suddenly asks for
  a service it never used during its learning period.
"""

from __future__ import annotations

import math
from collections import defaultdict

TWO_LEVEL = {"co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.nz", "com.cn", "co.za"}
# infrastructure that legitimately uses random looking names
BENIGN = ("cloudfront.net", "amazonaws.com", "akamaiedge.net", "akamai.net", "akadns.net",
          "googleusercontent.com", "googlevideo.com", "gstatic.com", "icloud.com", "apple.com",
          "mzstatic.com", "fastly.net", "edgekey.net", "azureedge.net", "windows.net",
          "microsoft.com", "netatmo.net", "tado.com", "arpa", "local", "lan", "home")
DEVICE_CLASSES = {"camera", "plug", "light", "sensor", "thermostat", "lock", "appliance",
                  "iot", "hub", "printer", "nas", "speaker"}
DGA_MIN_NAMES = 6          # distinct generated-looking names before anything is said
TUNNEL_MIN_NAMES = 30
LEARNING_QUERIES = 40      # a device needs this much history before "new" means anything


def registered(name: str) -> str:
    parts = [p for p in name.strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    return ".".join(parts[-3:]) if tail2 in TWO_LEVEL else tail2


def benign(name: str) -> bool:
    return any(name == b or name.endswith("." + b) for b in BENIGN)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = defaultdict(int)
    for ch in s:
        counts[ch] += 1
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def looks_generated(name: str) -> bool:
    """True for names such as ``x8k2jq9vzp3a.com`` (long, high entropy, few vowels)."""
    parts = name.split(".")
    if len(parts) < 2:
        return False
    label = parts[-3] if registered(name).count(".") == 2 and len(parts) >= 3 else parts[-2]
    if len(label) < 12 or "-" in label:
        return False
    vowels = sum(label.count(v) for v in "aeiou") / len(label)
    digits = sum(ch.isdigit() for ch in label) / len(label)
    return entropy(label) >= 3.3 and (vowels < 0.25 or digits > 0.3)


def analyse(rows_recent: list[tuple[str, str, int]],
            history: dict[str, tuple[int, set[str]]],
            classes: dict[str, str]) -> dict[str, list[dict]]:
    """rows_recent: (client, name, qtype) for the last hour.
    history: client -> (query count, registered domains seen before the last hour).
    classes: client -> device class. Returns client -> list of signals."""
    out: dict[str, list[dict]] = defaultdict(list)
    gen: dict[str, set[str]] = defaultdict(set)
    sub: dict[tuple[str, str], list[str]] = defaultdict(list)
    seen_now: dict[str, set[str]] = defaultdict(set)
    odd_types: dict[tuple[str, str], int] = defaultdict(int)
    for client, name, qtype in rows_recent:
        if benign(name):
            continue
        reg = registered(name)
        seen_now[client].add(reg)
        if looks_generated(name):
            gen[client].add(name)
        if name != reg:
            sub[(client, reg)].append(name[: -len(reg) - 1])
        if qtype in (16, 10, 255):      # TXT, NULL, ANY: favourites for tunnelling
            odd_types[(client, reg)] += 1
    for client, names in gen.items():
        parents = {registered(n) for n in names}
        if len(names) >= DGA_MIN_NAMES and len(parents) >= 3:
            out[client].append({"kind": "generated", "severity": "medium",
                                "detail": f"{len(names)} random looking domains in an hour",
                                "examples": sorted(names)[:4]})
    for (client, reg), subs in sub.items():
        uniq = set(subs)
        avg = sum(len(s) for s in uniq) / max(1, len(uniq))
        if len(uniq) >= TUNNEL_MIN_NAMES and (avg >= 20 or odd_types[(client, reg)] >= 20):
            out[client].append({"kind": "tunnel", "severity": "high",
                                "detail": f"{len(uniq)} unique long sub-names under {reg}",
                                "examples": sorted(uniq)[:3]})
    for client, doms in seen_now.items():
        count, known = history.get(client, (0, set()))
        if classes.get(client) in DEVICE_CLASSES and count >= LEARNING_QUERIES:
            new = sorted(d for d in doms if d not in known and not benign(d))
            if new:
                out[client].append({"kind": "new_destination", "severity": "low",
                                    "detail": "first contact with " + ", ".join(new[:3]),
                                    "examples": new[:5]})
    return out
