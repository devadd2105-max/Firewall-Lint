"""Random practice rulesets with known mistakes planted in them.

Addresses come from private ranges and the ranges reserved for documentation
(RFC 5737), so a generated file never describes a real network.
"""
import random

NETS = ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.0/25", "10.1.2.128/25", "10.1.3.0/24", "192.168.0.0/16",
        "192.168.10.0/24", "192.168.20.0/24", "172.16.0.0/12", "203.0.113.0/24", "198.51.100.0/24", "198.51.100.0/25",
        "192.0.2.0/24", "192.0.2.10/32"]
PORTS = ["22", "80", "443", "25", "53", "123", "3306", "5432", "8080", "8443", "1000:2000", "1500:1600", "6000:6100",
         "80,443", "80,443,8080", "20:21"]


def _match(rng):
    parts = []
    if rng.random() < 0.6:
        parts.append(f"-s {rng.choice(NETS)}")
    if rng.random() < 0.3:
        parts.append(f"-d {rng.choice(NETS)}")
    if rng.random() < 0.25:
        parts.append(f"-i {rng.choice(['eth0', 'eth1', 'eth+'])}")
    proto = rng.choice(["tcp", "tcp", "udp", "icmp", None])
    if proto:
        parts.append(f"-p {proto}")
        if proto in ("tcp", "udp") and rng.random() < 0.8:
            p = rng.choice(PORTS)
            parts.append(f"-m multiport --dports {p}" if "," in p else f"-m {proto} --dport {p}")
    if rng.random() < 0.15:
        parts.append("-m conntrack --ctstate " + rng.choice(["NEW", "ESTABLISHED,RELATED", "NEW,ESTABLISHED"]))
    if rng.random() < 0.05:
        parts.append("-m limit --limit 5/min")
    return parts


def ruleset(seed, n=25, plant=True):
    """Returns (text, planted) where planted lists (chain position, kind)."""
    rng = random.Random(seed)
    rules = []
    for _ in range(n):
        rules.append(_match(rng) + [f"-j {rng.choice(['ACCEPT', 'ACCEPT', 'DROP', 'REJECT'])}"])
    planted = []          # the planted rule lists themselves; positions are found at the end
    if plant:
        for _ in range(rng.randint(2, 5)):
            i = rng.randrange(len(rules))
            base = rules[i]
            if any("limit" in p for p in base):
                continue
            narrower = [p for p in base if not p.startswith("-j")]
            if not any(p.startswith("-s") for p in narrower):
                narrower = [f"-s {rng.choice(['10.1.2.0/25', '192.168.10.0/24', '203.0.113.0/24'])}"] + narrower
            new = narrower + [f"-j {rng.choice(['ACCEPT', 'DROP'])}"]
            rules.insert(rng.randint(i + 1, len(rules)), new)
            planted.append(new)
        k = rng.randrange(len(rules) + 1)
        rules[k:k] = [["-s 10.1.2.0/25", "-p tcp", "-m tcp --dport 8443", "-j ACCEPT"],
                      ["-s 10.1.2.128/25", "-p tcp", "-m tcp --dport 8443", "-j ACCEPT"]]
        new = ["-s 10.1.2.0/24", "-p tcp", "-m tcp --dport 8443", "-j DROP"]
        rules.insert(rng.randint(k + 2, len(rules)), new)
        planted.append(new)
    policy = rng.choice(["DROP", "ACCEPT"])
    lines = ["*filter", f":INPUT {policy} [0:0]", ":FORWARD DROP [0:0]", ":OUTPUT ACCEPT [0:0]"]
    lines += ["-A INPUT " + " ".join(r) for r in rules]
    lines.append("COMMIT")
    pos = sorted({i + 1 for i, r in enumerate(rules) for p in planted if r is p})
    return "\n".join(lines) + "\n", pos
