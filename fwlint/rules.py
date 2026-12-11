"""Read `iptables-save` output into rules whose matches can be compared.

Each match field is a set of integer ranges, so "does rule A cover rule B" is a
question about ranges. Anything the parser does not understand (a match module
it does not know, or a negated field) is kept as an "unknown" condition: such a
rule may match fewer packets than its known fields say, never more.
"""
import ipaddress
import shlex
from dataclasses import dataclass, field

PROTOS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "ipv6-icmp": 58, "sctp": 132, "gre": 47, "esp": 50, "ah": 51}
STATES = ("NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED")
TERMINAL = {"ACCEPT", "DROP", "REJECT"}
FULL32 = ((0, 2**32 - 1),)
FULL128 = ((0, 2**128 - 1),)
FULL_PORT = ((0, 65535),)
FULL_PROTO = ((0, 255),)


class ParseError(ValueError):
    pass


def norm(ranges):
    """Sort and merge overlapping or touching ranges."""
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return tuple(out)


def covers(big, small):
    """True if every value in `small` is in `big`."""
    i = 0
    for lo, hi in small:
        while i < len(big) and big[i][1] < lo:
            i += 1
        if i == len(big) or big[i][0] > lo or big[i][1] < hi:
            return False
    return True


def overlaps(a, b):
    i = j = 0
    while i < len(a) and j < len(b):
        if a[i][1] < b[j][0]:
            i += 1
        elif b[j][1] < a[i][0]:
            j += 1
        else:
            return True
    return False


def net_range(text, v6):
    try:
        n = ipaddress.ip_network(text, strict=False)
    except ValueError as e:
        raise ParseError(f"bad address {text!r}") from e
    if (n.version == 6) != v6:
        raise ParseError(f"address {text!r} is the wrong IP version for this table")
    return ((int(n.network_address), int(n.broadcast_address)),)


def port_ranges(text):
    out = []
    for part in text.split(","):
        a, _, b = part.partition(":")
        if not (a.isdigit() or a == "") or not (b.isdigit() or b == "") or (not a and not b):
            raise ParseError(f"bad port {part!r}")
        lo = int(a) if a else 0
        hi = int(b) if b else (65535 if _ else lo)
        if not (0 <= lo <= hi <= 65535):
            raise ParseError(f"bad port {part!r}")
        out.append((lo, hi))
    return norm(out)


@dataclass
class Rule:
    table: str
    chain: str
    pos: int                 # 1-based position within its chain
    line: int                # line in the file
    text: str
    v6: bool = False
    src: tuple = None
    dst: tuple = None
    proto: tuple = FULL_PROTO
    sport: tuple = FULL_PORT
    dport: tuple = FULL_PORT
    iface_in: str = None     # None means any; "eth+" means a prefix
    iface_out: str = None
    states: frozenset = frozenset(STATES)
    unknown: list = field(default_factory=list)
    target: str = ""
    comment: str = ""

    def __post_init__(self):
        full = FULL128 if self.v6 else FULL32
        self.src = self.src or full
        self.dst = self.dst or full

    @property
    def terminal(self):
        return self.target in TERMINAL

    @property
    def action(self):
        return "DROP" if self.target == "REJECT" else self.target

    @property
    def ports_matter(self):
        return covers(((6, 6), (17, 17), (132, 132)), self.proto) if self.proto != FULL_PROTO else False

    def where(self):
        return f"{self.table}/{self.chain} rule {self.pos} (line {self.line})"


def iface_covers(big, small):
    if big is None:
        return True
    if small is None:
        return False
    if big.endswith("+"):
        return small.rstrip("+").startswith(big[:-1]) and (not small.endswith("+") or len(small) >= len(big))
    return big == small


def iface_overlaps(a, b):
    if a is None or b is None:
        return True
    pa, pb = a.rstrip("+"), b.rstrip("+")
    if a.endswith("+") and b.endswith("+"):
        return pa.startswith(pb) or pb.startswith(pa)
    if a.endswith("+"):
        return pb.startswith(pa)
    if b.endswith("+"):
        return pa.startswith(pb)
    return a == b


def rule_covers(big, small):
    """Every packet `small` matches is also matched by `big`."""
    if big.unknown:
        return False
    return (covers(big.src, small.src) and covers(big.dst, small.dst) and covers(big.proto, small.proto)
            and covers(big.sport, small.sport) and covers(big.dport, small.dport)
            and iface_covers(big.iface_in, small.iface_in) and iface_covers(big.iface_out, small.iface_out)
            and big.states >= small.states)


def rule_overlaps(a, b):
    """Some packet could match both (unknown conditions are assumed to allow it)."""
    return (overlaps(a.src, b.src) and overlaps(a.dst, b.dst) and overlaps(a.proto, b.proto)
            and overlaps(a.sport, b.sport) and overlaps(a.dport, b.dport)
            and iface_overlaps(a.iface_in, b.iface_in) and iface_overlaps(a.iface_out, b.iface_out)
            and bool(a.states & b.states))


@dataclass
class Ruleset:
    path: str
    v6: bool
    policies: dict = field(default_factory=dict)       # (table, chain) -> policy or "-" for user chains
    rules: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    def chain(self, table, chain):
        return [r for r in self.rules if r.table == table and r.chain == chain]

    def chains(self):
        return list(self.policies)


KNOWN_MODULES = {"tcp", "udp", "multiport", "state", "conntrack", "comment", "icmp", "icmp6", "icmpv6"}


def parse_rule(tokens, table, pos, line, text, v6):
    if len(tokens) < 2 or tokens[0] != "-A":
        raise ParseError("rule lines start with -A CHAIN")
    r = Rule(table=table, chain=tokens[1], pos=pos, line=line, text=text, v6=v6)
    i, neg = 2, False
    while i < len(tokens):
        t = tokens[i]
        if t == "!":
            neg, i = True, i + 1
            continue

        def arg(k=1):
            if i + k >= len(tokens):
                raise ParseError(f"{t} needs a value")
            return tokens[i + k]
        if t in ("-s", "--source", "-d", "--destination"):
            val = net_range(arg(), v6)
            if neg:
                r.unknown.append(f"! {t} {arg()}")
            elif t in ("-s", "--source"):
                r.src = val
            else:
                r.dst = val
            i += 2
        elif t in ("-p", "--protocol"):
            name = arg().lower()
            if name == "all":
                num = None
            elif name.isdigit():
                num = int(name)
            elif name in PROTOS:
                num = PROTOS[name]
            else:
                raise ParseError(f"unknown protocol {name!r}")
            if neg:
                r.unknown.append(f"! -p {name}")
            elif num is not None:
                r.proto = ((num, num),)
            i += 2
        elif t in ("-i", "--in-interface", "-o", "--out-interface"):
            if neg:
                r.unknown.append(f"! {t} {arg()}")
            elif t in ("-i", "--in-interface"):
                r.iface_in = arg()
            else:
                r.iface_out = arg()
            i += 2
        elif t in ("--dport", "--destination-port", "--sport", "--source-port", "--dports", "--destination-ports",
                   "--sports", "--source-ports", "--ports"):
            val = port_ranges(arg())
            if neg or t == "--ports":
                r.unknown.append(f"{'! ' if neg else ''}{t} {arg()}")
            elif "d" in t.split("-")[-1][:1] or t.startswith("--destination"):
                r.dport = val
            else:
                r.sport = val
            i += 2
        elif t in ("--state", "--ctstate"):
            st = frozenset(s.strip().upper() for s in arg().split(","))
            if neg:
                r.unknown.append(f"! {t} {arg()}")
            else:
                r.states = st & frozenset(STATES)
            i += 2
        elif t == "-m" or t == "--match":
            mod = arg()
            if mod not in KNOWN_MODULES:
                r.unknown.append(f"-m {mod}")
            i += 2
        elif t == "--comment":
            r.comment = arg()
            i += 2
        elif t in ("-j", "--jump", "-g", "--goto"):
            r.target = arg()
            i += 2
            break
        elif t.startswith("-"):
            # an option from a module we do not model: keep it and its value
            j = i + 1
            vals = []
            while j < len(tokens) and not tokens[j].startswith("-") and tokens[j] != "!":
                vals.append(tokens[j])
                j += 1
            r.unknown.append(" ".join([t] + vals))
            i = j
        else:
            raise ParseError(f"unexpected word {t!r}")
        neg = False
    if r.dport != FULL_PORT or r.sport != FULL_PORT:
        if not covers(((6, 6), (17, 17), (132, 132)), r.proto) or r.proto == FULL_PROTO:
            # ports only mean something for tcp/udp/sctp; iptables refuses otherwise
            r.unknown.append("ports without a single tcp/udp protocol")
    if not r.target:
        r.target = "(none)"
    return r


def parse(text, path="<text>", v6=None):
    lines = text.splitlines()
    if v6 is None:
        v6 = any(":" in tok for ln in lines if ln.startswith("-A") for tok in ln.split() if "/" in tok and tok.count(":") >= 2)
    rs = Ruleset(path=path, v6=v6)
    table, counts = None, {}
    for n, raw in enumerate(lines, 1):
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("*"):
            table = ln[1:]
            continue
        if ln == "COMMIT":
            table = None
            continue
        if table is None:
            raise ParseError(f"line {n}: rule outside a table (missing '*filter'?)")
        if ln.startswith(":"):
            parts = ln[1:].split()
            if len(parts) < 2:
                raise ParseError(f"line {n}: bad chain line")
            rs.policies[(table, parts[0])] = parts[1]
            continue
        if ln.startswith("["):              # packet counters: "[12:3456] -A ..."
            if "]" not in ln:
                raise ParseError(f"line {n}: unclosed packet counter")
            ln = ln.split("]", 1)[1].strip()
        try:
            tokens = shlex.split(ln)
        except ValueError as e:
            raise ParseError(f"line {n}: {e}") from e
        if not tokens or tokens[0] != "-A":
            raise ParseError(f"line {n}: expected -A")
        key = (table, tokens[1] if len(tokens) > 1 else "")
        counts[key] = counts.get(key, 0) + 1
        try:
            rs.rules.append(parse_rule(tokens, table, counts[key], n, ln, v6))
        except ParseError as e:
            raise ParseError(f"line {n}: {e}") from e
        if key not in rs.policies:
            rs.warnings.append(f"line {n}: chain {key[1]} was never declared")
            rs.policies[key] = "-"
    return rs


def load(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse(fh.read(), path)
