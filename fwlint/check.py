"""The checks. Each returns Findings with a plain explanation and a fix."""
from dataclasses import dataclass

from .rules import FULL_PORT, FULL_PROTO, covers, overlaps, rule_covers, rule_overlaps

# ports that should rarely be open to everyone
SENSITIVE = {22: "SSH", 23: "Telnet", 21: "FTP", 3389: "Remote Desktop", 5900: "VNC", 445: "SMB file sharing",
             139: "NetBIOS", 135: "Windows RPC", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
             6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API",
             5984: "CouchDB", 8086: "InfluxDB", 161: "SNMP", 389: "LDAP"}
SEV = {"high": 0, "medium": 1, "low": 2}


def _anyone(r):
    top = 2**128 - 1 if r.v6 else 2**32 - 1
    return len(r.src) == 1 and r.src[0] == (0, top)


def _iface_only_unknowns(r):
    return all(u.startswith(("! -i", "! -o", "! --in-interface", "! --out-interface")) for u in r.unknown)


def reached_from(rs, start_chains, table="filter", open_path=False):
    """Chains that packets from `start_chains` can be sent into by -j/-g, following
    jumps through user chains. With open_path, only jumps that do not limit the
    source address and have no conditions we cannot model are followed."""
    seen = set(start_chains)
    todo = list(start_chains)
    while todo:
        c = todo.pop()
        for r in rs.chain(table, c):
            t = r.target
            if (table, t) in rs.policies and rs.policies[(table, t)] == "-" and t not in seen:
                if open_path and (not _anyone(r) or not _iface_only_unknowns(r)):
                    continue
                seen.add(t)
                todo.append(t)
    return seen


@dataclass
class Finding:
    kind: str
    severity: str
    rule: object          # the rule the finding is about (or None for a chain)
    other: object         # the rule that explains it, if any
    message: str
    fix: str
    chain: str = ""

    def where(self):
        return self.rule.where() if self.rule else self.chain


def shadowed_and_redundant(rs):
    """A rule that an earlier rule fully covers is never used.
    Different action: shadowed (the author's intent is lost). Same action: redundant."""
    out = []
    for (table, chain) in rs.chains():
        rules = rs.chain(table, chain)
        for i, r in enumerate(rules):
            if not r.terminal:
                continue
            for e in rules[:i]:
                if not e.terminal or not rule_covers(e, r):
                    continue
                if e.action != r.action:
                    out.append(Finding("shadowed", "high", r, e,
                                       f"Never used: rule {e.pos} ({e.target}) already matches every packet this {r.target} rule would.",
                                       f"Move it above rule {e.pos}, or delete it if rule {e.pos} is what you meant."))
                else:
                    out.append(Finding("redundant", "low", r, e,
                                       f"Never used: rule {e.pos} already does the same thing for every packet this rule matches.",
                                       "Delete it."))
                break
    return out


def redundant_later(rs):
    """A rule that a later rule with the same action would also handle, with nothing
    in between that treats any of its packets differently. Deleting it changes nothing."""
    out = []
    for (table, chain) in rs.chains():
        rules = rs.chain(table, chain)
        for i, r in enumerate(rules):
            if not r.terminal or r.unknown:
                continue
            for j in range(i + 1, len(rules)):
                later = rules[j]
                if not later.terminal:
                    if later.target not in ("LOG", "(none)") and rule_overlaps(r, later):
                        break      # a jump to another chain that may decide differently
                    continue
                if later.action != r.action and rule_overlaps(r, later):
                    break
                if later.action == r.action and rule_covers(later, r):
                    out.append(Finding("redundant", "low", r, later,
                                       f"Not needed: rule {later.pos} further down does the same thing for every packet this rule matches, and nothing in between treats them differently.",
                                       "Delete it, unless you keep it on purpose to make the order clearer."))
                    break
    return out


def policy_covered(rs):
    """Trailing rules that do exactly what the chain's default policy does anyway."""
    out = []
    for (table, chain), pol in rs.policies.items():
        if pol not in ("ACCEPT", "DROP"):
            continue
        if pol == "ACCEPT" and table == "filter" and chain in ("INPUT", "FORWARD"):
            continue      # the real problem there is the ACCEPT policy, reported separately
        rules = rs.chain(table, chain)
        for k in range(len(rules) - 1, -1, -1):
            r = rules[k]
            if not r.terminal or r.unknown:
                break
            if r.action != pol:
                break
            if any(not x.terminal and x.target not in ("LOG", "(none)") and rule_overlaps(r, x) for x in rules[k + 1:]):
                break
            if _is_catch_all(r):
                break      # an explicit final "drop everything" is a common, deliberate habit
            out.append(Finding("redundant", "low", r, None,
                               f"Not needed: the {chain} chain's default policy is already {pol}.",
                               "Delete it, or keep it if you prefer the rule list to say it explicitly."))
    return out


def _is_catch_all(r):
    full = r.src == r.dst and len(r.src) == 1 and r.src[0][0] == 0
    return full and r.proto == FULL_PROTO and r.dport == FULL_PORT and r.sport == FULL_PORT and r.iface_in is None and r.iface_out is None


def overly_broad(rs):
    out = []
    chains = reached_from(rs, ["INPUT", "FORWARD"], open_path=True)
    for r in rs.rules:
        if r.table != "filter" or r.chain not in chains or r.action != "ACCEPT":
            continue
        if not _iface_only_unknowns(r) or r.iface_in in ("lo",):
            continue
        if not _anyone(r):
            continue
        if "NEW" not in r.states:
            continue
        frm = f"from any address arriving on {r.iface_in}" if r.iface_in else "from anywhere"
        to_all = f"to anyone reaching it through {r.iface_in}" if r.iface_in else "to the whole internet"
        lower = (lambda sev: "medium" if r.iface_in and sev == "high" else sev)
        if r.proto == FULL_PROTO and r.dport == FULL_PORT:
            out.append(Finding("too broad", lower("high"), r, None,
                               f"Accepts every new connection, on every port and protocol, {frm}.",
                               "Replace it with rules for the specific ports you need."))
            continue
        tcp_udp = overlaps(r.proto, ((6, 6), (17, 17)))
        if not tcp_udp:
            continue
        open_ports = [(p, n) for p, n in SENSITIVE.items() if covers(r.dport, ((p, p),))]
        if r.dport == FULL_PORT:
            out.append(Finding("too broad", lower("high"), r, None,
                               f"Accepts new connections {frm} on every port of this protocol.",
                               "List the ports you need with --dport or -m multiport."))
        elif open_ports:
            names = ", ".join(f"{n} ({p})" for p, n in open_ports[:5])
            sev = "high" if any(p not in (22,) for p, _ in open_ports) else "medium"
            wide = sum(hi - lo + 1 for lo, hi in r.dport)
            extra = f" The rule opens {wide} ports in total." if wide > 20 else ""
            out.append(Finding("too broad", lower(sev), r, None,
                               f"Opens {names} {to_all}.{extra}",
                               "Limit it with -s to the addresses that need it (an office range or a VPN), or put it behind a VPN."))
        elif sum(hi - lo + 1 for lo, hi in r.dport) > 1000:
            out.append(Finding("too broad", "medium", r, None,
                               f"Opens {sum(hi - lo + 1 for lo, hi in r.dport)} ports {to_all}.",
                               "Narrow the port range to what the service actually uses."))
    return out


def default_policies(rs):
    out = []
    for (table, chain), pol in rs.policies.items():
        if table == "filter" and chain in ("INPUT", "FORWARD") and pol == "ACCEPT":
            rules = rs.chain(table, chain)
            ends_in_drop = rules and rules[-1].terminal and rules[-1].action == "DROP" and _is_catch_all(rules[-1])
            if not ends_in_drop:
                out.append(Finding("default allow", "high" if chain == "INPUT" else "medium", None, None,
                                   f"The {chain} chain lets in anything no rule mentions (policy ACCEPT, and no final drop rule).",
                                   f"Set the policy to DROP (`iptables -P {chain} DROP`) after allowing what you need, or end the chain with `-j DROP`.",
                                   chain=f"{table}/{chain}"))
    return out


def conntrack_order(rs):
    """Return traffic for allowed connections should be accepted early. If the
    ESTABLISHED,RELATED rule is missing, replies to the machine's own requests are dropped."""
    out = []
    for (table, chain), pol in rs.policies.items():
        if table != "filter" or chain not in ("INPUT", "FORWARD") or pol != "DROP":
            continue
        rules = rs.chain(table, chain)
        if not rules:
            continue
        reach = reached_from(rs, [chain])
        has = any(r.action == "ACCEPT" and "ESTABLISHED" in r.states and len(r.states) < 5
                  for c in reach for r in rs.chain(table, c))
        if not has:
            out.append(Finding("no return traffic", "medium", None, None,
                               f"No rule in {chain} accepts ESTABLISHED,RELATED traffic, so replies to connections " + ("this machine starts" if chain == "INPUT" else "it forwards") + " will be dropped by the DROP policy.",
                               f"Add `-A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` near the top.",
                               chain=f"{table}/{chain}"))
    return out


def correlated(rs):
    """Two rules that partly overlap with different actions: order decides, which is
    easy to get wrong. Shown as information only."""
    out = []
    for (table, chain) in rs.chains():
        rules = [r for r in rs.chain(table, chain) if r.terminal]
        for i, r in enumerate(rules):
            for e in rules[:i]:
                if e.action != r.action and rule_overlaps(e, r) and not rule_covers(e, r) and not rule_covers(r, e) and not e.unknown and not r.unknown:
                    out.append(Finding("overlap", "low", r, e,
                                       f"Partly overlaps rule {e.pos}, which has the opposite action; for the shared packets rule {e.pos} wins because it comes first.",
                                       "Check that this is the order you intended."))
                    break
    return out


CHECKS = [shadowed_and_redundant, redundant_later, policy_covered, overly_broad, default_policies, conntrack_order, correlated]


def run(rs, info=False):
    out = []
    seen = set()
    for c in CHECKS:
        if c is correlated and not info:
            continue
        for f in c(rs):
            if f.kind == "overlap" and ("unused", id(f.rule)) in seen:
                continue
            group = "unused" if f.kind in ("shadowed", "redundant") else f.kind
            key = (group, id(f.rule) if f.rule else f.chain)
            if key in seen:
                continue
            seen.add(key)
            out.append(f)
    out.sort(key=lambda f: (SEV[f.severity], f.rule.line if f.rule else 0))
    return out


def hidden_by_several(rs):
    """Rules that no single earlier rule covers, but several together do."""
    from .space import leftover
    from .rules import rule_overlaps
    out = []
    for (table, chain) in rs.chains():
        rules = rs.chain(table, chain)
        for i, r in enumerate(rules):
            if not r.terminal:
                continue
            before = rules[:i]
            if any(not e.terminal and e.target not in ("LOG", "(none)") for e in before):
                # an earlier jump may return packets; only count rules after the last jump
                last = max(k for k, e in enumerate(before) if not e.terminal and e.target not in ("LOG", "(none)"))
                before = before[last + 1:]
            terminal = [e for e in before if e.terminal]
            if any(rule_covers(e, r) for e in terminal):
                continue          # reported by the single-rule check
            left = leftover(r, terminal)
            if left == []:
                who = [e for e in terminal if not e.unknown and rule_overlaps(e, r)]
                nums = ", ".join(str(e.pos) for e in who)
                if all(e.action == r.action for e in who):
                    out.append(Finding("redundant", "low", r, who[0] if who else None,
                                       f"Never used: rules {nums} between them already do the same thing for every packet this rule matches.",
                                       "Delete it."))
                else:
                    out.append(Finding("shadowed", "high", r, who[0] if who else None,
                                       f"Never used: rules {nums} between them catch every packet this {r.target} rule would, and at least one does something different.",
                                       "Move it above those rules, or delete it if they are what you meant."))
    return out


CHECKS.insert(1, hidden_by_several)
