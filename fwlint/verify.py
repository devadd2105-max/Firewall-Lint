"""An independent check of the findings: push test packets through the rules.

This does not reuse the coverage logic. It builds packets from the edge values of
every range in the ruleset (each network's first and last address and the ones
just outside, each port range's ends, and so on) and walks each chain the way the
kernel does: first matching rule wins, otherwise the policy.
"""
import itertools
import random

from .rules import STATES, iface_overlaps


def _edges(ranges_list, top):
    pts = {0, top}
    for rs in ranges_list:
        for lo, hi in rs:
            for v in (lo - 1, lo, hi, hi + 1):
                if 0 <= v <= top:
                    pts.add(v)
    return sorted(pts)


def _in(v, ranges):
    return any(lo <= v <= hi for lo, hi in ranges)


def _iface_match(cond, name):
    if cond is None:
        return True
    if cond.endswith("+"):
        return name.startswith(cond[:-1])
    return name == cond


def matches(r, pkt, unknown_as):
    if r.unknown and not unknown_as:
        return False
    src, dst, proto, sport, dport, state, iin, iout = pkt
    return (_in(src, r.src) and _in(dst, r.dst) and _in(proto, r.proto) and _in(sport, r.sport) and _in(dport, r.dport)
            and state in r.states and _iface_match(r.iface_in, iin) and _iface_match(r.iface_out, iout))


def decide(rules, policy, pkt, unknown_as=True, skip=None):
    """(winning rule or None, decision). Non-terminal LOG rules are passed over."""
    for r in rules:
        if r is skip:
            continue
        if r.target in ("LOG", "(none)"):
            continue
        if matches(r, pkt, unknown_as):
            return r, (r.action if r.terminal else "JUMP:" + r.target)
    return None, policy


def packets(rules, v6, limit=60000, seed=0):
    top = 2**128 - 1 if v6 else 2**32 - 1
    axes = [_edges([r.src for r in rules], top), _edges([r.dst for r in rules], top), _edges([r.proto for r in rules], 255),
            _edges([r.sport for r in rules], 65535), _edges([r.dport for r in rules], 65535), list(STATES)]
    names = set()
    for r in rules:
        for c in (r.iface_in, r.iface_out):
            if c:
                names.add(c.rstrip("+") + ("0" if c.endswith("+") else ""))
    names = sorted(names) + ["zz-other"]
    total = 1
    for a in axes:
        total *= len(a)
    total *= len(names) ** 2
    if total <= limit:
        for p in itertools.product(*axes, names, names):
            yield p
        return
    rng = random.Random(seed)
    for _ in range(limit):
        yield tuple(rng.choice(a) for a in axes) + (rng.choice(names), rng.choice(names))


def _inside(axis_edges, ranges, rng):
    pts = [v for v in axis_edges if any(lo <= v <= hi for lo, hi in ranges)]
    for lo, hi in ranges:
        pts += [lo, hi, rng.randint(lo, hi)]
    return pts


def packets_in(rule, rules, v6, n=4000, seed=0):
    """Test packets inside one rule's match: its own edges, every other rule's edges
    that fall inside it, and random values, mixed at random."""
    rng = random.Random(seed)
    top = 2**128 - 1 if v6 else 2**32 - 1
    axes = [_inside(_edges([r.src for r in rules], top), rule.src, rng), _inside(_edges([r.dst for r in rules], top), rule.dst, rng),
            _inside(_edges([r.proto for r in rules], 255), rule.proto, rng), _inside(_edges([r.sport for r in rules], 65535), rule.sport, rng),
            _inside(_edges([r.dport for r in rules], 65535), rule.dport, rng), sorted(rule.states)]
    def names(cond):
        base = {"zz-other"} | {c.rstrip("+") + ("0" if c.endswith("+") else "") for r in rules for c in (r.iface_in, r.iface_out) if c}
        ok = [x for x in base if _iface_match(cond, x)]
        return ok or [cond.rstrip("+") + "0"]
    ins, outs = names(rule.iface_in), names(rule.iface_out)
    for _ in range(n):
        yield tuple(rng.choice(a) for a in axes) + (rng.choice(ins), rng.choice(outs))


def check_finding(rs, f, limit=60000):
    """True if no test packet contradicts the finding. Only for 'never used' and
    'not needed' findings, which make claims that packets can test."""
    rules = rs.chain(f.rule.table, f.rule.chain)
    policy = rs.policies.get((f.rule.table, f.rule.chain), "-")
    for pkt in itertools.chain(packets_in(f.rule, rules, rs.v6), packets(rules, rs.v6, limit)):
        for ua in (True, False):
            if f.message.startswith("Never used"):
                win, _ = decide(rules, policy, pkt, ua)
                if win is f.rule:
                    return False
            else:
                a = decide(rules, policy, pkt, ua)[1]
                b = decide(rules, policy, pkt, ua, skip=f.rule)[1]
                if a != b:
                    return False
    return True


def never_won(rs, table, chain, limit=60000):
    """Rules that no test packet ever reached first, whether or not the conditions we cannot model match."""
    rules = rs.chain(table, chain)
    policy = rs.policies.get((table, chain), "-")
    won = set()
    for r in rules:
        for pkt in packets_in(r, rules, rs.v6, n=3000):
            for ua in (True, False):     # reached if it wins whether or not unknown conditions match
                win, _ = decide(rules, policy, pkt, ua)
                if win is not None:
                    won.add(id(win))
            if id(r) in won:
                break
    return [r for r in rules if id(r) not in won and r.target not in ("LOG", "(none)")]
