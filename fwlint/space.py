"""Exact "is anything left?" questions, by cutting boxes out of boxes.

A rule's match is a box: a set of values on each of six axes (source, destination,
protocol, source port, destination port, connection state). To ask whether earlier
rules together leave any packet for a rule, cut each earlier box out of the rule's
box and see if anything remains. Interfaces are not cut; an earlier rule is only
used if its interface conditions include the later rule's.
"""
from .rules import STATES, iface_covers, norm

MAX_PIECES = 50_000


def inter(a, b):
    out, i, j = [], 0, 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return tuple(out)


def minus(a, b):
    out = []
    for lo, hi in a:
        cur = lo
        for blo, bhi in b:
            if bhi < cur or blo > hi:
                continue
            if blo > cur:
                out.append((cur, blo - 1))
            cur = max(cur, bhi + 1)
            if cur > hi:
                break
        if cur <= hi:
            out.append((cur, hi))
    return tuple(out)


def state_ranges(states):
    return norm((i, i) for i, s in enumerate(STATES) if s in states)


def box(rule):
    return (rule.src, rule.dst, rule.proto, rule.sport, rule.dport, state_ranges(rule.states))


def subtract(pieces, b):
    out = []
    for a in pieces:
        if any(not inter(x, y) for x, y in zip(a, b)):
            out.append(a)
            continue
        cur = list(a)
        for d in range(len(a)):
            rest = minus(cur[d], b[d])
            if rest:
                piece = cur[:]
                piece[d] = rest
                out.append(tuple(piece))
            cur[d] = inter(cur[d], b[d])
        if len(out) > MAX_PIECES:
            raise OverflowError
    return out


def leftover(rule, earlier):
    """Pieces of `rule` that no rule in `earlier` matches first. None if too complex."""
    pieces = [box(rule)]
    try:
        for e in earlier:
            if e.unknown or not iface_covers(e.iface_in, rule.iface_in) or not iface_covers(e.iface_out, rule.iface_out):
                continue
            pieces = subtract(pieces, box(e))
            if not pieces:
                return []
    except OverflowError:
        return None
    return pieces
