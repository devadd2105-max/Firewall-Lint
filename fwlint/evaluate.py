"""Score Firewall-Lint on random rulesets.

Two questions, answered by the packet-walking verifier, which shares no code with
the coverage logic:
  1. Precision: is every "never used" or "not needed" claim true?
  2. Recall: of the rules the verifier never sees win, how many did we report?
Planted mistakes are scored separately.
"""
import json

from . import check, generate, rules, verify

DEV = range(1, 51)
HELD_OUT = range(1001, 1101)


def run(seeds):
    claims = wrong = planted = planted_found = unreached = unreached_found = 0
    wrong_list, missed = [], []
    for s in seeds:
        text, plant = generate.ruleset(s)
        rs = rules.parse(text, f"seed{s}")
        fs = [f for f in check.run(rs) if f.rule is not None and f.kind in ("shadowed", "redundant")]
        flagged_unused = {f.rule.pos for f in fs if f.message.startswith("Never used")}
        flagged_any = {f.rule.pos for f in fs}
        for f in fs:
            claims += 1
            if not verify.check_finding(rs, f, limit=3000):
                wrong += 1
                wrong_list.append((s, f.rule.pos, f.message[:60]))
        for p in plant:
            planted += 1
            if p in flagged_any:
                planted_found += 1
        for r in verify.never_won(rs, "filter", "INPUT"):
            unreached += 1
            if r.pos in flagged_unused:
                unreached_found += 1
            else:
                missed.append((s, r.pos, r.text))
    return {"rulesets": len(seeds), "claims": claims, "claims_contradicted": wrong,
            "planted": planted, "planted_found": planted_found,
            "rules_never_reached_in_testing": unreached, "of_those_reported": unreached_found,
            "examples_wrong": wrong_list[:5], "examples_missed": missed[:8]}


if __name__ == "__main__":
    import sys
    print(json.dumps(run(DEV if (sys.argv[1:] or ["dev"])[0] == "dev" else HELD_OUT), indent=1))
