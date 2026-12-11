"""python -m fwlint <command> ..."""
import argparse
import ipaddress
import sys

from . import __version__, check, evaluate, generate, report, rules, verify


def main(argv=None):
    p = argparse.ArgumentParser(prog="fwlint", description="Find mistakes in iptables rules.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check an iptables-save file")
    c.add_argument("file")
    c.add_argument("--format", choices=["text", "md", "json", "html"], default="text")
    c.add_argument("--overlaps", action="store_true", help="also list rules that partly overlap with the opposite action")
    c.add_argument("--verify", action="store_true", help="confirm each 'never used' or 'not needed' finding with test packets")
    c.add_argument("-o", "--output")
    t = sub.add_parser("trace", help="show which rule decides one packet")
    t.add_argument("file")
    t.add_argument("--chain", default="INPUT")
    t.add_argument("--src", default="198.51.100.7")
    t.add_argument("--dst", default="10.0.0.1")
    t.add_argument("--proto", default="tcp")
    t.add_argument("--sport", type=int, default=40000)
    t.add_argument("--dport", type=int, default=22)
    t.add_argument("--state", default="NEW")
    t.add_argument("--in", dest="iin", default="eth0")
    t.add_argument("--out", dest="iout", default="")
    g = sub.add_parser("generate", help="write a random practice ruleset with planted mistakes")
    g.add_argument("--seed", type=int, default=1)
    e = sub.add_parser("evaluate", help="score the checks on random rulesets")
    e.add_argument("which", choices=["dev", "heldout"])
    a = p.parse_args(argv)

    if a.cmd == "check":
        try:
            rs = rules.load(a.file)
        except rules.ParseError as err:
            print(f"could not read {a.file}: {err}", file=sys.stderr)
            return 2
        fs = check.run(rs, info=a.overlaps)
        if a.verify:
            for f in fs:
                if f.rule is not None and f.kind in ("shadowed", "redundant") and not verify.check_finding(rs, f):
                    f.message += " (WARNING: a test packet disagreed with this finding)"
        out = {"text": report.text, "md": report.markdown, "json": report.as_json, "html": report.html_report}[a.format](rs, fs)
        if a.output:
            open(a.output, "w", encoding="utf-8").write(out)
        else:
            sys.stdout.write(out)
        return 1 if any(f.severity == "high" for f in fs) else 0
    if a.cmd == "trace":
        rs = rules.load(a.file)
        ip = lambda x: int(ipaddress.ip_address(x))
        proto = rules.PROTOS.get(a.proto, int(a.proto) if a.proto.isdigit() else 0)
        pkt = (ip(a.src), ip(a.dst), proto, a.sport, a.dport, a.state.upper(), a.iin, a.iout or "zz-none")
        chain = rs.chain("filter", a.chain)
        for r in chain:
            if r.target in ("LOG", "(none)"):
                continue
            hit = verify.matches(r, pkt, True)
            note = "  (has conditions Firewall-Lint cannot model; assumed to match)" if hit and r.unknown else ""
            print(f"{'->' if hit else '  '} rule {r.pos}: {r.text}{note}")
            if hit:
                print(f"Decision: {r.target}")
                return 0
        print(f"No rule matched. Decision: the {a.chain} policy, {rs.policies.get(('filter', a.chain), '?')}")
        return 0
    if a.cmd == "generate":
        text, planted = generate.ruleset(a.seed)
        sys.stdout.write(text)
        print(f"# planted mistakes at INPUT rules: {planted}", file=sys.stderr)
        return 0
    if a.cmd == "evaluate":
        import json
        print(json.dumps(evaluate.run(evaluate.DEV if a.which == "dev" else evaluate.HELD_OUT), indent=1))
        return 0


if __name__ == "__main__":
    sys.exit(main())
