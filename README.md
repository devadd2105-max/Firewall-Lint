<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Firewall-Lint: iptables rules in, the mistakes and their fixes out" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Firewall-Lint/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Firewall-Lint/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Firewall-Lint

Firewall-Lint reads Linux firewall rules (the output of `iptables-save` or `ip6tables-save`) and finds the mistakes that are easy to make and hard to see: rules that can never run because an earlier rule already catches their packets, rules that do nothing, ports open to the whole internet, and chains that let in anything nobody wrote a rule for. Each finding says which rule, why, and how to fix it. Python 3.10+ with no other packages.

## What it finds

| Finding | Meaning |
|---|---|
| Shadowed (high) | A rule is never used because earlier rules catch all of its packets and do something different. What the author meant is lost. Found for one earlier rule or several together |
| Redundant (low) | A rule is never used because earlier rules already do the same thing, or a later rule would do the same and nothing in between disagrees. Deleting it changes nothing |
| Too broad (high or medium) | An ACCEPT that lets anyone reach SSH, Remote Desktop, a database, Redis, Docker's API and other admin ports, every port, or more than 1,000 ports. Jumps into user chains such as Docker's and ufw's are followed |
| Default allow (high) | INPUT or FORWARD has policy ACCEPT and no final drop rule |
| No return traffic (medium) | A DROP-policy chain has no rule accepting ESTABLISHED,RELATED traffic, so replies get dropped |
| Overlap (information, `--overlaps`) | Two rules partly overlap with opposite actions, so their order decides |

## Try it

```bash
python -m fwlint check samples/office.rules                 # a firewall written with mistakes on purpose
python -m fwlint check samples/office.rules --verify        # confirm each claim with test packets
python -m fwlint check /path/to/iptables-save.txt --format html -o report.html
python -m fwlint trace samples/office.rules --src 203.0.113.9 --dport 22   # which rule decides this packet?
sudo iptables-save | python -m fwlint check /dev/stdin       # your own machine (reads only)
python -m fwlint evaluate heldout
python -m unittest discover -s tests
```

Sample reports are in [reports/](reports/).

## How it works

Every match condition (source, destination, protocol, source port, destination port, connection state) is stored as a set of number ranges, so "does rule A catch everything rule B does" becomes a question about ranges. To find a rule hidden by several earlier rules together, Firewall-Lint cuts each earlier rule's region out of the later rule's region and checks whether anything is left.

A condition it does not understand (for example `-m recent`, `-m limit` or a negated address) is kept as "unknown". A rule with an unknown condition may match fewer packets than its other conditions say, so it can be reported as hidden, but it is never used to hide another rule.

## Results

The checks were scored by a separate verifier that shares none of the coverage code. It builds test packets from the edge of every range in the ruleset, plus random values, and walks the chain the way the kernel does: first matching rule wins, otherwise the policy. It is run with unknown conditions assumed to match and assumed not to match, and a claim must survive both.

| | Rulesets | "Never used" or "not needed" claims | Claims a test packet disproved | Planted mistakes found |
|---|---|---|---|---|
| Held out (seeds 1001 to 1100, run once) | 100 | 1,993 | 0 | 428 of 428 |

Each practice ruleset has about 30 random rules over private and documentation address ranges, with 3 to 6 mistakes planted on purpose, including one rule hidden by two earlier rules together. Of the 1,749 rules the verifier never saw win, Firewall-Lint reported 1,746. The 3 it missed involve interface conditions (`-i eth+` split across `eth0` and `eth1` rules), which it does not cut apart.

The parser was also fed 20,000 damaged rule files (deleted characters, bad ports, broken addresses, stray `!`). Each one either parsed or was refused with a line number and a reason; none caused an unhandled error.

## Honest limits

- The verifier tests many packets, not every packet, so "0 disproved" is strong evidence, not proof.
- Only the `filter` table is checked for mistakes. `nat` and `mangle` rules are read but not judged.
- Interfaces are compared by name and `+` prefix only, so a rule hidden by an `eth0` rule plus an `eth1` rule is missed.
- Rules after a jump to a user chain are never called hidden, because the user chain may send packets back.
- "Too broad" cannot know your network. A rule open to everyone on purpose (a public web server's port 443) is fine and is not flagged, but SSH open to everyone is flagged even when you have strong keys.
- The practice rulesets were written by the same person as the checks, so planted-mistake scores are an upper bound. Real firewalls built by Docker, ufw or firewalld use more match modules, which become "unknown" conditions.
- nftables is not supported.

## Safety

Firewall-Lint only reads text. It never changes a firewall or sends packets. Sample files use private addresses and ranges reserved for documentation (RFC 5737 and RFC 3849).

## Layout

```
fwlint/rules.py      iptables-save parser, ranges, coverage between two rules
fwlint/space.py      exact leftover-region calculation for several rules together
fwlint/check.py      the checks
fwlint/verify.py     independent packet-walking verifier and `trace`
fwlint/report.py     text, Markdown, JSON and HTML reports
fwlint/generate.py   random practice rulesets with planted mistakes
fwlint/evaluate.py   scoring
```
