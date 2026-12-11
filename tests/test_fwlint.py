import unittest

from fwlint import check, generate, rules, space, verify

HEAD = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"


def kinds(body, info=False):
    rs = rules.parse(HEAD + body + "COMMIT\n")
    return rs, [(f.kind, f.rule.pos if f.rule else None) for f in check.run(rs, info=info)]


class Ranges(unittest.TestCase):
    def test_cover_and_minus(self):
        self.assertTrue(rules.covers(((0, 100),), ((10, 20), (30, 40))))
        self.assertFalse(rules.covers(((0, 25),), ((10, 20), (24, 30))))
        self.assertEqual(space.minus(((0, 10),), ((3, 4),)), ((0, 2), (5, 10)))
        self.assertEqual(rules.port_ranges("80,443,1000:2000,81"), ((80, 81), (443, 443), (1000, 2000)))

    def test_bad_input_is_a_parse_error(self):
        for bad in ["-A INPUT -j ACCEPT\n", "*filter\n-A INPUT --dport 70000 -p tcp -j ACCEPT\n", "*filter\n-A INPUT -s 300.1.1.1 -j DROP\n"]:
            with self.assertRaises(rules.ParseError):
                rules.parse(bad)


class Checks(unittest.TestCase):
    def test_shadowed(self):
        rs, k = kinds("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -s 203.0.113.0/24 -p tcp -m tcp --dport 22 -j DROP\n")
        self.assertIn(("shadowed", 3), k)

    def test_hidden_by_two_rules(self):
        rs, k = kinds("-A INPUT -s 10.0.0.0/25 -p tcp -m tcp --dport 80 -j ACCEPT\n"
                      "-A INPUT -s 10.0.0.128/25 -p tcp -m tcp --dport 80 -j ACCEPT\n"
                      "-A INPUT -s 10.0.0.0/24 -p tcp -m tcp --dport 80 -j DROP\n")
        self.assertIn(("shadowed", 4), k)

    def test_unknown_condition_cannot_hide_a_rule(self):
        rs, k = kinds("-A INPUT -p tcp -m tcp --dport 22 -m recent --rcheck -j DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n")
        self.assertNotIn(("shadowed", 3), k)

    def test_redundant_later(self):
        rs, k = kinds("-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\n-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT\n")
        self.assertIn(("redundant", 2), k)

    def test_not_redundant_when_something_in_between_differs(self):
        rs, k = kinds("-A INPUT -s 10.0.0.0/24 -p tcp -m tcp --dport 80 -j ACCEPT\n-A INPUT -s 10.0.0.5/32 -j DROP\n-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT\n")
        self.assertNotIn(("redundant", 2), k)

    def test_broad_and_policy(self):
        rs = rules.parse("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 3306 -j ACCEPT\nCOMMIT\n")
        k = {f.kind for f in check.run(rs)}
        self.assertIn("too broad", k)
        self.assertIn("default allow", k)

    def test_return_traffic_found_through_jump(self):
        rs = rules.parse("*filter\n:INPUT DROP [0:0]\n:base - [0:0]\n-A INPUT -j base\n-A base -m state --state ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n")
        self.assertNotIn("no return traffic", {f.kind for f in check.run(rs)})

    def test_ipv6(self):
        rs, k = kinds("-A INPUT -s 2001:db8::/32 -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -s 2001:db8:1::/48 -p tcp -m tcp --dport 22 -j ACCEPT\n")
        self.assertTrue(rs.v6)
        self.assertIn(("redundant", 3), k)


class Verifier(unittest.TestCase):
    def test_every_claim_survives_test_packets(self):
        for seed in (7, 8, 9):
            rs = rules.parse(generate.ruleset(seed)[0])
            for f in check.run(rs):
                if f.rule is not None and f.kind in ("shadowed", "redundant"):
                    self.assertTrue(verify.check_finding(rs, f, limit=2000), f.message)

    def test_planted_mistakes_found(self):
        text, planted = generate.ruleset(3)
        found = {f.rule.pos for f in check.run(rules.parse(text)) if f.rule is not None}
        self.assertTrue(set(planted) <= found)


if __name__ == "__main__":
    unittest.main()
