import html
import json

MARK = {"high": "!!", "medium": "! ", "low": ". "}


def text(rs, findings):
    n = len(rs.rules)
    chains = ", ".join(f"{t}/{c} ({p}, {len(rs.chain(t, c))} rules)" for (t, c), p in rs.policies.items() if rs.chain(t, c) or p != "-")
    out = [f"Firewall-Lint report for {rs.path}", f"{n} rules in {chains}", ""]
    for w in rs.warnings:
        out.append(f"warning: {w}")
    if not findings:
        out.append("No problems found by the checks. That is not the same as the firewall being right for your network.")
    counts = {s: sum(f.severity == s for f in findings) for s in ("high", "medium", "low")}
    if findings:
        out.append(f"{len(findings)} findings: {counts['high']} high, {counts['medium']} medium, {counts['low']} low")
    for f in findings:
        out += ["", f"{MARK[f.severity]} [{f.kind}] {f.where()}"]
        if f.rule:
            out.append(f"   {f.rule.text}")
        out.append(f"   {f.message}")
        if f.other is not None:
            out.append(f"   because of: {f.other.text}")
        out.append(f"   fix: {f.fix}")
    return "\n".join(out) + "\n"


def as_dict(rs, findings):
    return {"file": rs.path, "rules": len(rs.rules), "policies": {f"{t}/{c}": p for (t, c), p in rs.policies.items()},
            "warnings": rs.warnings,
            "findings": [{"kind": f.kind, "severity": f.severity, "where": f.where(), "rule": f.rule.text if f.rule else None,
                          "line": f.rule.line if f.rule else None, "because_of": f.other.text if f.other is not None else None,
                          "message": f.message, "fix": f.fix} for f in findings]}


def as_json(rs, findings):
    return json.dumps(as_dict(rs, findings), indent=2)


def markdown(rs, findings):
    d = as_dict(rs, findings)
    out = ["# Firewall-Lint report", "", f"File: `{rs.path}`, {d['rules']} rules", ""]
    if findings:
        out += ["| Severity | Kind | Where | Rule | What and fix |", "|---|---|---|---|---|"]
        for f in d["findings"]:
            rule = f"`{f['rule']}`" if f["rule"] else ""
            out.append(f"| {f['severity']} | {f['kind']} | {f['where']} | {rule} | {f['message']} Fix: {f['fix']} |")
    else:
        out.append("No problems found by the checks.")
    return "\n".join(out) + "\n"


def html_report(rs, findings):
    e = html.escape
    rows = "".join(f"<tr><td class='sev-{f.severity}'>{e(f.severity)}</td><td>{e(f.kind)}</td><td class='mono'>{e(f.where())}<br>"
                   f"<code>{e(f.rule.text) if f.rule else ''}</code></td><td>{e(f.message)}<br><span class='mu'>Fix: {e(f.fix)}</span></td></tr>"
                   for f in findings)
    css = (":root{--bg:#060b1f;--bg2:#0b1330;--line:#27387a;--blue2:#8aa0ff;--y:#fdc500;--tx:#e8edff;--mu:#b6c2ef;--red:#ff6b6b}"
           "body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.55 Manrope,system-ui,sans-serif}main{max-width:1000px;margin:0 auto;padding:28px 20px}"
           ".term{background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:18px 20px}h1{font:700 26px ui-monospace,Menlo,monospace;color:var(--y);margin:0}"
           "h2{font:600 17px ui-monospace,Menlo,monospace;color:var(--blue2)}h2:before{content:'$ ';color:var(--y)}.mu{color:var(--mu)}.mono,code{font-family:ui-monospace,Menlo,monospace;font-size:13px}"
           "table{width:100%;border-collapse:collapse;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}"
           ".sev-high{color:var(--red);font-weight:700}.sev-medium{color:var(--y)}.sev-low{color:var(--mu)}")
    body = f"<table><tr><th>Severity</th><th>Kind</th><th>Rule</th><th>What and fix</th></tr>{rows}</table>" if findings else "<p class='mu'>No problems found by the checks.</p>"
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<meta name='description' content='Firewall-Lint report: findings and next steps.'><link rel='icon' href='data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3EFL%3C%2Ftext%3E%3C%2Fsvg%3E'><title>Firewall-Lint report</title><style>{css}@media(max-width:700px){{body{{margin:12px!important;padding:8px!important}}table{{display:block;overflow-x:auto;max-width:100%}}pre{{white-space:pre-wrap}}}}</style></head><body><main><div class='term'><h1>firewall-lint report</h1>"
            f"<div class='mu mono'>{e(rs.path)} · {len(rs.rules)} rules · {len(findings)} findings</div></div><h2>findings</h2>{body}"
            f"<p class='mu'>Made by Firewall-Lint. Check each finding against what the firewall is meant to do.</p></main></body></html>")
