"""Self-contained HTML report for Agent Card audits."""

from __future__ import annotations

from html import escape
from pathlib import Path


def write_html(result, path):
    summary = result["summary"]
    inventory = result["inventory"]
    findings = "".join(
        "<tr>"
        f"<td><span class='severity {escape(item['severity'])}'>{escape(item['severity'])}</span></td>"
        f"<td>{escape(item['rule_id'])}</td><td><code>{escape(item['location'])}</code></td>"
        f"<td>{escape(item['message'])}</td></tr>"
        for item in result["findings"]
    ) or '<tr><td colspan="4">No findings. This policy gate passed cleanly.</td></tr>'
    interfaces = "".join(
        f"<tr><td>{escape(str(item['binding']))}</td><td>{escape(str(item['host']))}</td>"
        f"<td>{escape(str(item['protocol_version']))}</td></tr>" for item in inventory["interfaces"]
    ) or '<tr><td colspan="3">No valid interfaces inventoried.</td></tr>'
    skills = "".join(f"<span class='chip'>{escape(str(skill))}</span>" for skill in inventory["skills"]) or "-"
    schemes = "".join(f"<span class='chip'>{escape(str(scheme))}</span>" for scheme in inventory["security_schemes"]) or "-"
    accent = "#ff617d" if result["verdict"] == "FAIL" else "#35e3a1"
    html = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>A2A Card Firewall</title><style>
:root{{--accent:{accent};--ink:#eefaff;--muted:#9fc3cf;--panel:#102832;--line:#285568}}*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(circle at 85% 0,#123747 0,#07161d 42%);color:var(--ink);font:15px/1.5 system-ui}}main{{max-width:1220px;margin:auto;padding:46px 24px}}h1{{font-size:40px;margin-bottom:4px}}.eyebrow{{color:#74dcff;text-transform:uppercase;letter-spacing:.15em;font-weight:700}}.lede{{color:var(--muted);max-width:760px}}.cards{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:24px 0}}.card,.panel{{background:color-mix(in srgb,var(--panel) 94%,transparent);border:1px solid var(--line);border-radius:15px}}.card{{padding:16px}}.card span{{display:block;color:var(--muted)}}.card strong{{display:block;color:var(--accent);font-size:25px}}.panel{{padding:20px;margin-top:16px;overflow:auto}}.split{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}table{{width:100%;border-collapse:collapse}}th,td{{padding:10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}th{{color:#8ce5ff}}code{{color:#d5f5ff}}.chip{{display:inline-block;background:#173b48;border:1px solid #326477;border-radius:99px;padding:3px 9px;margin:3px}}.severity{{border-radius:6px;padding:2px 7px;font-weight:700}}.critical{{background:#7f1d3d}}.high{{background:#7c2d12}}.medium{{background:#713f12}}.low{{background:#164e63}}.fingerprint{{word-break:break-all;color:var(--muted)}}@media(max-width:850px){{.cards{{grid-template-columns:repeat(2,1fr)}}.split{{grid-template-columns:1fr}}}}</style></head><body><main><div class="eyebrow">Offline A2A release gate</div><h1>A2A Card Firewall</h1><p class="lede">Conformance, endpoint exposure, authentication, untrusted descriptions, signatures, and security-relevant capability drift.</p><section class="cards"><div class="card"><span>Verdict</span><strong>{result['verdict']}</strong></div><div class="card"><span>Risk score</span><strong>{summary['risk_score']}/100</strong></div><div class="card"><span>Blocking</span><strong>{summary['blocking_findings']}</strong></div><div class="card"><span>Interfaces</span><strong>{summary['interfaces']}</strong></div><div class="card"><span>Skills</span><strong>{summary['skills']}</strong></div></section><section class="split"><div class="panel"><h2>Agent inventory</h2><p><b>Name:</b> {escape(str(inventory['name']))}<br><b>Version:</b> {escape(str(inventory['version']))}<br><b>Baseline compared:</b> {'yes' if summary['baseline_compared'] else 'no'}</p><p><b>Skills</b><br>{skills}</p><p><b>Security schemes</b><br>{schemes}</p></div><div class="panel"><h2>Interfaces</h2><table><thead><tr><th>Binding</th><th>Host</th><th>A2A version</th></tr></thead><tbody>{interfaces}</tbody></table></div></section><section class="panel"><h2>Findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>JSON path</th><th>Message</th></tr></thead><tbody>{findings}</tbody></table></section><section class="panel"><h2>Card fingerprint</h2><p class="fingerprint">{escape(result['fingerprint'])}</p><p class="lede">Signatures are checked structurally only. This report never establishes that an agent, provider, endpoint, or signature is genuine.</p></section></main></body></html>"""
    destination = Path(path)
    destination.write_text(html, encoding="utf-8")
    return destination
