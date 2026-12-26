"""Export a printable report from the configured AEGIS database."""
import argparse
import os
import tempfile
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from analysis.aegis_history import WINDOWS, history


def safe(value):
    return escape(str(value))


def table(labels, rows):
    headers = "".join(f"<th>{safe(x)}</th>" for x in labels)
    body = "".join("<tr>" + "".join(f"<td>{safe(x)}</td>" for x in row) + "</tr>"
                   for row in rows)
    if not body:
        return "<p>No matching records.</p>"
    return f"<table><thead><tr>{headers}</tr></thead><tbody>{body}</tbody></table>"


def readable(stamp):
    return datetime.fromisoformat(stamp).strftime("%d %b %Y · %H:%M:%S")


def activity(d):
    buckets = d["buckets"]
    scale = max(1, max(b["packets"] for b in buckets))
    bars = []
    for b in buckets:
        tip = safe(f'{readable(b["start"])} UTC · {b["packets"]:,} packets · {b["runs"]:,} global runs')
        height = b["packets"] / scale * 100
        kind = "traffic" if height else "zero"
        mark = "recorded" if b["runs"] else "absent"
        bars.append(f'<div title="{tip}" class="slot {mark}"><i class="{kind}" style="height:{height:.5f}%"></i></div>')
    return (f'<figure><h2>Packet activity · {d["bucket_minutes"]} min intervals</h2>'
            f'<div class="chart" aria-hidden="true">{"".join(bars)}</div>'
            f'<div class="axis"><span>{readable(d["start"])}</span><span>{readable(d["end"])}</span></div>'
            '<figcaption>Bar height shows packet count. Stripes below a bar mean no global run was recorded in that interval.</figcaption></figure>')


def distribution(d):
    if not d["packets"]:
        return "<p>No matching records.</p>"
    items = []
    for proto,count in sorted(d["protocols"].items(),key=lambda pair:-pair[1]):
        pct = 100*count/d["packets"]
        items.append(f'<div class="protocol"><b>{safe(proto)}</b><span><i style="width:{pct:.5f}%"></i></span>'
                     f'<span>{count:,}</span><b>{pct:.1f}%</b></div>')
    return "".join(items)


def render(d):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    scope = safe(d["host"] or "All hosts")
    label = "Synthetic demo" if d["synthetic"] else "Stored traffic"
    findings = d["findings"]
    count = sum(findings.values())
    metrics = "".join(f"<div>{name}<strong>{n:,}</strong></div>" for name,n in (
        ("Packets", d["packets"]), ("Bytes", d["bytes"]),
        ("Global runs", d["global_runs"]), ("Alerts first recorded", count)))
    peak = d["peak"]
    summary = (f'{peak["packets"]:,} packets in the busiest {d["bucket_minutes"]}-minute interval '
               f'starting {readable(peak["start"])}.' if peak else "No matching packets were stored.")
    gaps = sum(b["runs"] == 0 for b in d["buckets"])
    alerts = table(["Severity","Status at export","Finding","Count"],
                   ((*key,n) for key,n in findings.most_common()))
    protocols = distribution(d)
    top = max(d["protocols"], key=d["protocols"].get, default=None)
    if top:
        summary += f' {safe(top)} accounted for {100*d["protocols"][top]/d["packets"]:.1f}% of stored packets.'
    new = sum(n for (_,status,_),n in findings.items() if status=="New")
    summary += f" {new} of {count} findings first recorded in this range still have New status." if count else " No alerts were first recorded for this selection."
    hosts = table(["IP","Packets","Sent","Received","Same IP","Bytes"],
                  ((h[k] for k in ("ip","packets","sent","received","same_ip","bytes"))
                   for h in d["hosts"]))
    peers = ("<h2>Top peers</h2>" + table(["Peer IP","Packets"], d["peers"].items())
             if d["host"] else "")
    timeline = table(["Interval start · UTC","Packets","Bytes","Global runs"],
                     ((readable(b["start"]), b["packets"], b["bytes"], b["runs"]) for b in d["buckets"]))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS | {scope} | {label}</title>
<style>
*{{box-sizing:border-box}}
body{{margin:36px auto;padding:0 4%;max-width:1060px;color:#202532;background:#fff;font:15px/1.5 system-ui,sans-serif;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}}
header{{border-top:5px solid #b72725;padding-top:16px;letter-spacing:.12em;font-size:12px;font-weight:750;text-transform:uppercase;color:#a32221}}
h1{{letter-spacing:-.045em;font-size:clamp(28px,4.4vw,42px);margin:12px 0 4px;line-height:1.14}}
h2{{font-size:18px;letter-spacing:-.025em;margin:24px 0 8px;break-after:avoid}}
p{{margin:6px 0 10px}}small,footer,figcaption,.axis{{color:#515d70;font-size:12px}}
section{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:20px 0}}
section div{{padding:15px;border:1px solid #d7dce3;border-radius:14px;font-size:13px;color:#535f72}}
strong{{display:block;font-size:26px;color:#202532}}
aside{{border-left:3px solid #b72725;background:#fbf5f3;padding:10px 16px}}
figure{{margin:0;break-inside:avoid}}
.chart{{display:flex;gap:3px;height:140px;background:repeating-linear-gradient(to top,#e6e9ed 0 1px,transparent 1px 25%)}}
.slot{{flex:1;position:relative;display:flex;align-items:end}}
.slot:after{{content:"";position:absolute;bottom:-10px;width:100%;height:6px;background:#30695c}}
.absent:after{{background:repeating-linear-gradient(120deg,#a3aab3 0 2px,#f1f3f5 2px 4px)}}
i{{display:block;background:#bb342d;border-radius:3px}}
.traffic{{min-height:2px;width:100%}}
.axis{{margin:14px 0 4px;display:flex;justify-content:space-between;gap:10px}}
.protocol{{display:grid;grid-template-columns:1fr 3fr 1fr 1fr;gap:14px;text-align:right;align-items:center;margin:8px 0}}
.protocol b:first-child{{text-align:left}}
.protocol span:first-of-type{{background:#ecf1f2;border-radius:6px}}
.protocol i{{height:10px;background:#22695d}}
table{{border-collapse:collapse;width:100%;font-size:14px}}
td,th{{text-align:left;border-bottom:1px solid #dee2e7;padding:8px 6px}}
th{{background:#f3f5f7;color:#48566a}}tr,.protocol,aside,section{{break-inside:avoid}}
footer{{margin-top:24px;padding:10px 0;border-top:1px solid #ccc}}
@media screen and (max-width:620px){{section{{grid-template-columns:1fr 1fr}}body{{font-size:14px;margin-top:14px}}table{{display:block;overflow-x:auto;font-size:12px}}td,th{{white-space:nowrap}}.protocol{{gap:6px;grid-template-columns:1.3fr 1fr 1fr 1fr}}.axis{{font-size:10px}}}}
@media print{{@page{{size:A4;margin:14mm}}*{{print-color-adjust:exact;-webkit-print-color-adjust:exact}}body{{margin:0;padding:0;font-size:10pt}}section{{margin:12px 0}}section div{{padding:8px;font-size:9pt}}strong{{font-size:16pt}}h1{{font-size:23pt}}h2{{font-size:12pt;margin:14px 0 4px}}.chart{{height:100px}}td,th{{padding:4px;font-size:9pt}}.timeline{{break-before:page}}thead{{display:table-header-group}}p{{orphans:3;widows:3}}}}
</style><header><svg width="32" height="27" style="vertical-align:middle;margin-right:9px" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 540 448" aria-hidden="true">
<defs><linearGradient id="shine" x1="0" y1="0" x2=".38" y2="1"><stop stop-color="white" stop-opacity="0"/><stop offset=".39" stop-color="white" stop-opacity=".37"/><stop offset="1" stop-color="white" stop-opacity="0"/></linearGradient></defs>
<path fill="#b32b22" fill-rule="evenodd" d="M10 437 196 53Q216 11 258 11H282Q326 11 344 53L530 437Q442 329 379 338Q320 346 270 437Q219 346 161 338Q98 329 10 437ZM152 257Q270 155 388 257Q270 342 152 257Z"/>
<path fill="url(#shine)" d="M263 19Q321 15 337 58L412 219Z"/></svg>AEGIS &nbsp; / &nbsp; {label} &nbsp; / &nbsp; UTC</header>
<h1>Traffic and security report</h1>
<p><b>{scope}</b> · {readable(d["start"])} to {readable(d["end"])} UTC (end excluded)</p>
<small>Generated {readable(now)} UTC</small>
<section>{metrics}</section><aside>{summary}</aside>
{activity(d)}<p>{gaps} of {len(d["buckets"])} intervals had no recorded runs. Empty intervals can reflect monitoring gaps.</p>
<h2>Security alerts</h2>
<p>Alerts first recorded in this window. An IP filter applies to the flagged host.
Status reflects the database at export. Zero alerts cannot establish network safety.</p>{alerts}
<h2>Protocol distribution</h2>{protocols}
<h2>Top IP endpoints</h2>{hosts}
<p>Packets involving the same IP at both ends count once in the total and once in each direction.</p>{peers}
<h2 class="timeline">Activity by {d["bucket_minutes"]}-minute interval</h2>
<p>Runs cover all hosts by recording time. Exact UTC bounds<br><small>{safe(d["start"])} to {safe(d["end"])} (end excluded)</small></p>{timeline}
<footer>AEGIS · Contains network metadata. Keep this report private.</footer></html>"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=int, choices=WINDOWS, default=1440)
    parser.add_argument("--host")
    parser.add_argument("--end", help="Exclusive ISO timestamp with timezone")
    args = parser.parse_args()
    try:
        body = render(history(**vars(args), include_alerts=True))
    except (ValueError, OverflowError):
        parser.error("Check the IP and timestamp with timezone.")
    folder = Path("reports")
    folder.mkdir(mode=0o700, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=folder, prefix="AEGIS-", suffix=".html")
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(body)
    print(name)


if __name__ == "__main__":
    main()
