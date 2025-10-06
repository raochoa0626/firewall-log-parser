
import argparse
import pandas as pd
import re
from pathlib import Path

ROW_PATTERN = re.compile(r"(?P<ts>\S+)\s+(?P<src>\d+\.\d+\.\d+\.\d+)\:(?P<srcp>\d+)\s+->\s+(?P<dst>\d+\.\d+\.\d+\.\d+)\:(?P<dstp>\d+)\s+(?P<action>ALLOW|DENY)")

def parse_lines(path):
    rows = []
    for line in Path(path).read_text().splitlines():
        m = ROW_PATTERN.search(line)
        if m:
            rows.append(m.groupdict())
    return pd.DataFrame(rows)

def summarize(df):
    if df.empty:
        return {}
    df["srcp"] = df["srcp"].astype(int)
    df["dstp"] = df["dstp"].astype(int)
    top_src = df.groupby("src").size().sort_values(ascending=False).head(10)
    top_dstp = df.groupby("dstp").size().sort_values(ascending=False).head(10)
    actions = df.groupby("action").size().to_dict()
    return {"top_src": top_src, "top_dstp": top_dstp, "actions": actions}

def write_markdown(summary, out_path):
    lines = ["# Firewall Log Summary", ""]
    if not summary:
        lines.append("_No records parsed._")
    else:
        lines += ["## Actions", f"- ALLOW: {summary['actions'].get('ALLOW',0)}", f"- DENY: {summary['actions'].get('DENY',0)}", ""]
        lines.append("## Top Sources")
        for ip, cnt in summary["top_src"].items():
            lines.append(f"- {ip}: {cnt}")
        lines.append("")
        lines.append("## Top Destination Ports")
        for port, cnt in summary["top_dstp"].items():
            lines.append(f"- {port}: {cnt}")
    Path(out_path).write_text("\n".join(lines))

def main(argv=None):
    p = argparse.ArgumentParser(description="Firewall log parser")
    p.add_argument("--file", required=True, help="Path to log file")
    p.add_argument("--markdown", required=True, help="Output Markdown path")
    args = p.parse_args(argv)

    df = parse_lines(args.file)
    summary = summarize(df)
    write_markdown(summary, args.markdown)

if __name__ == "__main__":
    main()
