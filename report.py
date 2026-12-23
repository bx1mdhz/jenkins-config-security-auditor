"""Markdown report rendering."""
def to_markdown(a):
    lines=[f"# {a['name']} — {a['score']}/100 (grade {a['grade']})","",
           "Offline audit by KADIM Mohamed. Defensive use on your own systems only.",""]
    if a.get("categories"):
        lines+=["## Category scores",""]
        for k,v in sorted(a["categories"].items()):
            lines.append(f"- {k}: {v['score']}/100 ({v['failed']}/{v['total']} checks failed)")
        lines.append("")
    lines+=["## Findings",""]
    if not a["findings"]: lines.append("No findings. Good job.")
    for f in a["findings"]:
        lines.append(f"- **[{f['severity']}] {f['title']}** ({f['category']}) — Fix: {f['fix']}")
        if f.get("evidence"): lines.append(f"  - Evidence: `{f['evidence']}`")
    return "\n".join(lines)+"\n"
