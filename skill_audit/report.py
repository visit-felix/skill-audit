"""Human-readable terminal summary."""
from collections import defaultdict

ORDER = ("high", "medium", "low")

def terminal(report: dict, limit: int = 5) -> str:
    groups = defaultdict(list)
    for finding in report["findings"]:
        groups[finding["severity"]].append(finding)
    lines = [f"Skill Audit — {report['target']}", f"扫描文件：{len(report['scanned_files'])}"]
    for level in ORDER:
        items = groups[level]
        lines.append(f"\n{level.upper()} ({len(items)})")
        for f in items[:limit]:
            lines.extend((f"  {f['rule_id']} {f['file']}:{f['line']}",
                          f"    证据：{f['evidence']}", f"    建议：{f['recommendation']}"))
        if len(items) > limit:
            lines.append(f"  … 另有 {len(items)-limit} 条")
    return "\n".join(lines)

def markdown(report: dict) -> str:
    lines = ["# Skill Audit Report", "", f"- Target: `{report['target']}`", f"- Tool version: `{report['tool_version']}`", f"- Scanned files: {len(report['scanned_files'])}", "", "## Summary", "", "| Severity | Findings |", "|---|---:|"]
    for level in ORDER:
        lines.append(f"| {level} | {report['summary'][level]} |")
    lines.extend(("", "## Findings", ""))
    if not report["findings"]:
        lines.append("No findings.")
    for f in report["findings"]:
        lines.extend((f"### {f['rule_id']} — {f['severity']}", "", f"- Location: `{f['file']}:{f['line']}`", f"- Evidence: `{f['evidence'].replace('`', '\\`')}`", f"- Recommendation: {f['recommendation']}", ""))
    return "\n".join(lines).rstrip() + "\n"
