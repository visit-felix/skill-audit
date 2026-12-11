"""Shared line matcher used by individual rule check(ctx) entry points."""
import re

def check_lines(rule, ctx):
    matches = []
    for number, line in ctx.get("lines", ()):
        if any(re.search(pattern, line) for pattern in rule.PATTERNS):
            matches.append({"line": number, "evidence": line})
    return matches
