RULE_ID, SEVERITY = "SKA004", "high"
PATTERNS = (r"(?i)\b(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|token|secret|password|passwd)\b\s*[:=]\s*['\"]?(?!(?:\$|process\.env\b|flags\.|op://|your[-_ ]|placeholder\b|example\b|secret_or_|[A-Z0-9_-]+_KEY_HERE\b|os\.environ(?:\.get)?\s*\(|process\.env\.[A-Za-z_]))([A-Za-z0-9_./+=:-]{8,})",)
REMEDIATION = "删除硬编码凭据并轮换已暴露值；改用安全凭据存储。"


def check(ctx):
    ctx = dict(ctx)
    ctx["lines"] = [(n, line) for n, line in ctx.get("lines", ()) if not __import__("re").search(r"(?i)\b(?:pip|npm|npx|uv)\s+(?:install|add)\b|requirements(?:\.txt)?|package\.json", line)]
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
