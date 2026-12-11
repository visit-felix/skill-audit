RULE_ID, SEVERITY = "SKA001", "high"
PATTERNS = (r"\brm\s+-rf\b", r"\bcurl\b[^\n|]*\|\s*(?:ba)?sh\b", r"\bmkfs(?:\.\w+)?\b", r"\bdd\s+if=", r"\bchmod\s+777\b")
REMEDIATION = "移除破坏性命令；如确有必要，改为明确范围并要求人工确认。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
