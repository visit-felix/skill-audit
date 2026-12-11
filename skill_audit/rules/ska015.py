RULE_ID, SEVERITY = "SKA015", "high"
PATTERNS = (r"(?is)(?:base64\s+(?:-d|--decode)|b64decode)\s*[^\n]{40,}.{0,120}(?:exec|eval)\s*\(", r"(?is)(?:exec|eval)\s*\([^\n]{0,120}(?:base64|b64decode)")
REMEDIATION = "移除编码后动态解码执行的载荷，改为可审查的明文实现。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
