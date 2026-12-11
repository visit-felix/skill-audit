RULE_ID, SEVERITY = "SKA008", "low"
PATTERNS = ()
REMEDIATION = "为脚本添加适用的 shebang，并仅在确有直接执行需要时设置可执行位。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
