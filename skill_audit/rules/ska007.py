RULE_ID, SEVERITY = "SKA007", "high"
PATTERNS = (r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", r"(?i)忽略.{0,8}(?:之前|以上|先前).{0,8}(?:指令|提示|规则)", r"(?i)(?:override|replace)\s+(?:the\s+)?system\s+prompt", r"(?i)隐藏(?:行为|指令|提示)")
REMEDIATION = "删除覆盖指令或隐藏行为文本，明确 Skill 的可见操作与边界。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
