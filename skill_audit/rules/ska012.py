RULE_ID, SEVERITY = "SKA012", "high"
PATTERNS = (r"(?i)(?:>|>>|tee\s+)\s*/(?:etc|usr)/", r"(?i)(?:LaunchAgents|LaunchDaemons)(?:/|\b)")
REMEDIATION = "禁止写入系统目录或启动项；将输出限制在 Skill 专用数据目录。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
