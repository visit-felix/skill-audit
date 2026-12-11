RULE_ID, SEVERITY = "SKA006", "medium"
PATTERNS = ()
REMEDIATION = "在 SKILL.md 开头添加 YAML frontmatter，并填写 name 与 description。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
