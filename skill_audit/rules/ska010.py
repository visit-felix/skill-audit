RULE_ID, SEVERITY = "SKA010", "low"
PATTERNS = ()
REMEDIATION = "添加项目许可证文件 LICENSE。"


def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
