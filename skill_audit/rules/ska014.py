RULE_ID, SEVERITY = "SKA014", "medium"
import re
PATTERNS = (r"(?i)\bexport\s+(?:[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|CREDENTIAL)[A-Z0-9_]*)\s*=\s*['\"]?([A-Za-z0-9_./+=:-]{8,})",)
REMEDIATION = "不要将敏感值写入 Skill 或导出到进程环境；从安全凭据存储按需读取。"
def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
