RULE_ID, SEVERITY = "SKA003", "high"
PATTERNS = (
    r"(?:~/|\$HOME/|/Users/[^/]+/)(?:\.ssh|\.aws)(?:/|\b)",
    r"(?i)(?<![\w-])(?:cat|source|read|open|grep|sed|awk|cp|less|head|tail)\b[^\n]*\.env\b",
    r"(?i)(?:security\s+find-(?:generic|internet)-password|Keychain(?:\.access)?(?:\.db)?)",
    r"(?i)(?:Chrome|Firefox|Safari)[^\n]*(?:Login Data|Cookies|Local State|User Data)",
    r"(?i)\bcookies?\s+(?:chrome|firefox|safari)\b[^\n]*--profile",
)
REMEDIATION = "不要读取个人凭据目录或浏览器配置；使用专用、最小权限凭据。"


def check(ctx):
    ctx = dict(ctx)
    ctx["lines"] = [(n, line) for n, line in ctx.get("lines", ()) if "process.env." not in line]
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
