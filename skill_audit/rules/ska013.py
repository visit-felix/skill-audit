RULE_ID, SEVERITY = "SKA013", "high"
PATTERNS = (r"(?i)\bcrontab\s+(?:-e|[^\n]*\b(?:install|-)\b)", r"(?i)\b(?:launchctl\s+(?:load|bootstrap|enable)|LaunchAgents|LaunchDaemons)\b")
REMEDIATION = "移除未经明确授权的持久化任务；确需调度时说明触发条件并要求用户显式启用。"
def check(ctx):
    from .common import check_lines
    return check_lines(__import__(__name__, fromlist=["*"]), ctx)
