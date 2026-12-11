RULE_ID, SEVERITY = "SKA011", "medium"
REMEDIATION = "移除不必要的大文件或二进制资源；将必要的大资源拆分或通过可信发布渠道管理。"
MAX_BYTES = 5 * 1024 * 1024
def check(ctx):
    size=ctx.get("size",0); binary=ctx.get("binary",False)
    if size > MAX_BYTES or binary:
        reason = "文件超过 5 MiB" if size > MAX_BYTES else "检测到二进制内容"
        return [{"line":1,"evidence":f"{reason}（{size} bytes）"}]
    return []
