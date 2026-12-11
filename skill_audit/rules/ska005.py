RULE_ID, SEVERITY = "SKA005", "medium"
import re
REMEDIATION = "在 SKILL.md 明确声明所需权限，或移除超出声明的脚本能力。"
SCRIPT_EXTENSIONS = {".py", ".js", ".cjs", ".mjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl"}
CAPABILITIES = (("network", ("requests.", "urllib.request", "fetch(", "axios.", "curl ", "wget ")), ("filesystem", ("open(", "readFile", "writeFile", "Path(", "fs.")), ("shell", ("subprocess.", "child_process", "os.system(", "exec(", "spawn(")))

def check(ctx):
    file = ctx.get("file", "")
    if file[file.rfind("."):].lower() not in SCRIPT_EXTENSIONS:
        return []
    analysis = ctx.get("permission_analysis", {})
    if not analysis or not analysis.get("has_declaration"):
        return []
    declared = set(analysis.get("declared", set()))
    findings = []
    for name, tokens in CAPABILITIES:
        if name in declared:
            continue
        for number, line in ctx.get("lines", ()):
            if not any(token in line for token in tokens):
                continue
            active = {
                "network": r"(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|fetch\s*\(|axios\.(?:get|post|put|delete)|curl\s|wget\s)",
                "filesystem": r"(?:open\s*\(|readFile(?:Sync)?\s*\(|writeFile(?:Sync)?\s*\(|\.read_text\s*\(|\.write_text\s*\(|fs\.(?:read|write))",
                "shell": r"(?:subprocess\.(?:run|Popen|call)|child_process\.(?:exec|spawn)|os\.system\s*\(|exec\s*\(|spawn\s*\()",
            }[name]
            if re.search(active, line):
                findings.append({"line": number, "evidence": f"脚本使用 {name} 能力：{line}", "capabilities": [name]})
                break
    return findings
