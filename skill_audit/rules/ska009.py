RULE_ID, SEVERITY = "SKA009", "low"
REMEDIATION = "为每个运行时依赖声明明确版本或兼容版本范围。"
PATTERNS = (r"(?i)\b(?:pip\s+install|python\s+-m\s+pip\s+install|npm\s+install|npx)\s+([A-Za-z0-9_.@/-]+)", r"(?i)\b(?:import|from)\s+(requests|httpx|yaml|numpy|pandas|beautifulsoup4|bs4)\b", r"(?i)\brequire\s*\(\s*['\"](axios|lodash|express|playwright|puppeteer)['\"]\s*\)")
import re
def check(ctx):
    file = ctx.get("file", "")
    name=file.rsplit("/",1)[-1].lower()
    suffix=name.rsplit(".",1)[-1] if "." in name else ""
    manifests={"requirements.txt", "package.json", "pyproject.toml", "pipfile", "cargo.toml", "go.mod", "poetry.lock", "package-lock.json"}
    if name in manifests:
        return []
    if suffix not in {"md","py","js","cjs","mjs","ts","sh","txt","toml","json","yaml","yml"}:
        return []
    results=[]
    for n,line in ctx.get("lines",()):
        for pattern in PATTERNS:
            if suffix == "md" and not re.search(r"(?i)\b(?:pip\s+install|npm\s+install|npx)\b", line):
                continue
            m=re.search(pattern,line)
            if m:
                package=m.group(1).split("/")[-1]
                if re.search(r"(?:==|~=|>=|<=|\^|~|@\d|\d+\.\d+)\s*",line[m.end():]) or re.search(r"(?:==|~=|>=|<=|\^|~|@)\s*\d",line) or re.search(r"(?:requirements(?:\.txt)?|package\.json|pyproject\.toml|Pipfile|Cargo\.toml|go\.mod)", line, re.I):
                    break
                if not (suffix == "md" or re.search(r"\b(?:pip\s+install|python\s+-m\s+pip\s+install|npm\s+install|npx)\b", line, re.I) or re.match(r"\s*(?:import|from|require\s*\()", line)):
                    continue
                if suffix == "py" and package.lower() in {"requests", "httpx", "numpy", "pandas", "beautifulsoup4"}:
                    if any(re.search(rf"(?im)^\s*{re.escape(name)}\s*(?:==|~=|>=|<=|!=|>|<)", ctx.get("dependency_lines", "")) for name in (package, "PyYAML" if package == "yaml" else package)):
                        break
                results.append({"line":n,"evidence":line})
                break
    return results
