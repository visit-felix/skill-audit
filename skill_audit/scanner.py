"""Read-only filesystem scanner. It never imports or executes target content."""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from .rules import RULES

SEVERITIES = {"high": 0, "medium": 1, "low": 2}
SECRET_RE = re.compile(r"(?i)(\b(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|token|secret|password|passwd)\b\s*[:=]\s*['\"]?)([A-Za-z0-9_./+=:-]{8,})")


def redact(text: str) -> str:
    def sub(match: re.Match[str]) -> str:
        value = match.group(2)
        return match.group(1) + (value[:4] + "…" + value[-2:] if len(value) > 6 else "…")
    return SECRET_RE.sub(sub, text)


def _walk(root: Path):
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(current) / d).is_symlink())
        for name in sorted(files):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            yield path


def _finding(rule, path: str, line: int, evidence: str) -> dict:
    return {"rule_id": rule.RULE_ID, "severity": rule.SEVERITY, "file": path,
            "line": line, "evidence": redact(evidence.strip())[:240], "recommendation": rule.REMEDIATION}


def scan(target: str | os.PathLike) -> dict:
    root = Path(target).expanduser()
    if root.is_symlink() or not root.exists() or not root.is_dir():
        raise ValueError("目标必须是存在且非符号链接的目录")
    # 仅拒绝目标本身是符号链接；祖先路径中的系统别名（/var、/tmp）属正常情况。
    # 目录树内部的符号链接由 _walk 跳过，不跟随。
    root = root.resolve(strict=True)
    paths = list(_walk(root))
    files = [path.relative_to(root).as_posix() for path in paths]
    findings = []
    skill_md = None
    has_license = False
    from .rules.ska002 import CODE_EXTENSIONS as SKA002_CODE_EXTENSIONS
    code_files = []
    for rel in files:
        if Path(rel).suffix.lower() in SKA002_CODE_EXTENSIONS:
            try:
                with (root / rel).open("rb") as stream:
                    code_files.append(stream.read(1024 * 1024).decode("utf-8", errors="replace"))
            except OSError:
                pass
    for path in paths:
        rel = path.relative_to(root).as_posix()
        if path.name.lower() == "license" or path.name.lower().startswith("license."):
            has_license = True
        if path.name == "SKILL.md" and skill_md is None:
            skill_md = path
        try:
            size = path.stat(follow_symlinks=False).st_size
            # Bound memory use for large inputs; only inspect a prefix for binary detection.
            with path.open("rb") as stream:
                raw = stream.read(min(size, 1024 * 1024))
        except OSError:
            continue
        is_binary = b"\x00" in raw and path.suffix.lower() in {".py", ".js", ".cjs", ".mjs", ".ts", ".sh", ".bash", ".zsh", ".md", ".json", ".yaml", ".yml", ".toml", ".txt", ".cfg", ".ini"}
        for match in next(r for r in RULES if r.RULE_ID == "SKA011").check({"size": size, "binary": is_binary}):
            rule = next(r for r in RULES if r.RULE_ID == "SKA011")
            findings.append(_finding(rule, rel, match["line"], match["evidence"]))
        if size > 1024 * 1024:
            continue
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        lines = list(enumerate(content.splitlines(), 1))
        for rule in RULES:
            if rule.RULE_ID in {"SKA006", "SKA008", "SKA010"}:
                continue
            if rule.RULE_ID == "SKA011":
                continue
            context = {"file": rel, "lines": lines}
            if rule.RULE_ID == "SKA002":
                context["code_files"] = code_files
            if rule.RULE_ID == "SKA009":
                context["dependency_lines"] = "\n".join((root / item).read_text(encoding="utf-8", errors="replace") for item in files if Path(item).name.lower() in {"requirements.txt", "pyproject.toml", "package.json", "pipfile", "cargo.toml", "go.mod", "poetry.lock", "package-lock.json"})
            if rule.RULE_ID == "SKA005":
                analysis = _permissions(root, files)
                if not analysis.get("has_declaration"):
                    continue
                context["permission_analysis"] = analysis
            for match in rule.check(context):
                findings.append(_finding(rule, rel, match["line"], match["evidence"]))
    if skill_md is None:
        findings.append(_finding(next(r for r in RULES if r.RULE_ID == "SKA006"), "SKILL.md", 1, "缺少 SKILL.md"))
    else:
        try:
            text = skill_md.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            text = ""
        frontmatter = re.match(r"\A---\s*\n(.*?)\n---(?:\s|$)", text, re.S)
        missing = [] if frontmatter else ["frontmatter"]
        if frontmatter:
            for field in ("name", "description"):
                if not re.search(rf"(?m)^{field}\s*:\s*\S", frontmatter.group(1)):
                    missing.append(field)
        if missing:
            findings.append(_finding(next(r for r in RULES if r.RULE_ID == "SKA006"),
                                     skill_md.relative_to(root).as_posix(), 1,
                                     "缺少 " + ", ".join(missing)))
    if not has_license:
        findings.append(_finding(next(r for r in RULES if r.RULE_ID == "SKA010"), "LICENSE", 1, "缺少 LICENSE"))
    for rel in files:
        path = root / rel
        if path.suffix.lower() not in {".sh", ".py", ".bash", ".zsh"}:
            continue
        try:
            with path.open("rb") as stream:
                first = stream.readline(256)
            mode = path.stat(follow_symlinks=False).st_mode
        except OSError:
            continue
        if not first.startswith(b"#!") or not (mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)):
            rule = next(r for r in RULES if r.RULE_ID == "SKA008")
            details = []
            if not first.startswith(b"#!"): details.append("缺少 shebang")
            if not (mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)): details.append("无可执行位")
            findings.append(_finding(rule, rel, 1, "; ".join(details)))
    findings.sort(key=lambda f: (SEVERITIES[f["severity"]], f["file"], f["line"], f["rule_id"]))
    return {"schema": "skill-audit.report.v1", "tool_version": "0.1.0", "target": str(root), "scanned_files": files, "findings": findings,
            "summary": {level: sum(f["severity"] == level for f in findings) for level in SEVERITIES}}


def _permissions(root: Path, files: list[str]) -> dict:
    skill_path = next((root / rel for rel in files if Path(rel).name == "SKILL.md"), root / "SKILL.md")
    try:
        text = skill_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        text = ""
    declared=set()
    manifest_text=""
    for rel in files:
        if Path(rel).name.lower() in {"openai.yaml", "agents.yaml", "permissions.yaml", "permissions.yml"}:
            try: manifest_text += "\n" + (root / rel).read_text(encoding="utf-8")
            except (OSError, UnicodeError): pass
    if not re.search(r"(?im)^\s*(?:permissions|capabilities)\s*:", text + manifest_text):
        return {"declared": declared, "script_lines": []}
    permission_text=text + manifest_text
    declared_capabilities=set()
    for capability, words in (("network", ("network", "internet", "网络", "联网")), ("filesystem", ("filesystem", "file system", "文件系统", "read files", "write files")), ("shell", ("shell", "terminal", "command", "命令行", "终端"))):
        match=re.search(r"(?ims)^\s*(?:permissions|capabilities)\s*:\s*(.*?)(?=^\S|\Z)", permission_text)
        if match and any(w in match.group(1).lower() for w in words):
            declared_capabilities.add(capability)
    script_lines=[]
    for rel in files:
        if Path(rel).suffix.lower() not in {".py", ".js", ".cjs", ".mjs", ".ts", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl"}:
            continue
        try:
            script_lines.extend((n, line) for n, line in enumerate((root / rel).read_text(encoding="utf-8").splitlines(), 1))
        except (OSError, UnicodeError):
            pass
    return {"declared": declared_capabilities, "script_lines": script_lines, "has_declaration": True}
