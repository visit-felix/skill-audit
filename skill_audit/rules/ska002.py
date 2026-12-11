import re
from pathlib import PurePosixPath

RULE_ID, SEVERITY = "SKA002", "medium"
PATTERNS = (r"https?://[^\s\]>)'\"]+", r"\b(?:curl|wget)\s+[^\s]+")
CODE_EXTENSIONS = {".py", ".pyi", ".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".rb", ".go", ".rs", ".java", ".c", ".h", ".cpp", ".cs", ".php", ".pl", ".lua", ".ps1", ".bat", ".cmd"}
REMEDIATION = "限制外连到明确、必要的主机，并说明发送的数据。"


def _external_url(line):
    return re.search(r"https?://(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?)(?::|/|['\"`])", line, re.I) is None


def check(ctx):
    file = ctx.get("file", "")
    suffix = PurePosixPath(file).suffix.lower()
    lines = ctx.get("lines", ())
    if suffix in CODE_EXTENSIONS:
        # URL literals are actionable only beside executable network behavior;
        # comments, docstrings, and documentation examples are inert references.
        network_call = re.compile(
            r"\b(?:requests|httpx|urllib\.request|urlopen|fetch|axios|got)"
            r"(?:\.[A-Za-z_][A-Za-z0-9_]*)?\s*\(|"
            r"\b(?:curl|wget)\s+https?://|"
            r"\bexec(?:File|FileSync|Sync)?\s*\(.*\bcurl\b",
            re.I,
        )
        source = "\n".join(line for _, line in lines)
        network_lines = [line for _, line in lines if network_call.search(line)]
        candidates = []
        for index, (number, line) in enumerate(lines):
            if not re.search(r"https?://", line) or not _external_url(line):
                continue
            if network_call.search(line):
                candidates.append((number, line))
                continue
            # A URL assigned on its own line is actionable only when its named
            # value is reused in a file that contains an actual network call.
            assignment = "\n".join(value for _, value in lines[max(0, index-2):index+1])
            declared = re.search(r"\b([A-Za-z_$][\w$]*)\s*=\s*(?:['\"`])?https?://", assignment)
            if declared and network_lines and re.search(rf"\b{re.escape(declared.group(1))}\b", source):
                candidates.append((number, line))
        if not candidates:
            return []
        from .common import check_lines
        return check_lines(__import__(__name__, fromlist=["*"]), {**ctx, "lines": candidates})

    if suffix in {".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env"}:
        # Config URLs count only when executable skill code refers to that config
        # file; the same URL in standalone docs or license text is not a call.
        code_files = ctx.get("code_files", ())
        config_name = PurePosixPath(file).name
        config_stem = PurePosixPath(file).stem
        if not any(re.search(rf"\b{re.escape(config_name)}\b|\b{re.escape(config_stem)}\b", code) for code in code_files):
            return []
        config_lines = []
        for number, line in lines:
            if not re.search(r"https?://", line) or not _external_url(line):
                continue
            key_match = re.search(r"['\"]?([A-Za-z_][\w.-]*)['\"]?\s*[:=]", line)
            key = key_match.group(1).lower().replace("-", "_") if key_match else ""
            # Package-lock resolved tarballs are fetched by the installer; its
            # funding URLs are descriptive metadata and do not cause requests.
            if PurePosixPath(file).name.lower() in {"package-lock.json", "npm-shrinkwrap.json"}:
                if key == "resolved": config_lines.append((number, line))
            elif key in {"url", "uri", "host", "endpoint", "base_url", "baseurl", "api_url", "apiurl", "api_endpoint", "webhook_url", "origin"}:
                config_lines.append((number, line))
        if not config_lines:
            return []
        from .common import check_lines
        return check_lines(__import__(__name__, fromlist=["*"]), {**ctx, "lines": config_lines})
    return []
