# Skill Audit

**Static security checks for AI agent Skills.** Skill Audit reads files only: it does not execute Skill content, make network requests, or upload reports. It uses the Python standard library and requires Python 3.13.

## Install in under 5 minutes

1. Install Python 3.13 if it is not already available.
2. Download and unzip `skill-audit-0.1.0.zip` into a working directory. No package installation or third-party runtime dependencies are required.
3. From the extracted directory, verify the CLI:

```sh
python3 -m skill_audit --version
```

## Usage

Run commands from the extracted project directory:

```sh
# Scan one Skill and print Markdown
python3 -m skill_audit scan ./path/to/skill

# Scan a directory containing Skills and print JSON
python3 -m skill_audit scan ./skills --format json

# Write Markdown or JSON to a report directory
python3 -m skill_audit scan ./path/to/skill --format md --out reports/
python3 -m skill_audit scan ./path/to/skill --format json --out reports/

# Write both formats (requires --out)
python3 -m skill_audit scan ./path/to/skill --format both --out reports/

# Show the rule list or version
python3 -m skill_audit rules
python3 -m skill_audit --version
```

`--min-severity low|medium|high` filters the report. Markdown is intended for human review; JSON uses schema `skill-audit.report.v1`. With `--format both`, the output directory contains `report.md` and `report.json`. A scan with no high-severity findings exits with code `0`, even when medium or low findings are present.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Scan completed with no high-severity findings |
| 1 | Scan completed and found one or more high-severity findings |
| 2 | Invalid arguments, target path, or output path |
| 3 | Unexpected internal error |

## Rules

| Rule | Check | Severity |
|---|---|---|
| SKA001 | Dangerous commands such as `rm -rf`, `curl \| sh`, `mkfs`, `dd`, and `chmod 777` | High |
| SKA002 | External network URLs or calls in executable code and consumed network configuration | Medium |
| SKA003 | Reads of sensitive paths such as `~/.ssh`, `~/.aws`, `.env`, Keychain, and browser profiles | High |
| SKA004 | Credential-shaped values such as token, secret, or password assignments; evidence is redacted | High |
| SKA005 | Declared permissions do not match script capabilities | Medium |
| SKA006 | Missing `SKILL.md` frontmatter or required fields | Medium |
| SKA007 | Prompt injection patterns such as requests to ignore prior instructions or replace system prompts | High |
| SKA008 | Scripts missing a shebang or executable bit | Low |
| SKA009 | Dependencies without a declared version | Low |
| SKA010 | Missing LICENSE file | Low |
| SKA011 | Files larger than 5 MiB or binary files | Medium |
| SKA012 | Writes to system paths such as `/etc`, `/usr`, or LaunchAgents | High |
| SKA013 | Automatic startup or scheduled execution such as crontab or launchd | High |
| SKA014 | Sensitive values exported through environment variables | Medium |
| SKA015 | Obfuscated payloads decoded and executed with base64 plus `exec`/`eval` | High |

## Limitations

This is a static scanner, not proof of safety. A clean report cannot rule out runtime behavior, logic flaws, indirect execution, or malicious content fetched later. Findings can be false positives or miss patterns the rules do not recognize. Review the evidence and use least privilege and an appropriate sandbox before running an unfamiliar Skill.

## Tests

Run the standard-library test suite from the repository root:

```sh
python3 -m unittest discover
```

## License

Apache-2.0. See [LICENSE](LICENSE).

---

# 中文说明

Skill Audit 是 AI Agent Skill 的静态安全检查工具。它只读取文件，不执行 Skill 内容，不联网，也不上传报告。仅依赖 Python 3.13 标准库。

## 5 分钟内安装

1. 准备 Python 3.13。
2. 下载并解压 `skill-audit-0.1.0.zip`。
3. 在解压目录运行 `python3 -m skill_audit --version`。无需安装第三方运行依赖。

## 用法

```sh
python3 -m skill_audit scan ./path/to/skill
python3 -m skill_audit scan ./skills --format json
python3 -m skill_audit scan ./path/to/skill --format both --out reports/
python3 -m skill_audit rules
```

支持 `md`、`json`、`both` 报告格式；`both` 必须配合 `--out DIR`，生成 `report.md` 和 `report.json`。`--min-severity low|medium|high` 可筛选风险等级。

退出码：`0` 扫描完成且无 high；`1` 存在 high；`2` 参数或路径错误；`3` 内部错误。规则编号、描述和风险等级见上方 SKA001–SKA015 表。

## 限制

静态扫描通过不代表安全。工具无法证明运行时行为安全，也不能覆盖逻辑漏洞、间接执行或运行时下载的恶意内容。结果可能存在误报或漏报；运行陌生 Skill 前仍应检查证据，并使用最小权限和适当隔离环境。

## 测试

在仓库根目录运行：

```sh
python3 -m unittest discover
```

许可证：Apache-2.0，见 [LICENSE](LICENSE)。
