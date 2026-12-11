# Changelog

## [0.1.0] - 2026-12-11

### Shipped
- Standard-library CLI for scanning Skill directories, listing rules, and reporting version; exit codes 0/1/2/3.
- All 15 SKA001–SKA015 checks, including executable-context network URL analysis, permission comparison, sensitive path and credential checks, prompt injection, persistence, and obfuscation patterns.
- Terminal, Markdown, and `skill-audit.report.v1` JSON reports with severity filtering and redacted credential evidence.
- Read-only, no-network scanning that does not follow symlinks; English-first and Chinese README, Apache-2.0 license, and runtime-only release candidate ZIP.
- Unit fixtures for normal and dangerous samples, plus macOS CLI verification evidence. Windows verification was not executed because no Windows host was available.
- D2 evidence from 20 unique installed Skill directories and a three-case dangerous-sample detection set.

## [Unreleased]

### Added
- 项目初始化：SPEC、Apache-2.0 LICENSE、README（中英）。
- D1：CLI（scan/rules/--version）、scanner、10 条规则（SKA001/002/003/004/006/007/008/010/012/015）、终端摘要、退出码 0/1/2/3。
- D1：tests/ 5 个最小样本（3 恶意 2 正常）+ 7 项单元测试。
- D1：误报压制（占位凭据、env/flags 引用、op:// 引用、op run 文档、DevTools Protocol 文本）。

### Fixed
- scanner 误拒祖先路径含符号链接的目标（macOS `/var`→`/private/var`）；现在只拒绝目标本身为符号链接。
- 复核记录见 `REVIEW-D1.md`：104 个真实 Skill 扫描 0 崩溃、18 条 high 全部人工判为误报。
