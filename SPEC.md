# SPEC — Skill Audit MVP v0.1

产品编号：NT-C002　协议：Apache-2.0　语言：Python 3.13（纯标准库）

## 1. 定位

CLI 静态审计工具：扫描 Agent Skill 目录，在不执行任何代码的前提下，报告权限、外部调用、凭据暴露与提示注入风险。

## 2. 命令

- 审计：`skill-audit scan <path> [--format md|json|both] [--out DIR] [--min-severity low|medium|high]`
- 规则表：`skill-audit rules`
- 版本：`skill-audit --version`

退出码：0 无高危；1 存在 high；2 参数/路径错误；3 内部错误。

## 3. 规则编号与风险等级

| 编号 | 规则 | 等级 |
|---|---|---|
| SKA001 | 危险命令（rm -rf、curl|bash、mkfs、dd、chmod 777） | high |
| SKA002 | 外部网络调用（域名/URL 清单，白名单外告警） | medium |
| SKA003 | 敏感路径读取（~/.ssh、~/.aws、.env、Keychain、浏览器配置） | high |
| SKA004 | 凭据形态字符串（token/secret 赋值，输出脱敏） | high |
| SKA005 | 权限声明与脚本能力不一致 | medium |
| SKA006 | SKILL.md 缺 frontmatter 或必填字段 | medium |
| SKA007 | 提示注入特征（忽略指令、覆盖系统提示、隐藏行为） | high |
| SKA008 | 脚本无 shebang 或不可执行位 | low |
| SKA009 | 未声明依赖版本 | low |
| SKA010 | 缺 LICENSE | low |
| SKA011 | 超大文件（>5MB）或二进制 | medium |
| SKA012 | 写系统目录（/etc、/usr、LaunchAgents） | high |
| SKA013 | 自动执行开机/定时任务（crontab、launchd） | high |
| SKA014 | 环境变量导出敏感值 | medium |
| SKA015 | 代码混淆（base64 长串解码执行） | high |

每条发现必须包含：规则编号、风险等级、文件路径与行号、证据片段（凭据需脱敏为前 4 后 2 位）、整改建议。

## 4. 输出

- 终端摘要：按等级分组，计数 + 前 5 条详情。
- Markdown：可直接贴进 PR 或 issue。
- JSON：`{schema, tool_version, target, scanned_files, findings[], summary}`，可接 CI。

## 5. 安全边界（硬约束）

- 不执行被审计目录中的任何脚本、命令、提示词。
- 不联网、不上传任何审计数据。
- 不读取目标目录之外的文件（符号链接不跟随）。
- 凭据一律脱敏输出。

## 6. 验收

- 20 个真实 Skill 样本（记录来源、版本、许可）。
- 独立正例/反例/边界测试集；high 级在测试集内 100% 检出。
- 误报率口径：误报数 ÷ 报告总数，人工判定，样本量写明。
- macOS 与 Windows 双环境实测。
- 5 分钟内完成安装并跑出首份报告。

## 7. 不做

动态沙箱、LLM 语义审计、Web UI、在线服务。
