# v0.1.0

首个公开候选版本：Agent Skill 静态风险扫描器。

## 内容

- 15 条规则（SKILL.md 静态分析）
- 输出 Markdown / JSON 报告，退出码 0/1/2
- 发布包 `skill-audit-0.1.0.zip`（26 文件）
- 许可证 Apache-2.0

## 证据

- 20 个真实样本：误报率 6.23%，精确率 93.77%，正常样本误触发 36.84%
- 5 个危险样本全部检出，正常样本无 high
- Windows 环境未执行（当时无 Windows 主机），本版本标记为未验证

## 校验

```
SHA256  d068ecdc306523ca184cfcf2b8451ae4e6034fb1534522229e53c80cb41b4807
```

## 用法

```bash
unzip skill-audit-0.1.0.zip && cd skill-audit-0.1.0
python3 -m skill_audit.cli scan <skill-dir> --format md
```

## 已知限制

- 仅静态分析，不执行被扫描技能
- Windows 未验证
- 规则集偏保守，可能对合法高风险写法误报
