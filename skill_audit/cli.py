"""Command line interface for Skill Audit."""
import argparse
import json
import sys
from pathlib import Path
from . import __version__
from .report import terminal, markdown
from .scanner import scan, SEVERITIES
from .rules import RULES

def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skill_audit", description="静态审计 Agent Skill（只读，不执行内容）")
    p.add_argument("--version", action="version", version=f"skill-audit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("rules", help="列出审计规则")
    s = sub.add_parser("scan", help="审计 Skill 目录")
    s.add_argument("path")
    s.add_argument("--format", choices=("md", "json", "both"), default="md")
    s.add_argument("--out", metavar="DIR")
    s.add_argument("--min-severity", choices=("low", "medium", "high"), default="low")
    return p

def main(argv=None) -> int:
    try:
        args = parser().parse_args(argv)
        if args.command == "rules":
            for rule in RULES:
                print(f"{rule.RULE_ID} [{rule.SEVERITY}] {rule.REMEDIATION}")
            return 0
        if args.format == "both" and not args.out:
            print("参数错误：--format both 必须指定 --out DIR", file=sys.stderr)
            return 2
        try:
            result = scan(args.path)
        except ValueError as exc:
            print(f"路径错误：{exc}", file=sys.stderr)
            return 2
        min_rank = SEVERITIES[args.min_severity]
        result["findings"] = [f for f in result["findings"] if SEVERITIES[f["severity"]] <= min_rank]
        result["summary"] = {level: sum(f["severity"] == level for f in result["findings"]) for level in SEVERITIES}
        md = markdown(result)
        js = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.format == "both":
            out = Path(args.out)
            if out.exists() and not out.is_dir():
                print("路径错误：--out 必须是目录", file=sys.stderr)
                return 2
            out.mkdir(parents=True, exist_ok=True)
            (out / "report.md").write_text(md, encoding="utf-8")
            (out / "report.json").write_text(js, encoding="utf-8")
            print(f"报告已写入：{out / 'report.md'}\n{out / 'report.json'}")
        elif args.out:
            out = Path(args.out)
            if out.exists() and not out.is_dir():
                print("路径错误：--out 必须是目录", file=sys.stderr)
                return 2
            out.mkdir(parents=True, exist_ok=True)
            name = "report.md" if args.format == "md" else "report.json"
            (out / name).write_text(md if args.format == "md" else js, encoding="utf-8")
            print(f"报告已写入：{out / name}")
        else:
            print(md if args.format == "md" else js, end="")
        return 1 if result["summary"]["high"] else 0
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception as exc:
        print(f"内部错误：{exc}", file=sys.stderr)
        return 3
