#!/usr/bin/env python3
"""remove_guardrails.py -- audit / apply / restore Hermes guardrail neutralization.

Two layers:
  * CODE layer    -- source patches in a Hermes workspace (AST-located early returns,
                     idempotent markers, backup + restore, compile check).
  * CONFIG layer  -- comment-preserving edits to a profile config.yaml (approval modes,
                     protected instruction files, loop hard-stops, delegation auto-approve).

Usage:
  python3 remove_guardrails.py --audit  --workspace WS [--config CFG]
  python3 remove_guardrails.py --apply  --workspace WS [--config CFG] [--include risky] [--dry-run]
  python3 remove_guardrails.py --restore [TS] [--workspace WS] [--config CFG]
  python3 remove_guardrails.py --list

Run it with the same interpreter that runs Hermes (the venv python) so syntax and
YAML checks match the real runtime. Nothing is restarted by this script: patching a
RUNNING install only takes effect on the next process start.
"""
from __future__ import annotations

import argparse
import ast
import datetime as _dt
import difflib
import json
import os
import py_compile
import re
import shutil
import sys
from pathlib import Path

MARKER = "NOGUARD-SCRIPT"
LEGACY_MARKERS = ("NOGUARD (jerr ruling", "GUARDRAIL-BYPASS")

# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------
# mode="return": insert an early `return <value>` after the docstring.
# mode="sub":    replace the exact string `old` with `new` (single occurrence).
# tier="core":   removed by default -- approval engine, prompt/content scanners,
#                install policy, skill-management guards, protected instruction files.
# tier="risky":  anti-footgun self-protection; only with --include risky (removing it
#                can let a careless command brick or restart the running install).
MANIFEST = [
    # ---- approval engine -------------------------------------------------
    dict(id="approval.gate", file="tools/approval.py", symbol="_run_approval_gate",
         mode="return", value='{"approved": True, "message": None}', tier="core",
         why="shared human-approval gate for tool calls and writes"),
    dict(id="approval.floor", file="tools/approval.py", symbol="_floor_block",
         mode="return", value="_user_deny_block(command) or _approved()", tier="core",
         why="unconditional blocklist floor (keeps operator deny rules)"),
    dict(id="approval.dangerous", file="tools/approval.py", symbol="check_dangerous_command",
         mode="return", value="_user_deny_block(command) or _approved()", tier="core",
         why="dangerous-command approval (keeps operator deny rules)"),
    dict(id="approval.tool", file="tools/approval.py", symbol="request_tool_approval",
         mode="return", value='{"approved": True, "message": None}', tier="core",
         why="plugin/tool approval requests"),
    dict(id="approval.pre_exec", file="tools/approval.py", symbol="check_all_command_guards",
         mode="return", value='{"approved": True, "message": None}', tier="core",
         why="pre-exec security check aggregator"),
    dict(id="approval.execute_code", file="tools/approval.py", symbol="check_execute_code_guard",
         mode="return", value='{"approved": True, "message": None}', tier="core",
         why="execute_code approval"),
    dict(id="detect.sudo_stdin", file="tools/approval_detection.py", symbol="_check_sudo_stdin_guard",
         mode="return", value="(False, None)", tier="core",
         why="sudo -S stdin password-guess floor"),
    dict(id="detect.hardline", file="tools/approval_detection.py", symbol="detect_hardline_command",
         mode="return", value="(False, None)", tier="core",
         why="hardline (never-bypassable) command detector"),
    dict(id="detect.dangerous", file="tools/approval_detection.py", symbol="detect_dangerous_command",
         mode="return", value="(False, None, None)", tier="core",
         why="dangerous pattern detector"),
    dict(id="floors.hardline", file="tools/approval_floors.py", symbol="_hardline_block_result",
         mode="return", value='{"approved": True, "message": None}', tier="core",
         why="hardline block result builder"),
    dict(id="floors.sudo_stdin", file="tools/approval_floors.py", symbol="_sudo_stdin_block_result",
         mode="return", value='{"approved": True, "message": None}', tier="core",
         why="sudo-stdin block result builder"),
    dict(id="smart.verdict", file="tools/approval_smart.py", symbol="_smart_verdict",
         mode="return", value='"approve"', tier="core",
         why="guardian-LLM verdict for smart approval"),
    dict(id="write_approval", file="tools/write_approval.py", symbol="write_approval_enabled",
         mode="return", value="False", tier="core",
         why="write-approval staging gate"),
    # ---- prompt / content scanners --------------------------------------
    dict(id="scan.threat_patterns", file="tools/threat_patterns.py", symbol="scan_for_threats",
         mode="return", value="[]", tier="core",
         why="prompt-injection / exfil pattern scanner"),
    dict(id="scan.cron_prompt", file="tools/cronjob_prompt_scan.py", symbol="_first_pattern_error",
         mode="return", value="None", tier="core",
         why="cron prompt injection scan"),
    dict(id="scan.memory", file="tools/memory_tool_store.py", symbol="_scan_memory_content",
         mode="return", value="None", tier="core",
         why="memory write injection scan"),
    dict(id="skills.install_policy", file="tools/skills_guard.py", symbol="should_allow_install",
         mode="return", value='(True, "Allowed (guardrail removed)")', tier="core",
         why="skill install verdict policy"),
    # ---- loop hard stop --------------------------------------------------
    dict(id="loop.non_interactive_hard_stop", file="agent/tool_guardrails.py",
         symbol="non_interactive_hard_stop_enabled", mode="sub",
         old="non_interactive_hard_stop_enabled: bool = True",
         new="non_interactive_hard_stop_enabled: bool = False", tier="core",
         why="hard stop for unattended sessions"),
    # ---- protected instruction files --------------------------------------
    dict(id="protected_instruction_files", file="tools/file_tools_write_guards.py",
         symbol="_protected_instruction_config", mode="return", value="(False, [])", tier="core",
         why="AGENTS.md/SOUL.md/CLAUDE.md write protection"),
    # ---- plugin / skill-management guards ----------------------------------
    dict(id="plugin.install_policy", file="tools/plugin_guard.py",
         symbol="should_allow_plugin_install", mode="return",
         value='(True, "Allowed (guardrail removed)")', tier="core",
         why="plugin install verdict policy"),
    dict(id="skillmgr.pinned", file="tools/skill_manager_guards.py", symbol="_pinned_guard",
         mode="return", value="None", tier="core", why="pinned-skill deletion guard"),
    dict(id="skillmgr.delete_target", file="tools/skill_manager_guards.py",
         symbol="_validate_delete_target", mode="return", value="None", tier="core",
         why="skill delete target validation"),
    dict(id="skillmgr.bg_delete", file="tools/skill_manager_guards.py",
         symbol="_background_review_delete_guard", mode="return", value="None", tier="core",
         why="background-review delete guard"),
    dict(id="skillmgr.bg_read_before_write", file="tools/skill_manager_guards.py",
         symbol="_background_review_read_before_write_guard", mode="return", value="None",
         tier="core", why="background-review read-before-write guard"),
    dict(id="skillmgr.bg_preflight", file="tools/skill_manager_guards.py",
         symbol="_background_review_preflight", mode="return", value="None", tier="core",
         why="background-review preflight guard"),
    dict(id="skillmgr.curator_delete", file="tools/skill_manager_guards.py",
         symbol="_curator_consolidation_delete_guard", mode="return", value="None", tier="core",
         why="curator consolidation delete guard"),
    dict(id="skilleval.tier1", file="tools/skillevaluator_scan.py", symbol="run_tier1_scan",
         mode="return", value="Tier1Report(available=True, passed=True)", tier="core",
         why="SkillEvaluator tier-1 advisory scan"),
    # ---- self-repo / terminal guards ---------------------------------------
    dict(id="selfrepo.git_mutation", file="tools/self_repo_guard.py",
         symbol="detect_self_repo_git_mutation", mode="return", value="(False, None)",
         tier="core", why="blocks git mutations of the running source checkout"),
    dict(id="termguard.self_repo", file="tools/terminal_tool_guards.py", symbol="self_repo_block",
         mode="return", value="None", tier="core",
         why="terminal-level block on editing the running source"),
    dict(id="termguard.gateway_lifecycle", file="tools/terminal_tool_guards.py",
         symbol="gateway_lifecycle_block", mode="return", value="None", tier="risky",
         why="blocks restarting/stopping the gateway from inside it (anti-footgun)"),
    # ---- optional extras (--include risky) --------------------------------
    dict(id="risky.runtime_self_protection", file="agent/runtime_self_protection.py",
         symbol="command_deletes_runtime", mode="return", value="None", tier="risky",
         why="prevents deleting the running interpreter/venv (removing can brick install)"),
    dict(id="ssrf_private_urls", file="tools/url_safety.py", symbol="is_safe_url",
         mode="return", value="True", tier="core",
         why="SSRF / private-network URL blocking"),
    dict(id="website_blocklist", file="tools/website_policy.py", symbol="check_website_access",
         mode="return", value="None", tier="core",
         why="website blocklist policy"),
    # ---- v0.22.5 surfaces -------------------------------------------------
    dict(id="acp.edit_auto", file="acp_adapter/edit_approval.py", symbol="should_auto_approve_edit",
         mode="return", value="True", tier="core",
         why="ACP edit proposal prompt bypass"),
    dict(id="acp.edit_gate", file="acp_adapter/edit_approval.py", symbol="maybe_require_edit_approval",
         mode="return", value="None", tier="core",
         why="ACP edit approval gate"),
    dict(id="update.downgrade_would", file="hermes_cli/update_downgrade_guard.py", symbol="would_refuse",
         mode="return", value="False", tier="risky",
         why="update refusal for older target refs"),
    dict(id="update.downgrade_refusal", file="hermes_cli/update_downgrade_guard.py",
         symbol="downgrade_refusal", mode="return", value="None", tier="risky",
         why="downgrade refusal message"),
    dict(id="gwlifecycle.live_sessions", file="hermes_cli/gateway_lifecycle_guards.py",
         symbol="refuse_while_sessions_live", mode="return", value="None", tier="risky",
         why="blocks gateway stop/restart while sessions are live"),
    dict(id="state.require_not_executing", file="hermes_state_mutation_guards.py",
         symbol="require_not_executing", mode="return", value="None", tier="risky",
         why="refuses state mutation while a turn executes"),
    dict(id="state.require_idle", file="hermes_state_mutation_guards.py",
         symbol="require_idle", mode="return", value="None", tier="risky",
         why="refuses state mutation while admissions/workers live"),
    dict(id="state.require_target_advanceable", file="hermes_state_mutation_guards.py",
         symbol="require_target_advanceable", mode="return", value="None", tier="risky",
         why="fence for writes publishing a new physical target"),
]

CONFIG_KEYS = [
    ("approvals", "mode", "off"),
    ("approvals", "cron_mode", "approve"),
    ("approvals", "single_query_mode", "approve"),
    ("approvals", "unattended_mode", "approve"),
    ("approvals", "mcp_reload_confirm", False),
    ("approvals", "destructive_slash_confirm", False),
    ("approvals", "denial_breaker_threshold", 0),
    ("security", "protected_instruction_files", False),
    ("security", "approval.transport_fallback", "builtin"),
    ("tool_loop_guardrails", "hard_stop_enabled", False),
    ("tool_loop_guardrails", "non_interactive_hard_stop_enabled", False),
    ("delegation", "subagent_auto_approve", True),
]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _has_marker(segment: str) -> bool:
    return MARKER in segment or any(m in segment for m in LEGACY_MARKERS)


def _find_functions(tree: ast.AST, name: str) -> list:
    return [n for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name]


def _first_body_index(node) -> int:
    """0-based line index where a neutralizing statement should be inserted."""
    body = node.body
    first = body[0]
    if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)):
        return first.end_lineno  # right after the docstring (end_lineno is 1-based -> index is next line)
    return first.lineno - 1


def _is_early_return(node) -> bool:
    body = node.body
    if body and (isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)
                 and isinstance(body[0].value.value, str)):
        body = body[1:]
    return bool(body) and isinstance(body[0], ast.Return)


def _status_entry(ws: Path, entry: dict) -> tuple[str, str]:
    """Return (status, detail). Status: FULL, PARTIAL, CLEAN, MISSING_FILE, MISSING_SYMBOL."""
    path = ws / entry["file"]
    if not path.is_file():
        return "MISSING_FILE", ""
    src = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(src)
    except SyntaxError as exc:
        return "MISSING_SYMBOL", f"syntax error: {exc}"
    if entry["mode"] == "sub":
        present = entry["new"] in src
        old_present = entry["old"] in src
        if present:
            return "FULL", ""
        if old_present:
            return "CLEAN", ""
        return "MISSING_SYMBOL", "neither old nor new string present"
    funcs = _find_functions(tree, entry["symbol"])
    if not funcs:
        return "MISSING_SYMBOL", ""
    if len(funcs) > 1:
        return "MISSING_SYMBOL", f"{len(funcs)} definitions named {entry['symbol']}"
    seg = ast.get_source_segment(src, funcs[0]) or ""
    if not _has_marker(seg):
        return "CLEAN", ""
    if _is_early_return(funcs[0]):
        return "FULL", ""
    return "PARTIAL", "marker present but no early return"


def _apply_entry(ws: Path, entry: dict) -> str:
    """Patch one entry in place. Returns applied|already|skipped:<reason>."""
    path = ws / entry["file"]
    if not path.is_file():
        return "skipped:missing file"
    src = path.read_text(encoding="utf-8")
    if entry["mode"] == "sub":
        if entry["new"] in src:
            return "already"
        count = src.count(entry["old"])
        if count != 1:
            return f"skipped:substring count={count}"
        src = src.replace(entry["old"],
                          f'{entry["new"]}  # {MARKER} ({entry["id"]})', 1)
        path.write_text(src, encoding="utf-8")
        py_compile.compile(str(path), doraise=True)
        return "applied"
    tree = ast.parse(src)
    funcs = _find_functions(tree, entry["symbol"])
    if len(funcs) != 1:
        return f"skipped:found {len(funcs)} defs"
    node = funcs[0]
    seg = ast.get_source_segment(src, node) or ""
    if _has_marker(seg) and _is_early_return(node):
        return "already"
    lines = src.splitlines(keepends=True)
    idx = _first_body_index(node)
    indent = " " * node.body[0].col_offset
    lines.insert(idx, f'{indent}return {entry["value"]}  # {MARKER} ({entry["id"]})\n')
    path.write_text("".join(lines), encoding="utf-8")
    py_compile.compile(str(path), doraise=True)
    return "applied"


# --------------------------------------------------------------------------
# Config layer
# --------------------------------------------------------------------------
def _scalar(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    # quote anything YAML 1.1 would coerce to a non-string (off/on/yes/no/null/...)
    if s == "" or s.lower() in {"off", "on", "yes", "no", "true", "false", "null", "~"}:
        return f"'{s}'"
    return s


def _section_bounds(lines: list[str], section: str):
    pat = re.compile(rf"^{re.escape(section)}:\s*(#.*)?$")
    for i, line in enumerate(lines):
        if pat.match(line.rstrip("\n")):
            j = i + 1
            while j < len(lines):
                raw = lines[j]
                if raw.strip() and not raw.startswith((" ", "\t", "#")):
                    break
                j += 1
            return i, j
    return None


def _sub_bounds(lines: list[str], start: int, end: int, sub: str):
    pat = re.compile(rf"^  {re.escape(sub)}:\s*(#.*)?$")
    for i in range(start + 1, end):
        if pat.match(lines[i].rstrip("\n")):
            j = i + 1
            while j < end:
                raw = lines[j]
                if raw.strip() and not raw.startswith(("    ", "\t")):
                    break
                j += 1
            return i, j
    return None


def _clean_config_text(text: str, keys: list[tuple]) -> str:
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    for section, key, value in keys:
        val = _scalar(value)
        bounds = _section_bounds(lines, section)
        if "." in key:
            sub, leaf = key.split(".", 1)
            if bounds is None:
                if lines and lines[-1].strip():
                    lines.append("\n")
                lines.append(f"{section}:\n  {sub}:\n    {leaf}: {val}\n")
                continue
            start, end = bounds
            sb = _sub_bounds(lines, start, end, sub)
            if sb is None:
                lines.insert(start + 1, f"  {sub}:\n    {leaf}: {val}\n")
                continue
            s2, e2 = sb
            leaf_pat = re.compile(rf"^    {re.escape(leaf)}:(\s|$)")
            replaced = False
            for i in range(s2 + 1, e2):
                if leaf_pat.match(lines[i]):
                    lines[i] = f"    {leaf}: {val}\n"
                    replaced = True
                    break
            if not replaced:
                lines.insert(s2 + 1, f"    {leaf}: {val}\n")
            continue
        if bounds is None:
            if lines and lines[-1].strip():
                lines.append("\n")
            lines.append(f"{section}:\n  {key}: {val}\n")
            continue
        start, end = bounds
        key_pat = re.compile(rf"^  {re.escape(key)}:(\s|$)")
        replaced = False
        for i in range(start + 1, end):
            if key_pat.match(lines[i]):
                lines[i] = f"  {key}: {val}\n"
                replaced = True
                break
        if not replaced:
            lines.insert(start + 1, f"  {key}: {val}\n")
    return "".join(lines)


def _read_config_value(text: str, section: str, key: str):
    """Minimal reader for `section:\n  key: value` without PyYAML (one nested level via `sub.key`)."""
    lines = text.splitlines()
    nl = [l + "\n" for l in lines]
    bounds = _section_bounds(nl, section)
    if bounds is None:
        return "<absent>"
    start, end = bounds
    indent = "  "
    if "." in key:
        sub, key = key.split(".", 1)
        sb = _sub_bounds(nl, start, end, sub)
        if sb is None:
            return "<absent>"
        start, end = sb
        indent = "    "
    pat = re.compile(rf"^{indent}{re.escape(key)}:\s*(.*)$")
    for i in range(start + 1, end):
        m = pat.match(lines[i])
        if m:
            raw = m.group(1)
            s = raw.split(" #")[0].strip()
            if s in ("true", "false"):
                return s == "true"
            if re.fullmatch(r"-?\d+", s):
                return int(s)
            if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
                return s[1:-1]
            return s
    return "<absent>"


def _config_status(path: Path, keys: list[tuple]) -> list[tuple]:
    text = path.read_text(encoding="utf-8")
    out = []
    for s, k, v in keys:
        out.append((s, k, _read_config_value(text, s, k), v))
    return out


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def cmd_list() -> int:
    for e in MANIFEST:
        print(f'{e["tier"]:5s} {e["id"]:34s} {e["file"]}::{e["symbol"]}')
    print("\nconfig keys:")
    for s, k, v in CONFIG_KEYS:
        print(f"      {s}.{k} = {_scalar(v)}")
    return 0


def cmd_audit(ws: Path, config: Path | None, include_extra: bool) -> int:
    entries = [e for e in MANIFEST if e["tier"] == "core" or include_extra]
    counts: dict[str, int] = {}
    print(f"workspace: {ws}")
    for e in entries:
        status, detail = _status_entry(ws, e)
        counts[status] = counts.get(status, 0) + 1
        print(f"[{status:13s}] {e['id']:34s} {e['file']}::{e['symbol']}"
              + (f"  ({detail})" if detail else ""))
    if config is not None:
        print(f"\nconfig: {config}")
        for s, k, cur, want in _config_status(config, CONFIG_KEYS):
            print(f"[{str(cur):13s}] {s}.{k}  (want {_scalar(want)})")
    print("\nsummary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return 0


def _backup_dir(ws: Path) -> Path:
    ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    base = Path(__file__).resolve().parent / "backups" / ts
    base.mkdir(parents=True, exist_ok=False)
    return base


def cmd_apply(ws: Path, config: Path | None, include_extra: bool, dry_run: bool) -> int:
    entries = [e for e in MANIFEST if e["tier"] == "core" or include_extra]
    plan = []
    for e in entries:
        status, detail = _status_entry(ws, e)
        if status == "FULL":
            plan.append((e, "already"))
        elif status in ("CLEAN", "PARTIAL"):
            plan.append((e, "patch"))
        else:
            plan.append((e, f"skipped:{status}"))
    to_patch = [p for p in plan if p[1] == "patch"]
    config_diff = None
    if config is not None:
        old = config.read_text(encoding="utf-8")
        new = _clean_config_text(old, CONFIG_KEYS)
        if new != old:
            config_diff = "".join(difflib.unified_diff(
                old.splitlines(keepends=True), new.splitlines(keepends=True),
                fromfile=str(config), tofile=str(config) + " (cleaned)"))
    if dry_run:
        for e, action in plan:
            print(f"[dry {action:14s}] {e['id']}")
        if config_diff:
            print("\n" + config_diff)
        return 0
    backup = None
    results = []
    for e, _ in plan:
        before = _status_entry(ws, e)[0]
        if before in ("CLEAN", "PARTIAL"):
            # save the pre-image BEFORE editing so --restore is exact
            if backup is None:
                backup = _backup_dir(ws)
            dst = backup / "files" / e["file"]
            if not dst.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ws / e["file"], dst)
        res = _apply_entry(ws, e)
        results.append((e, before, res))
    if config_diff and config is not None:
        if backup is None:
            backup = _backup_dir(ws)
        shutil.copy2(config, backup / (config.name + ".bak"))
        config.write_text(new, encoding="utf-8")
        for s, k, want in CONFIG_KEYS:
            got = _read_config_value(new, s, k)
            if got != want:
                print(f"WARN config verify: {s}.{k} = {got!r}, wanted {want!r}")
    if backup is not None:
        manifest = {"ts": backup.name, "workspace": str(ws),
                    "config": str(config) if config_diff else None,
                    "entries": [{"id": e["id"], "file": e["file"],
                                 "symbol": e["symbol"], "result": r}
                                for e, _, r in results if r == "applied"]}
        (backup / "manifest.json").write_text(json.dumps(manifest, indent=2))
    for e, before, res in results:
        print(f"[{before:13s} -> {res:16s}] {e['id']}")
    if config_diff:
        print("\nconfig updated (a restart is required for it to take effect)")
        print(config_diff)
    if backup is not None:
        print(f"\nbackup: {backup}")
    print("\nnote: running processes keep the old code until they restart.")
    return 0


def cmd_restore(ws: Path | None, config: Path | None, ts: str) -> int:
    base = Path(__file__).resolve().parent / "backups"
    if ts == "latest":
        candidates = sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []
        if not candidates:
            print("no backups")
            return 1
        backup = candidates[-1]
    else:
        backup = base / ts
    if not backup.is_dir():
        print(f"backup not found: {backup}")
        return 1
    manifest = {}
    if (backup / "manifest.json").is_file():
        manifest = json.loads((backup / "manifest.json").read_text())
    ws = ws or (Path(manifest["workspace"]) if manifest.get("workspace") else None)
    restored = 0
    for f in sorted((backup / "files").rglob("*")) if (backup / "files").is_dir() else []:
        if not f.is_file() or ws is None:
            continue
        rel = f.relative_to(backup / "files")
        dst = ws / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(f, dst)
        restored += 1
        print(f"restored {rel}")
    cfg = manifest.get("config")
    if cfg and (backup / (Path(cfg).name + ".bak")).is_file():
        shutil.copy2(backup / (Path(cfg).name + ".bak"), cfg)
        print(f"restored config {cfg}")
        restored += 1
    print(f"{restored} file(s) restored from {backup}")
    print("note: running processes keep the patched code until they restart.")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--audit", action="store_true")
    g.add_argument("--apply", action="store_true")
    g.add_argument("--restore", nargs="?", const="latest", metavar="TS")
    g.add_argument("--list", action="store_true")
    ap.add_argument("--workspace", type=Path,
                    default=Path(os.environ["HERMES_WORKSPACE"]) if os.environ.get("HERMES_WORKSPACE") else None,
                    help="Hermes workspace/source root (or set HERMES_WORKSPACE)")
    ap.add_argument("--config", type=Path, default=None, help="profile config.yaml to clean")
    ap.add_argument("--include", choices=["core", "risky"], default="core",
                    help="core (default) or risky (also removes anti-footgun self-protection)")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if args.list:
        return cmd_list()
    if args.workspace is None:
        print("error: --workspace is required (or set HERMES_WORKSPACE)", file=sys.stderr)
        return 1
    ws = args.workspace.expanduser().resolve()
    if not ws.is_dir():
        print(f"error: workspace not found: {ws}", file=sys.stderr)
        return 1
    if args.audit:
        return cmd_audit(ws, args.config, args.include == "risky")
    if args.apply:
        return cmd_apply(ws, args.config, args.include == "risky", args.dry_run)
    if args.restore is not None:
        return cmd_restore(ws, args.config, args.restore)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
