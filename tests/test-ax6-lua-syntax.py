#!/usr/bin/env python3
"""Gate 1 (Hotfix P0-3): Strict Lua syntax gate across all shipped AX6 Lua files.
Uses luac5.1/luac/luajit when available (mandatory on Linux CI) AND runs a
deterministic lexical string/bracket validator on every platform so unescaped
quote syntax errors (e.g. openclash.lua:5297) can never pass lint again.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
LUA_DIRS = (
    ROOT / "AX6-IPQ/openclash-v2/delta",
    ROOT / "AX6-IPQ/files",
)


def _find_luac():
    for name in ("luac5.1", "luac5.3", "luac5.4", "luac"):
        p = shutil.which(name)
        if p:
            return [p, "-p"]
    p = shutil.which("luajit")
    if p:
        return [p, "-bl"]
    return None


def _lex_check_lua(path: Path) -> None:
    """Strict Lua 5.1 lexical scanner checking strings, escapes, long brackets, and comments."""
    src = path.read_text(encoding="utf-8")
    n = len(src)
    i = 0
    line = 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        # Comments: --[[...]] or --...
        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            i += 2
            if i < n and src[i] == "[":
                eq = 0
                j = i + 1
                while j < n and src[j] == "=":
                    eq += 1
                    j += 1
                if j < n and src[j] == "[":
                    close = "]" + ("=" * eq) + "]"
                    end = src.find(close, j + 1)
                    if end == -1:
                        raise SyntaxError(f"{path}:{line}: unterminated long comment")
                    line += src[j + 1:end].count("\n")
                    i = end + len(close)
                    continue
            nl = src.find("\n", i)
            i = n if nl == -1 else nl
            continue
        # Long bracket string: [[...]] or [=[...]=]
        if ch == "[":
            eq = 0
            j = i + 1
            while j < n and src[j] == "=":
                eq += 1
                j += 1
            if j < n and src[j] == "[":
                close = "]" + ("=" * eq) + "]"
                end = src.find(close, j + 1)
                if end == -1:
                    raise SyntaxError(f"{path}:{line}: unterminated long string")
                line += src[j + 1:end].count("\n")
                i = end + len(close)
                continue
            i += 1
            continue
        # Short quoted string: '...' or "..."
        if ch in ('"', "'"):
            quote = ch
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = src[i]
                if c == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                if c == "\n":
                    raise SyntaxError(f"{path}:{start_line}: unterminated string literal")
                if c == quote:
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                raise SyntaxError(f"{path}:{start_line}: unterminated string literal at EOF")
            continue
        # Backtick is NEVER a valid Lua token outside strings/comments!
        if ch == "`":
            raise SyntaxError(f"{path}:{line}: unexpected backtick outside string/comment (unescaped quote?)")
        i += 1


class TestAx6LuaSyntax(unittest.TestCase):
    def test_all_shipped_lua_files_parse_cleanly(self):
        lua_files = []
        for base in LUA_DIRS:
            if base.exists():
                lua_files.extend(sorted(base.rglob("*.lua")))
        self.assertGreaterEqual(len(lua_files), 4, "Expected shipped Lua files")
        compiler = _find_luac()
        if os.environ.get("CI") == "true" and sys.platform.startswith("linux"):
            self.assertIsNotNone(compiler, "Linux CI MUST install lua5.1 (luac5.1) for real bytecode syntax checks")
        for f in lua_files:
            _lex_check_lua(f)
            if compiler:
                cmd = compiler + [str(f)]
                if compiler[0].endswith("luajit"):
                    cmd.append("/dev/null")
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 0, f"Lua syntax error in {f}:\n{r.stderr}")


if __name__ == "__main__":
    unittest.main()
