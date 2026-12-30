#!/bin/sh
# Native POSIX shell launcher wrapper for Claude Code (Clash Monitor 0.7+).
# Resolves symlinks (e.g. ~/.local/bin/claude-guard or bound ~/.local/bin/claude)
# and forwards execution to the native sibling `../MacOS/cfc-cli` binary.
set -eu

INVOKED_AS="$(basename -- "$0")"
SELF="$0"
case "$SELF" in
  */*) ;;
  *) SELF="$(command -v -- "$SELF" 2>/dev/null || printf '%s' "$SELF")" ;;
esac

HOPS=0
while [ -L "$SELF" ]; do
  HOPS=$((HOPS + 1))
  if [ "$HOPS" -gt 32 ]; then
    printf '%s\n' 'claude-guard · 启动入口符号链接层级过多，已拒绝启动。' >&2
    exit 125
  fi
  LINK_DIR="$(CDPATH= cd -- "$(dirname -- "$SELF")" 2>/dev/null && pwd -P)" || {
    printf '%s\n' 'claude-guard · 启动入口路径无效，已拒绝启动。' >&2
    exit 125
  }
  TARGET="$(readlink -- "$SELF" 2>/dev/null)" || {
    printf '%s\n' 'claude-guard · 启动入口符号链接解析失败，已拒绝启动。' >&2
    exit 125
  }
  case "$TARGET" in
    /*) SELF="$TARGET" ;;
    *) SELF="$LINK_DIR/$TARGET" ;;
  esac
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$SELF")" 2>/dev/null && pwd -P)" || {
  printf '%s\n' 'claude-guard · 启动入口目录无效，已拒绝启动。' >&2
  exit 125
}
CLI="${SCRIPT_DIR}/../MacOS/cfc-cli"

if [ ! -f "$CLI" ] || [ ! -x "$CLI" ]; then
  printf '%s\n' 'claude-guard · 未找到原生启动器 cfc-cli，请重新安装 Clash Monitor。' >&2
  exit 125
fi

if [ "$INVOKED_AS" = "Claude Code.command" ] && [ -n "${HOME:-}" ] && [ -d "$HOME" ]; then
  cd -- "$HOME"
fi

CFC_CLI_INVOKED_AS="$INVOKED_AS" exec "$CLI" "$@"
