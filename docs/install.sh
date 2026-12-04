#!/bin/sh
# BariStore for a-Shell and a-Shell mini (the website's install line, https://vaeann.github.io/BariStore/):
#   curl -fsSL https://vaeann.github.io/BariStore/install.sh | sh
# Puts BariStore in Documents/.baristore/app and the `baristore` command in
# Documents/bin (a-Shell looks for commands there). Run it again to install
# the newest build; `baristore update` does the same from BariStore.
#
# a-Shell's `sh` without -c is dash, so a piped script runs as it is. No `exit`
# in a-Shell (it could close a-Shell's window), no `cd` (the terminal would
# stay in the folder it went to), no `python3 -c` (ios_system joins and splits
# a command's arguments again). The store is not started from here: it would
# read this pipe instead of the terminal.
#
# Open Minis's old line (wget -qO- <this address> | sh) and rootshell's
# (sh -c "$(curl -fsSL <this address>)") reach this script too: BariStore is
# no longer installed there (owner, 2026-12-01). An install there keeps
# working and updating (1.1.3, 1.2.4, from the releases), and its Options ›
# Switch to a-Shell brings everything here. a-Shell names itself in
# TERM_PROGRAM, as BariStore reads it (baristore/ashell.py); a-Shell mini too.

if [ "$TERM_PROGRAM" != "a-Shell" ]; then
  echo "BariStore 现在跑在 a-Shell 或 a-Shell mini 里（App Store 免费）。"
  echo "打开其中一个，在里面跑这一行："
  echo "  curl -fsSL https://vaeann.github.io/BariStore/install.sh | sh"
  echo "Open Minis 或 rootshell 上已有 BariStore？它还能用、还能更新。"
  echo "它的「设置 > 切换到 a-Shell」会把一切带过来：不用重新设置。"
  exit 0
fi

DOCS="$HOME/Documents"
TARBALL="${BARISTORE_TARBALL:-https://codeload.github.com/vaeann/BariStore/tar.gz/refs/heads/main}"
APP="$DOCS/.baristore/app"
WORK="$DOCS/.baristore/install"

ok=1
rm -rf "$WORK"
if ! mkdir -p "$WORK" "$DOCS/bin" 2>/dev/null; then
  echo "写不进 $DOCS。"
  ok=0
fi
if [ "$ok" = 1 ]; then
  echo "正在下载 BariStore..."
  curl -fsSL -o "$WORK/baristore.tar.gz" "$TARBALL" || { echo "下载失败：检查连接，再跑一次这一行。"; ok=0; }
fi
if [ "$ok" = 1 ]; then
  tar -xzf "$WORK/baristore.tar.gz" -C "$WORK" || { echo "下载的东西坏了：再跑一次这一行。"; ok=0; }
fi
SRC=""
if [ "$ok" = 1 ]; then
  for d in "$WORK"/*/baristore; do
    [ -f "$d/__init__.py" ] && [ -f "$d/command.py" ] && SRC="$d"
  done
  [ -n "$SRC" ] || { echo "下载的东西里没有 BariStore。"; ok=0; }
fi
if [ "$ok" = 1 ]; then
  rm -rf "$APP.old"
  [ -d "$APP" ] && mv "$APP" "$APP.old"
  mkdir -p "$APP" && mv "$SRC" "$APP/baristore" && cp "$APP/baristore/command.py" "$DOCS/bin/baristore" && chmod 755 "$DOCS/bin/baristore" || ok=0
  if [ "$ok" = 1 ]; then
    rm -rf "$APP.old"
  else
    echo "没法把 BariStore 放到位。"
    [ -d "$APP.old" ] && rm -rf "$APP" && mv "$APP.old" "$APP"
  fi
fi
rm -rf "$WORK"
if [ "$ok" = 1 ]; then
  # The pairing tool this branch held before (its pairing is taken over by BariStore at its first start).
  rm -rf "$DOCS/BariStore/pair.py" "$DOCS/BariStore/page.html" "$DOCS/BariStore/pairing"
  python3 "$DOCS/bin/baristore" --version
  echo "装好了。输入 baristore 按回车打开商店。"
fi
