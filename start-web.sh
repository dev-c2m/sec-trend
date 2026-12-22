#!/bin/sh
# sec-trend 웹 화면을 띄운다. 이 창을 켜 두어야 웹훅 알림이 간다.
cd "$(dirname "$0")" || exit 1
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3.11 이상이 필요합니다. https://www.python.org/downloads/"
  exit 1
fi
exec python3 -m pipeline.web --open "$@"
