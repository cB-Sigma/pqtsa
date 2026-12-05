#!/bin/sh
# Let systemd see pqtsa.service; nothing is enabled or started.
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
exit 0
