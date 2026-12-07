#!/usr/bin/env bash
set -u

echo "=== SYSCTL ==="
sysctl net.ipv4.ip_unprivileged_port_start || true
echo

echo "=== SERVICES ==="
for s in shadowrun-directory.service shadowrun-dedicated.service; do
  printf '%-36s active=' "$s"
  systemctl is-active "$s" 2>/dev/null || true
  printf '%-36s enabled=' ""
  systemctl is-enabled "$s" 2>/dev/null || true
done
echo

echo "=== GAME ==="
pgrep -af 'shadowrun.exe -dedicated' || true
echo

echo "=== UDP ==="
ss -lunp | grep -E ':(1000|1010|3075)\b' || true
echo

echo "=== EXECUTABLE HASHES ==="
for f in /opt/shadowrun-dedicated/game/Shadowrun.exe /opt/shadowrun-dedicated/game/Shadowrun.exe.pre-profile-fix; do
  [ -f "$f" ] && sha256sum "$f"
done
echo

echo "=== REQUIRED MOD LOADER FILES ==="
for f in dinput8.dll Shadowrun-Disable-Encryption.asi Shadowrun-Modding-Unlock.asi xlive.dll; do
  if [ -f "/opt/shadowrun-dedicated/game/$f" ]; then
    printf 'OK      %s\n' "$f"
  else
    printf 'MISSING %s\n' "$f"
  fi
done
