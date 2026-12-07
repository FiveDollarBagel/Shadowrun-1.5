#!/bin/bash

export HOME=/home/shadowrun
export WINEPREFIX=/home/shadowrun/.wine-shadowrun
export LIBGL_ALWAYS_SOFTWARE=1
export WINEDLLOVERRIDES="dinput8=n,b"

wineserver -k 2>/dev/null || true
sleep 1

exec xvfb-run -a bash -c '
cd /opt/shadowrun-dedicated/game || exit 1

wine cmd /c INSTALL_AND_LAUNCH_TEST_SERVER.cmd

pid=""
for i in $(seq 1 100); do
    pid=$(pgrep -u shadowrun -n -x shadowrun.exe 2>/dev/null || true)
    if [ -n "$pid" ]; then
        echo "Shadowrun dedicated PID=$pid"
        break
    fi
    sleep 0.1
done

if [ -z "$pid" ]; then
    echo "Shadowrun.exe failed to start"
    exit 1
fi

while kill -0 "$pid" 2>/dev/null; do
    sleep 5
done

echo "Shadowrun dedicated exited"
exit 1
'
