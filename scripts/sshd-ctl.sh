#!/usr/bin/env bash
# 运行中开关接收端：sshd-ctl.sh start|stop|status
set -uo pipefail

SSH_PORT="${SSH_PORT:-19722}"
SSHD_CONF=/etc/ssh/sshd_config.lansync

case "${1:-status}" in
    start)
        if pgrep -f "sshd -D" >/dev/null; then
            echo "already running"
            exit 0
        fi
        mkdir -p /run/sshd
        /usr/sbin/sshd -D -e -f "$SSHD_CONF" >/var/log/lansync-sshd.log 2>&1 &
        sleep 1
        pgrep -f "sshd -D" >/dev/null && echo started || { echo failed; exit 1; }
        ;;
    stop)
        pkill -f "sshd -D" 2>/dev/null || true
        sleep 0.5
        echo stopped
        ;;
    status)
        pgrep -f "sshd -D" >/dev/null && echo running || echo stopped
        ;;
    *)
        echo "用法: $0 start|stop|status" >&2
        exit 1
        ;;
esac