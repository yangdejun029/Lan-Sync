#!/usr/bin/env bash
# 容器启动：先把 sshd（接收端）拉起来，再把 Web 控制台跑起来
set -uo pipefail

SSH_PORT="${SSH_PORT:-19722}"
ALLOW_RECEIVE="${ALLOW_RECEIVE:-1}"

log() { printf '[%s] [init] %s\n' "$(date '+%F %T')" "$*"; }

mkdir -p /data /ssh /config /root/.ssh
chmod 700 /root/.ssh

if [ "$ALLOW_RECEIVE" = "1" ]; then
    if bash /opt/lansync/setup-sshd.sh; then
        log "接收端已就绪（端口 $SSH_PORT）"
    else
        log "接收端初始化失败，Web 控制台照常可用，可在设置里排查"
    fi
else
    log "ALLOW_RECEIVE=0，本次不开启接收端"
fi

log "启动 Web 控制台"
exec python3 /app/app.py