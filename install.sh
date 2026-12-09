#!/usr/bin/env bash
# 一键部署
#   ./install.sh                                   本地源码构建
#   ./install.sh --image ghcr.io/you/lan-sync:latest   直接拉现成镜像
set -euo pipefail

cd "$(dirname "$0")"
WEB_PORT="${WEB_PORT:-18089}"
IMAGE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --image) IMAGE="${2:-}"; shift 2 ;;
        --image=*) IMAGE="${1#*=}"; shift ;;
        -h|--help) echo "用法: $0 [--image <镜像地址>]"; exit 0 ;;
        *) echo "未知参数: $1" >&2; exit 1 ;;
    esac
done

say() { printf '\033[1;34m▸\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m✗\033[0m %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "没装 docker，先装 Docker Engine 或 Docker Desktop"
docker info >/dev/null 2>&1 || die "docker 没在运行，或当前用户没权限（试试 sudo ./install.sh）"

if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
else
    die "找不到 docker compose 插件"
fi

say "准备目录"
mkdir -p data config ssh

PUID_VAL="${PUID:-$(id -u 2>/dev/null || echo 1000)}"
PGID_VAL="${PGID:-$(id -g 2>/dev/null || echo 1000)}"
if [ "$PUID_VAL" != "1000" ] || [ "$PGID_VAL" != "1000" ]; then
    say "同步用户设为 $PUID_VAL:$PGID_VAL（与当前用户一致）"
    sed -i.bak "s/PUID: \"1000\"/PUID: \"$PUID_VAL\"/; s/PGID: \"1000\"/PGID: \"$PGID_VAL\"/" docker-compose.yml 2>/dev/null || true
    rm -f docker-compose.yml.bak
fi
if [ "$(id -u)" = "0" ]; then
    chown -R "$PUID_VAL:$PGID_VAL" data 2>/dev/null || true
fi

if [ -n "$IMAGE" ]; then
    say "拉取镜像 $IMAGE"
    docker pull "$IMAGE"
    say "启动"
    GHCR_IMAGE="$IMAGE" PUID="$PUID_VAL" PGID="$PGID_VAL" \
        $DC -f docker-compose.image.yml up -d --no-build
else
    [ -f Dockerfile ] || die "当前目录没有 Dockerfile；如果只想装镜像，加 --image <镜像地址>"
    say "构建并启动（第一次会下一两百兆的镜像层，稍等）"
    $DC up -d --build
fi

say "等待控制台就绪"
for _ in $(seq 1 60); do
    if curl -fs "http://127.0.0.1:${WEB_PORT}/api/info" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
[ -n "${IP:-}" ] || IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -n "${IP:-}" ] || IP="本机IP"

echo
printf '\033[1;32m✓ lan-sync 已启动\033[0m\n\n'
printf '  控制台：  http://%s:%s\n' "$IP" "$WEB_PORT"
printf '  查看日志：%s logs -f lan-sync\n' "$DC"
printf '\n  另一台机器同样跑一遍，然后在网页里互相配对即可。\n'