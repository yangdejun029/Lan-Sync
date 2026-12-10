#!/usr/bin/env bash
# 接收端初始化：建同步账号、装公钥、生成主机密钥、写 sshd 配置并启动
set -uo pipefail

SSH_PORT="${SSH_PORT:-19722}"
SYNC_USER="${SYNC_USER:-lansync}"
PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
SSHD_CONF=/etc/ssh/sshd_config.lansync

log() { printf '[%s] [ssh] %s\n' "$(date '+%F %T')" "$*"; }

if ! grep -q "^${SYNC_USER}:" /etc/group; then
    addgroup -g "$PGID" "$SYNC_USER" 2>/dev/null || true
fi
if ! grep -q "^${SYNC_USER}:" /etc/passwd; then
    adduser -D -u "$PUID" -G "$SYNC_USER" -s /bin/sh -h "/home/$SYNC_USER" "$SYNC_USER" 2>/dev/null || true
fi

# 如果这个名字已经被基础镜像里的系统账号占了（家目录 /sbin、shell /bin/sync、密码锁定），
# sshd 会判定 account is locked 直接拒绝登录，这里当场改造
if grep -q "^${SYNC_USER}:" /etc/passwd; then
    CUR_HOME=$(awk -F: -v u="$SYNC_USER" '$1==u{print $6}' /etc/passwd)
    CUR_SHELL=$(awk -F: -v u="$SYNC_USER" '$1==u{print $7}' /etc/passwd)
    if [ "$CUR_HOME" != "/home/$SYNC_USER" ] || [ "$CUR_SHELL" != "/bin/sh" ]; then
        log "检测到账号 $SYNC_USER 是系统自带账号（家目录 $CUR_HOME / shell $CUR_SHELL），改造成同步专用账号"
        awk -F: -v u="$SYNC_USER" -v h="/home/$SYNC_USER" 'BEGIN{OFS=":"} $1==u{$2="x";$6=h;$7="/bin/sh"} {print}'             /etc/passwd > /etc/passwd.lansync && mv /etc/passwd.lansync /etc/passwd
    fi
fi

mkdir -p "/home/$SYNC_USER/.ssh" /ssh/host_keys /run/sshd
if [ ! -s /ssh/authorized_keys ]; then
    : > /ssh/authorized_keys
    log "还没有配对设备，authorized_keys 为空（在 Web 控制台里配对即可）"
fi
cp -f /ssh/authorized_keys "/home/$SYNC_USER/.ssh/authorized_keys"
chown -R "$SYNC_USER:$SYNC_USER" "/home/$SYNC_USER/.ssh"
chmod 700 "/home/$SYNC_USER/.ssh"
chmod 600 "/home/$SYNC_USER/.ssh/authorized_keys"

HOST_KEY=/ssh/host_keys/ssh_host_ed25519_key
if [ ! -f "$HOST_KEY" ]; then
    ssh-keygen -t ed25519 -N '' -f "$HOST_KEY" -q -C lan-sync-host
    log "已生成 sshd 主机密钥"
fi
chmod 600 "$HOST_KEY"

cat > "$SSHD_CONF" <<EOF
Port $SSH_PORT
ListenAddress 0.0.0.0
HostKey $HOST_KEY
PidFile /run/sshd.pid
AuthorizedKeysFile .ssh/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PermitEmptyPasswords no
AllowUsers $SYNC_USER
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
UseDNS no
ClientAliveInterval 60
ClientAliveCountMax 3
LogLevel VERBOSE
Subsystem sftp internal-sftp
EOF
chmod 600 "$SSHD_CONF"

mkdir -p /data
if ! su -s /bin/sh "$SYNC_USER" -c "touch /data/.lan-sync-probe" 2>/dev/null; then
    log "/data 对 $SYNC_USER 不可写，尝试修正属主为 $PUID:$PGID"
    chown -R "$PUID:$PGID" /data 2>/dev/null || \
        log "修正失败，请在宿主机执行 sudo chown -R $PUID:$PGID ./data"
fi
rm -f /data/.lan-sync-probe 2>/dev/null || true

exec /usr/sbin/sshd -D -e -f "$SSHD_CONF" &
sleep 1
pgrep -f "sshd -D" >/dev/null