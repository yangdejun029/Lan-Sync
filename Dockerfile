FROM alpine:3.20

# rsync      增量同步引擎
# openssh    sshd 当接收端，ssh 客户端当发送端
# iproute2   算本机网段，做局域网自动发现
# python3    Web 控制台（纯标准库，零第三方依赖）
RUN apk add --no-cache \
        bash \
        python3 \
        rsync \
        openssh-client \
        openssh-server \
        iproute2 \
        curl \
        tini \
        tzdata \
    && mkdir -p /app /opt/lansync /data /ssh /config /run/sshd

COPY app/ /app/
COPY scripts/ /opt/lansync/
RUN chmod +x /opt/lansync/*.sh

ENV WEB_PORT=18089 \
    SSH_PORT=19722 \
    SYNC_USER=lansync \
    PUID=1000 \
    PGID=1000 \
    TZ=Asia/Shanghai

VOLUME ["/data", "/ssh", "/config"]
EXPOSE 18089 19722

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fs "http://127.0.0.1:${WEB_PORT}/api/info" >/dev/null || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/opt/lansync/entrypoint.sh"]