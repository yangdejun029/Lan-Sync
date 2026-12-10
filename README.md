# lan-sync：局域网自动增量同步（带 Web 控制台）

两台设备在同一局域网时，把指定目录自动、增量、持续地镜像到另一台。已同步过的文件不会重传，只传新增和改动；对端没开机就等着，回来自动补齐；断电、重启、断网都自己续上。

全部操作都在网页里点，不用改配置文件、不用敲 rsync 命令。

## 一键部署

两台机器各放一份本目录，然后：

```bash
chmod +x install.sh && ./install.sh
```

脚本会检查 Docker、按当前用户对齐文件属主、构建并启动容器，最后打印控制台地址，例如 `http://192.168.1.10:18089`。

不想用脚本就是：

```bash
docker compose up -d --build
```

镜像版（不需要源码，直接从 GitHub 拉）：

```bash
./install.sh --image ghcr.io/你的用户名/lan-sync:latest
```

或者一行 `docker run`：

```bash
docker run -d --name lan-sync --restart unless-stopped --network host \
  -v "$PWD/data:/data" -v "$PWD/config:/config" -v "$PWD/ssh:/ssh" \
  -e PUID=$(id -u) -e PGID=$(id -g) \
  ghcr.io/你的用户名/lan-sync:latest
```

## 发布到 GitHub（只需做一次）

1. 新建一个仓库，把本目录整个推上去（`data/`、`config/`、`ssh/` 已被 `.gitignore` 排除，不会带上本机密钥）。
2. 什么都不用配，`.github/workflows/docker-publish.yml` 会在推送后自动构建 `linux/amd64` + `linux/arm64` 双架构镜像，推到 `ghcr.io/你的用户名/仓库名`。
3. 首次构建完成后，去仓库的 **Packages** 页面把该镜像的可见性改成 **Public**；不改的话，别人 `docker pull` 需要先 `docker login ghcr.io`。
4. 之后每次改代码、打 tag（`git tag v2.1.0 && git push --tags`）都会自动出 `latest` 和版本号镜像。

镜像地址规则：`ghcr.io/<用户名小写>/<仓库名小写>:latest`。

## 以后怎么更新

改代码 → 推仓库 → GitHub Actions 自动构建新镜像 → 各设备拉一次新镜像重启，配置和数据都在挂载目录里，不会丢。

设备上用 compose 装的话，更新就两条命令：

```bash
docker compose -f docker-compose.image.yml pull
docker compose -f docker-compose.image.yml up -d
```

用 `docker run` 装的话，删掉容器重新跑一遍同样的 `docker run` 即可（`./data`、`./config`、`./ssh` 是挂载的，删容器不影响数据）。

想固定版本不被 `latest` 带着走，启动时指定 `GHCR_IMAGE=ghcr.io/yangdejun029/lan-sync:2.0.0`。

## 第一次使用（两台机器都装好后）

1. 打开 A 的控制台，在「设备配对」里点**扫描局域网**，会自动列出同网段的另一台机器。
2. 在 B 的「概览」页看到 6 位**配对码**，回到 A 填进去，点**配对**。
3. 在 A 的「同步任务」里点**新建任务**，选本机目录、选目标设备 B、填对方目录，保存。

之后就是全自动的：A 每 5 分钟（可改）检查一次，有变化就推过去；B 那边不需要任何操作。反过来想让 B 推 A，在 B 上做一次同样的配对即可，两个方向互不干扰。

## 三种同步方向（每个任务单独设置）

新建任务时选「同步方向」，每个任务各自独立，互不影响：

| 方向 | 数据传输 | 删除行为 |
| --- | --- | --- |
| **推送 push** | 本机 → 对方 | 默认只增不删；勾了「镜像删除」则本机删了对方也删 |
| **拉取 pull** | 对方 → 本机 | 同上，删除作用在本机 |
| **双向 both** | 两边互相同步 | **强制不删除** |

双向模式的规则，用之前务必知道：

- 只同步更新的版本（rsync `--update`），旧版本不会覆盖新版本；
- 被覆盖的那一方不会丢——旧文件自动挪到 `.lan-sync-archive/<时间戳>/` 下，默认保留 7 天（`ARCHIVE_KEEP_DAYS` 可调），确认没问题后自动清理；
- **删除和重命名不会传播**。你在 A 删掉的文件，B 上仍然存在；A 里改过名的文件，B 上会出现"旧名 + 新名"两份。这是"不删除的双向"的固有代价，不是 bug。

所以双向模式适合文档、笔记这类小体量目录；几十万文件的大照片库建议用单向推送，稳定得多。

## 界面

- **概览**：本机地址、配对码、已配对设备的在线状态、上次同步结果。
- **同步任务**：任务列表、成功/失败/同步中状态、立即同步、编辑、删除。
- **设备配对**：扫描局域网一键配对，也可以手动填 IP + 配对码。
- **日志**：每个任务独立的运行日志，含传输文件数和字节数。
- **设置**：设备名、开关接收端、换配对码、看本机公钥。

## 同步哪些目录

默认把宿主机的 `./data` 挂到容器的 `/data`，任务里写 `/data` 或子目录即可。要同步多个真实目录，在 `docker-compose.yml` 里多挂几行，任务里用容器路径引用：

```yaml
volumes:
  - ./data:/data
  - /mnt/disk1/photos:/data/photos
  - /mnt/disk1/docs:/data/docs
```

## 参数

| 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `WEB_PORT` | `18089` | 控制台端口 |
| `SSH_PORT` | `19722` | 接收端端口，被占用时改这里 |
| `SYNC_USER` | `sync` | 同步专用账号，只能密钥登录 |
| `PUID` / `PGID` | `1000` | 落盘文件属主，与宿主机用户一致 |
| `TZ` | `Asia/Shanghai` | 时区，影响日志时间 |

任务级的参数（间隔、排除规则、限速、镜像删除、是否启用）都在网页里配。

## 它是怎么做到的

容器里同时有两套东西：一个只允许密钥登录的 sshd（接收端），和一个 Web 控制台 + rsync 调度器（发送端）。配对时双方交换公钥、写进 `authorized_keys`，之后全靠密钥免密；同步时 rsync 比对两端文件的大小和修改时间，只传差异块。

## 需要知道的几点

**第一次是全量**，之后才是增量，第二轮起没有变化时传输量是 0。

**要同网段**。自动发现靠扫描本机所在 `/24` 的 18089 端口，所以容器用了 `host` 网络。跨网段或 VLAN 隔离时扫描会失败，手动填 IP 即可，配对后不影响同步。

**权限是唯一常见的坑**。目标端 `/data` 必须让 `PUID` 可写，`install.sh` 已经按当前用户对齐过；如果仍报 `Permission denied`，在宿主机执行 `sudo chown -R 1000:1000 ./data`（数字换成你的 `id -u`/`id -g`）。

**别把端口暴露到公网**。控制台没有登录认证，靠的是"只有局域网能访问"；ssh 端口也建议只在内网开放。要跨公网用，套一层 WireGuard/Tailscale，再把对端地址填成隧道 IP。

**Windows 上用 Docker Desktop** 时 `host` 网络不生效，请在 WSL2 里跑，或者换成 Linux/NAS 作为一端。

**卸载**：`docker compose down`，数据在 `./data` 里原样保留。