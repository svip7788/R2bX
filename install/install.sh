#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
gray='\033[0;90m'
plain='\033[0m'

cur_dir=$(pwd)

# 机器模式（Xboard-pro 面板一键安装）：--panel URL --machine-id N --token T [--version V] [--repo owner/name]
repo="svip7788/R2bX"
target_version=""
panel_url=""
machine_id=""
machine_token=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --panel|--machine-id|--token|--version|--core|--engine|--repo)
            # `shift 2` with a single argument left fails without shifting: endless loop.
            [[ $# -ge 2 ]] || { echo -e "${red}参数 $1 缺少取值${plain}"; exit 1; } ;;
    esac
    case "$1" in
        --panel) panel_url="$2"; shift 2 ;;
        --machine-id) machine_id="$2"; shift 2 ;;
        --token) machine_token="$2"; shift 2 ;;
        --version) target_version="$2"; shift 2 ;;
        --core|--engine) shift 2 ;;
        --repo) repo="$2"; shift 2 ;;
        *) target_version="$1"; shift ;;
    esac
done

machine_mode=false
if [[ -n "$panel_url" || -n "$machine_id" || -n "$machine_token" ]]; then
    if [[ -z "$panel_url" || -z "$machine_token" || ! "$machine_id" =~ ^[0-9]+$ ]]; then
        echo -e "${red}机器模式需要同时提供 --panel、--machine-id、--token${plain}" && exit 1
    fi
    machine_mode=true
fi
if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    echo -e "${red}--repo 格式应为 用户名/仓库名${plain}" && exit 1
fi

[[ $EUID -ne 0 ]] && echo -e "${red}错误：${plain} 必须使用 root 用户运行此脚本！\n" && exit 1

if [[ -f /etc/redhat-release ]]; then
    release="centos"
elif grep -Eqi "alpine" /etc/issue 2>/dev/null || [[ -f /etc/alpine-release ]]; then
    release="alpine"
elif grep -Eqi "debian" /etc/issue 2>/dev/null || grep -Eqi "debian" /proc/version 2>/dev/null; then
    release="debian"
elif grep -Eqi "ubuntu" /etc/issue 2>/dev/null || grep -Eqi "ubuntu" /proc/version 2>/dev/null; then
    release="ubuntu"
elif grep -Eqi "centos|red hat|redhat|rocky|alma|oracle linux" /etc/issue 2>/dev/null || grep -Eqi "centos|red hat|redhat|rocky|alma|oracle linux" /proc/version 2>/dev/null; then
    release="centos"
elif grep -Eqi "arch" /proc/version 2>/dev/null; then
    release="arch"
else
    echo -e "${red}未检测到受支持的 Linux 发行版！${plain}\n" && exit 1
fi

raw_arch=$(uname -m)
if [[ $raw_arch == "x86_64" || $raw_arch == "x64" || $raw_arch == "amd64" ]]; then
    arch="64"
elif [[ $raw_arch == "aarch64" || $raw_arch == "arm64" ]]; then
    arch="arm64-v8a"
else
    echo -e "${red}R2bX 目前仅支持 x86_64 / arm64，当前架构: ${raw_arch}${plain}"
    exit 1
fi
echo -e "架构: ${green}${arch}${plain} (${raw_arch})"

# 幂等依赖检查：已装齐时直接跳过 apt/yum update，更新速度提升 5~10x
has_unzip_tool() {
    command -v unzip >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1
}

install_base() {
    if command -v curl >/dev/null 2>&1 && has_unzip_tool && command -v sha256sum >/dev/null 2>&1; then
        return 0
    fi
    echo -e "${gray}安装基础依赖 (curl / unzip / ca-certificates)...${plain}"
    case "${release}" in
        centos)
            yum install curl unzip tar ca-certificates -y >/dev/null 2>&1
            update-ca-trust force-enable >/dev/null 2>&1 || true
            ;;
        alpine)
            apk add --no-cache curl unzip tar ca-certificates bash coreutils >/dev/null 2>&1
            update-ca-certificates >/dev/null 2>&1 || true
            ;;
        debian|ubuntu)
            apt-get update -y >/dev/null 2>&1
            apt-get install curl unzip tar ca-certificates -y >/dev/null 2>&1
            update-ca-certificates >/dev/null 2>&1 || true
            ;;
        arch)
            pacman -Sy --noconfirm >/dev/null 2>&1
            pacman -S --noconfirm --needed curl unzip tar ca-certificates >/dev/null 2>&1
            ;;
    esac
}

check_status() {
    if [[ ! -f /usr/local/R2bX/R2bX ]]; then
        return 2
    fi
    if [[ "${release}" == "alpine" ]]; then
        service R2bX status 2>/dev/null | grep -q started && return 0 || return 1
    else
        systemctl is-active --quiet R2bX && return 0 || return 1
    fi
}

# 机器模式下同机只运行一个内核：V2bX 与 R2bX 用同一个机器身份连面板会互相挤掉连接，节点端口也会冲突。
# 先停掉 V2bX 腾出端口；R2bX 正常启动后由它自己删除 V2bX（R2bX 起不来时下面会恢复 V2bX）。
v2bx_stopped=false
stop_v2bx() {
    local stopped=false
    if [[ -x /usr/local/V2bX/V2bX ]]; then
        if [[ "${release}" == "alpine" ]]; then
            service V2bX stop >/dev/null 2>&1 && stopped=true
            rc-update del V2bX default >/dev/null 2>&1 || true
        elif command -v systemctl >/dev/null 2>&1; then
            systemctl is-active --quiet V2bX 2>/dev/null && stopped=true
            systemctl disable --now V2bX >/dev/null 2>&1 || true
        fi
    fi
    if pgrep -x V2bX >/dev/null 2>&1; then
        pkill -x V2bX >/dev/null 2>&1 || true
        sleep 1
        pkill -9 -x V2bX >/dev/null 2>&1 || true
        stopped=true
    fi
    v2bx_stopped=$stopped
    if [[ $stopped == true ]]; then
        echo -e "${yellow}已停用本机的 V2bX（同机只运行一个内核），R2bX 启动后会自动删除 V2bX${plain}"
    fi
}

wait_running() {
    local i
    for i in 1 2 3 4 5; do
        sleep 1
        check_status && return 0
    done
    return 1
}

start_or_restart_and_check() {
    local action="$1"
    if [[ "${release}" == "alpine" ]]; then
        service R2bX "${action}"
    else
        systemctl "${action}" R2bX
    fi
    if wait_running; then
        echo -e "\n${green}R2bX 运行正常${plain}"
    else
        echo -e "\n${red}R2bX 启动失败，请运行 r2bx log 查看日志${plain}"
        return 1
    fi
}

# 仅从官方 GitHub 拉取 SHA256（避免镜像同时篡改包与校验文件）
fetch_official_sha256() {
    local ver="$1" asset="$2" sha=""
    local dgst_url="https://github.com/${repo}/releases/download/${ver}/${asset}.dgst"
    # No awk character classes here: mawk 1.3.3 (Debian 10 / Ubuntu 18.04) lacks them.
    sha=$(curl -fsSL --connect-timeout 8 --max-time 15 "$dgst_url" 2>/dev/null \
        | grep -E '^SHA(2-)?256=' | head -n1 | cut -d= -f2 | tr -d ' \r\t' | tr 'A-F' 'a-f')
    if [[ "$sha" =~ ^[0-9a-f]{64}$ ]]; then
        echo "$sha"
        return 0
    fi
    # Fallback: GitHub Releases API digest field
    local api_url="https://api.github.com/repos/${repo}/releases/tags/${ver}"
    sha=$(curl -fsSL --connect-timeout 8 --max-time 15 "$api_url" 2>/dev/null \
        | grep -A 40 "\"name\": *\"${asset}\"" | grep '"digest":' | head -n1 \
        | sed -E 's/.*"sha256:([0-9a-fA-F]{64})".*/\1/' | tr '[:upper:]' '[:lower:]')
    if [[ "$sha" =~ ^[0-9a-f]{64}$ ]]; then
        echo "$sha"
        return 0
    fi
    return 1
}

fetch_latest_version() {
    local ver=""
    # 优先走 GitHub releases/latest 302 重定向（不受 GitHub API 60次/小时 限流！）
    ver=$(curl -fsSLI -o /dev/null -w '%{url_effective}' --connect-timeout 10 --max-time 20 \
        "https://github.com/${repo}/releases/latest" 2>/dev/null | sed -n 's#.*/releases/tag/\([^/?]*\).*#\1#p')
    if [[ -n "$ver" && "$ver" != "latest" ]]; then
        echo "$ver"
        return 0
    fi
    # 兜底走 GitHub API
    ver=$(curl -fsSL --connect-timeout 10 --max-time 20 \
        "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
        | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/' | head -n1)
    [[ -n "$ver" ]] && echo "$ver"
}

verify_zip_file() {
    local file="$1" expected="$2"
    [[ -s "$file" ]] || return 1
    if command -v unzip >/dev/null 2>&1; then
        unzip -tq "$file" >/dev/null 2>&1 || return 1
    elif command -v python3 >/dev/null 2>&1; then
        python3 -m zipfile -t "$file" >/dev/null 2>&1 || return 1
    fi
    if [[ -n "$expected" ]]; then
        echo "${expected}  ${file}" | sha256sum -c - >/dev/null 2>&1 || return 1
    fi
    return 0
}

extract_zip_file() {
    local file="$1" dest="$2"
    if command -v unzip >/dev/null 2>&1; then
        unzip -oq "$file" -d "$dest"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -m zipfile -e "$file" "$dest"
    else
        return 1
    fi
}

write_machine_config() {
    # The config holds the panel token: keep it and its backups root-only, and
    # keep only the 3 newest backups.
    local old_umask
    old_umask=$(umask)
    umask 077
    chmod 600 /etc/R2bX/config.json /etc/R2bX/config.json.bak.* 2>/dev/null || true
    if [[ -f /etc/R2bX/config.json ]]; then
        cp /etc/R2bX/config.json "/etc/R2bX/config.json.bak.$(date +%Y%m%d%H%M%S)"
        ls -1t /etc/R2bX/config.json.bak.* 2>/dev/null | tail -n +4 | while IFS= read -r old; do rm -f "$old"; done
    fi
    local out
    if out=$(R2BX_MACHINE_TOKEN="$machine_token" /usr/local/R2bX/R2bX machine set -c /etc/R2bX/config.json \
        --panel "${panel_url%/}" --machine-id "$machine_id" 2>&1); then
        chmod 600 /etc/R2bX/config.json
        case "$out" in
            *MACHINE_added*) echo -e "${green}已追加机器 #${machine_id}，本机现同时接入多个面板${plain}" ;;
            *MACHINE_updated*) echo -e "${green}已更新机器 #${machine_id} 的配置${plain}" ;;
            *) echo -e "${green}已写入机器模式配置 /etc/R2bX/config.json（机器 #${machine_id}）${plain}" ;;
        esac
        umask "$old_umask"
        return
    fi
    echo -e "${red}写入机器配置失败：${out}${plain}" && exit 1
}

install_service_unit() {
    if [[ "${release}" == "alpine" ]]; then
        cat <<'EOF' > /etc/init.d/R2bX
#!/sbin/openrc-run

name="R2bX"
description="R2bX Rust Proxy Node Engine"

command="/usr/local/R2bX/R2bX"
command_args="server"
command_user="root"

pidfile="/run/R2bX.pid"
command_background="yes"
extra_started_commands="reload"

depend() {
        need net
}

start_pre() {
        # Unprivileged containers cannot raise the hard limit; never block the start on it.
        ulimit -n 999999 2>/dev/null || ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
}

reload() {
        ebegin "Reloading R2bX"
        start-stop-daemon --signal HUP --pidfile "${pidfile}"
        eend $?
}
EOF
        chmod +x /etc/init.d/R2bX
        rc-update add R2bX default >/dev/null 2>&1 || true
    else
        cat <<'EOF' > /etc/systemd/system/R2bX.service
[Unit]
Description=R2bX Rust Proxy Node Engine
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=root
Group=root
Type=simple
LimitAS=infinity
LimitRSS=infinity
# No core dumps: they would contain the panel token and TLS/REALITY private keys.
LimitCORE=0
LimitNPROC=infinity
LimitNOFILE=999999
TasksMax=infinity
OOMScoreAdjust=-100
WorkingDirectory=/usr/local/R2bX/
ExecStart=/usr/local/R2bX/R2bX server
ExecReload=/bin/kill -HUP $MAINPID
# Shutdown reports each node's last traffic to the panel (bounded); leave room for it.
TimeoutStopSec=30
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable R2bX >/dev/null 2>&1 || true
    fi
}

install_R2bX() {
    local was_running=false
    check_status && was_running=true

    if [[ -z "$1" || "$1" == "latest" ]]; then
        last_version=$(fetch_latest_version)
        if [[ -z "$last_version" ]]; then
            echo -e "${red}检测 R2bX 最新版本失败，请稍后重试或通过 --version 手动指定版本号${plain}"
            exit 1
        fi
        echo -e "检测到 R2bX 最新版本：${green}${last_version}${plain}"
    else
        last_version="$1"
        echo -e "开始安装 R2bX ${green}${last_version}${plain}"
    fi

    # 1. 全程在临时目录下载、SHA256 校验、解压、冒烟自检；失败绝不破坏线上正在运行的旧版本！
    # 暂存在安装目录下而不是 /tmp：/tmp 以 noexec 挂载时新二进制无法自检。
    mkdir -p /usr/local/R2bX
    rm -rf /usr/local/R2bX/.stage.* 2>/dev/null || true
    stage_dir=$(mktemp -d /usr/local/R2bX/.stage.XXXXXX) || exit 1
    trap 'rm -rf "$stage_dir"' EXIT

    local asset="R2bX-linux-${arch}.zip"
    local gh_url="https://github.com/${repo}/releases/download/${last_version}/${asset}"
    local zip_path="${stage_dir}/${asset}"
    local extract_dir="${stage_dir}/files"
    local downloaded=false
    local expected_panel=""

    # 优先尝试面板缓存（自带强 SHA256 校验）
    # 仅限 HTTPS 面板：明文 HTTP 下压缩包和它的 .sha256 可被同一个中间人一起替换。
    if [[ "$panel_url" == https://* ]]; then
        local panel_zip="${panel_url%/}/downloads/r2bx/${last_version}/${asset}"
        expected_panel=$(curl -fsSL --connect-timeout 8 --max-time 15 "${panel_zip}.sha256" 2>/dev/null | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
        if [[ "$expected_panel" =~ ^[0-9a-f]{64}$ ]] \
            && curl -fsSL --connect-timeout 10 --max-time 180 -o "$zip_path" "$panel_zip" \
            && verify_zip_file "$zip_path" "$expected_panel"; then
            downloaded=true
            echo -e "${green}已从面板缓存下载并通过 SHA256 校验${plain}"
        fi
    fi

    # 从 GitHub 官方 + 多镜像下载（自动校验官方 .dgst SHA256）
    if [[ $downloaded != true ]]; then
        local expected_sha=""
        expected_sha=$(fetch_official_sha256 "$last_version" "$asset") || true
        if [[ -n "$expected_sha" ]]; then
            echo -e "${gray}已获取官方 SHA256: ${expected_sha:0:16}...${plain}"
        elif [[ "$expected_panel" =~ ^[0-9a-f]{64}$ ]]; then
            # GitHub 不可达，但面板给出了校验值：用它校验镜像下载
            expected_sha="$expected_panel"
            echo -e "${gray}使用面板提供的 SHA256: ${expected_sha:0:16}...${plain}"
        elif [[ "${R2BX_INSECURE_SKIP_VERIFY:-}" == "1" ]]; then
            echo -e "${yellow}警告：无法获取 SHA256，已按 R2BX_INSECURE_SKIP_VERIFY=1 跳过校验${plain}"
        else
            # 镜像不可信，且二进制以 root 运行：没有校验值就拒绝安装
            echo -e "${red}无法从 github.com 获取 ${asset} 的 SHA256，拒绝安装未校验的二进制（现有服务未受影响）${plain}"
            echo -e "${red}可使用 --panel 从面板缓存安装，或确认风险后设置 R2BX_INSECURE_SKIP_VERIFY=1 重试${plain}"
            exit 1
        fi
        local mirrors=("" "https://edgeone.gh-proxy.com/" "https://ghfast.top/" \
            "https://gh-proxy.com/" "https://ghproxy.net/" "https://gh.llkk.cc/")
        # 没有校验值时（R2BX_INSECURE_SKIP_VERIFY=1）只信任 github.com 本身，不走第三方镜像。
        [[ -n "$expected_sha" ]] || mirrors=("")
        for mirror in "${mirrors[@]}"; do
            local try_url="${mirror}${gh_url}"
            echo -e "${gray}尝试下载: ${try_url}${plain}"
            if curl -fSL --connect-timeout 10 --max-time 180 --speed-limit 20480 --speed-time 15 \
                -o "$zip_path" "$try_url" 2>/dev/null \
                && verify_zip_file "$zip_path" "$expected_sha"; then
                downloaded=true
                break
            fi
            rm -f "$zip_path"
            echo -e "${yellow}下载或校验失败，切换下一个源...${plain}"
        done
    fi

    if [[ $downloaded != true ]]; then
        echo -e "${red}下载 R2bX ${last_version} 失败（现有运行中的服务未受任何影响）${plain}"
        exit 1
    fi

    mkdir -p "$extract_dir"
    extract_zip_file "$zip_path" "$extract_dir" || { echo -e "${red}解压失败${plain}"; exit 1; }
    [[ -f "${extract_dir}/R2bX" ]] || { echo -e "${red}压缩包中缺少 R2bX 二进制${plain}"; exit 1; }
    chmod 755 "${extract_dir}/R2bX"

    # 2. 替换前运行新二进制冒烟校验（防止架构不匹配或损坏包替换线上）
    local smoke_ver=""
    if ! smoke_ver=$("${extract_dir}/R2bX" version 2>&1); then
        echo -e "${red}新版本自检失败: ${smoke_ver}（已中止，原版本保持不变）${plain}"
        exit 1
    fi
    echo -e "${green}新版本自检通过: ${smoke_ver}${plain}"

    # 现有配置必须能被新版本解析，否则替换后服务起不来：先校验，不通过就不动线上版本。
    if [[ $was_running == true && -f /etc/R2bX/config.json ]]; then
        local cfg_err=""
        if ! cfg_err=$("${extract_dir}/R2bX" check -c /etc/R2bX/config.json 2>&1); then
            echo -e "${red}新版本无法解析现有配置 /etc/R2bX/config.json（已中止，原版本保持不变）：${plain}"
            echo "$cfg_err"
            exit 1
        fi
    fi

    # 3. 原子替换二进制并保留 R2bX.bak（支持 r2bx rollback 一键回滚）
    mkdir -p /usr/local/R2bX /etc/R2bX
    local replaced_old=false
    if [[ -f /usr/local/R2bX/R2bX ]]; then
        # 重装同一版本时不覆盖备份，否则 .bak 与当前版本相同，回滚形同虚设。
        if ! cmp -s "${extract_dir}/R2bX" /usr/local/R2bX/R2bX; then
            cp -f /usr/local/R2bX/R2bX /usr/local/R2bX/R2bX.bak
            chmod 755 /usr/local/R2bX/R2bX.bak
            replaced_old=true
        fi
    fi
    local prev_version=""
    [[ -s /usr/local/R2bX/.version ]] && prev_version=$(head -n1 /usr/local/R2bX/.version)
    install -m 755 "${extract_dir}/R2bX" /usr/local/R2bX/R2bX.new
    mv -f /usr/local/R2bX/R2bX.new /usr/local/R2bX/R2bX
    for extra in README.md LICENSE config.json 99-r2bx-performance.conf R2bX.sh bbr.sh install.sh; do
        [[ -f "${extract_dir}/${extra}" ]] && cp -f "${extract_dir}/${extra}" "/usr/local/R2bX/${extra}"
    done
    echo "${last_version}" > /usr/local/R2bX/.version
    echo "${last_version}" > /etc/R2bX/.panel_version

    # 4. 写入/升级 systemd 或 OpenRC 服务配置
    install_service_unit
    echo -e "${green}R2bX ${last_version}${plain} 安装完成，已设置开机自启"

    # 5. 内核性能参数（托管文件，每次刷新：旧版本写死的 32MiB 缓冲会覆盖 bbr.sh 按内存算出的值）
    mkdir -p /etc/sysctl.d
    if [[ -f /usr/local/R2bX/99-r2bx-performance.conf ]]; then
        cp /usr/local/R2bX/99-r2bx-performance.conf /etc/sysctl.d/99-r2bx-performance.conf
    fi
    # busybox 的 sysctl 没有 --system
    sysctl --system >/dev/null 2>&1 \
        || sysctl -p /etc/sysctl.d/99-r2bx-performance.conf >/dev/null 2>&1 || true

    # 6. 配置写入与启动/重启
    local start_ok=true
    if [[ $machine_mode == true ]]; then
        write_machine_config
        stop_v2bx
        start_or_restart_and_check restart || start_ok=false
    elif [[ ! -f /etc/R2bX/config.json ]]; then
        [[ -f /usr/local/R2bX/config.json ]] && install -m 600 /usr/local/R2bX/config.json /etc/R2bX/config.json
        echo -e "\n${yellow}全新安装完成，请先编辑 /etc/R2bX/config.json 后运行 r2bx start${plain}"
    elif [[ $was_running == true ]]; then
        start_or_restart_and_check restart || start_ok=false
    else
        start_or_restart_and_check start || start_ok=false
    fi

    # 新版本起不来：之前在运行的节点自动换回旧二进制，不把线上节点留在宕机状态。
    if [[ $start_ok != true ]]; then
        if [[ $was_running == true && $replaced_old == true && -x /usr/local/R2bX/R2bX.bak ]]; then
            echo -e "${yellow}新版本启动失败，正在回滚到之前的版本...${plain}"
            install -m 755 /usr/local/R2bX/R2bX.bak /usr/local/R2bX/R2bX.new \
                && mv -f /usr/local/R2bX/R2bX.new /usr/local/R2bX/R2bX
            if [[ -n "$prev_version" ]]; then
                echo "$prev_version" > /usr/local/R2bX/.version
                echo "$prev_version" > /etc/R2bX/.panel_version
            fi
            if start_or_restart_and_check restart; then
                echo -e "${yellow}已回滚并恢复运行；R2bX ${last_version} 未生效${plain}"
            else
                echo -e "${red}回滚后仍无法启动，请运行 r2bx log 查看日志${plain}"
            fi
        elif [[ $v2bx_stopped == true && -x /usr/local/V2bX/V2bX ]]; then
            # 从 V2bX 切过来但 R2bX 起不来：恢复 V2bX，不让节点停摆
            echo -e "${yellow}R2bX 启动失败，正在恢复之前运行的 V2bX...${plain}"
            if [[ "${release}" == "alpine" ]]; then
                service R2bX stop >/dev/null 2>&1 || true
                rc-update add V2bX default >/dev/null 2>&1 || true
                service V2bX start >/dev/null 2>&1 || true
            else
                systemctl disable --now R2bX >/dev/null 2>&1 || true
                systemctl enable --now V2bX >/dev/null 2>&1 || true
            fi
        fi
        exit 1
    fi

    # 以 root 运行的辅助脚本：优先用已通过 SHA256 校验的发布包内副本；
    # 旧发布包没有时，只从 github.com 按版本号拉取（不走第三方镜像）。
    local raw_base="https://raw.githubusercontent.com/${repo}/${last_version}"

    # 7. 机器模式自动优化 BBR
    if [[ $machine_mode == true ]]; then
        if [[ -f "${extract_dir}/bbr.sh" ]] \
            || curl -fsSL --connect-timeout 10 -o "${extract_dir}/bbr.sh" "${raw_base}/scripts/bbr.sh"; then
            sh "${extract_dir}/bbr.sh" || true
        else
            echo -e "${yellow}下载 BBR 脚本失败，可稍后运行 r2bx bbr 或在面板执行${plain}"
        fi
    fi

    # 8. 安装/更新管理脚本（语法校验通过后原子覆盖）
    if { [[ -f "${extract_dir}/R2bX.sh" ]] \
        || curl -fsSL --connect-timeout 10 -o "${extract_dir}/R2bX.sh" "${raw_base}/install/R2bX.sh"; } \
        && bash -n "${extract_dir}/R2bX.sh"; then
        install -m 755 "${extract_dir}/R2bX.sh" /usr/bin/R2bX
        ln -sf /usr/bin/R2bX /usr/bin/r2bx
    fi

    cd "$cur_dir" || true
    echo -e "\n${green}安装流程全部完成！输入 r2bx 打开交互式管理菜单${plain}"
}

echo -e "${green}开始安装 R2bX (纯 Rust 极速节点引擎)${plain}"
install_base
install_R2bX "$target_version"
