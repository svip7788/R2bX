#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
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
echo "架构: ${arch}"

install_base() {
    case "${release}" in
        centos)
            yum install epel-release wget curl unzip tar ca-certificates -y >/dev/null 2>&1
            update-ca-trust force-enable >/dev/null 2>&1
            ;;
        alpine)
            apk add wget curl unzip tar ca-certificates >/dev/null 2>&1
            update-ca-certificates >/dev/null 2>&1
            ;;
        debian|ubuntu)
            apt-get update -y >/dev/null 2>&1
            apt-get install wget curl unzip tar ca-certificates -y >/dev/null 2>&1
            update-ca-certificates >/dev/null 2>&1
            ;;
        arch)
            pacman -Sy --noconfirm >/dev/null 2>&1
            pacman -S --noconfirm --needed wget curl unzip tar ca-certificates >/dev/null 2>&1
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

start_and_check() {
    if [[ "${release}" == "alpine" ]]; then
        service R2bX start
    else
        systemctl start R2bX
    fi
    sleep 2
    if check_status; then
        echo -e "\n${green}R2bX 启动成功${plain}"
    else
        echo -e "\n${red}R2bX 启动失败，请运行 r2bx log 查看日志${plain}"
    fi
}

write_machine_config() {
    if [[ -f /etc/R2bX/config.json ]]; then
        cp /etc/R2bX/config.json "/etc/R2bX/config.json.bak.$(date +%Y%m%d%H%M%S)"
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
        return
    fi
    echo -e "${red}写入机器配置失败：${out}${plain}" && exit 1
}

install_R2bX() {
    rm -rf /usr/local/R2bX/
    mkdir -p /usr/local/R2bX/
    cd /usr/local/R2bX/ || exit 1

    if [[ -z "$1" || "$1" == "latest" ]]; then
        last_version=$(curl -Ls "https://api.github.com/repos/${repo}/releases/latest" | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')
        if [[ -z "$last_version" ]]; then
            echo -e "${red}检测 R2bX 最新版本失败，请稍后重试或通过 --version 手动指定版本号${plain}"
            exit 1
        fi
        echo -e "检测到 R2bX 最新版本：${last_version}，开始安装"
    else
        last_version="$1"
        echo -e "开始安装 R2bX ${last_version}"
    fi

    url="https://github.com/${repo}/releases/download/${last_version}/R2bX-linux-${arch}.zip"
    downloaded=false
    if [[ -n "$panel_url" ]]; then
        panel_zip="${panel_url%/}/downloads/r2bx/${last_version}/R2bX-linux-${arch}.zip"
        expected=$(curl -fsSL --max-time 15 "${panel_zip}.sha256" 2>/dev/null)
        if [[ "$expected" =~ ^[0-9a-f]{64}$ ]] \
            && wget --no-check-certificate -q --timeout=30 --tries=2 -O /usr/local/R2bX/R2bX-linux.zip "$panel_zip" \
            && echo "${expected}  /usr/local/R2bX/R2bX-linux.zip" | sha256sum -c - >/dev/null 2>&1; then
            downloaded=true
            echo -e "已从面板缓存下载 R2bX ${last_version}"
        fi
    fi
    for mirror in "" "https://ghfast.top/" "https://gh-proxy.com/"; do
        [[ $downloaded == true ]] && break
        if wget --no-check-certificate -q --timeout=30 --tries=2 -O /usr/local/R2bX/R2bX-linux.zip "${mirror}${url}" \
            && [[ -s /usr/local/R2bX/R2bX-linux.zip ]]; then
            downloaded=true
            break
        fi
        echo -e "${yellow}下载失败: ${mirror}${url}，尝试下一个源${plain}"
    done
    if [[ $downloaded != true ]]; then
        echo -e "${red}下载 R2bX ${last_version} 失败，请确保此版本已发布且本机可访问 GitHub${plain}"
        exit 1
    fi

    unzip -oq R2bX-linux.zip || { echo -e "${red}解压失败，压缩包可能不完整${plain}"; exit 1; }
    rm -f R2bX-linux.zip
    chmod +x R2bX
    mkdir -p /etc/R2bX/
    echo "${last_version}" > /usr/local/R2bX/.version
    echo "${last_version}" > /etc/R2bX/.panel_version

    if [[ "${release}" == "alpine" ]]; then
        rm -f /etc/init.d/R2bX
        cat <<EOF > /etc/init.d/R2bX
#!/sbin/openrc-run

name="R2bX"
description="R2bX Rust Proxy Node Engine"

command="/usr/local/R2bX/R2bX"
command_args="server"
command_user="root"

pidfile="/run/R2bX.pid"
command_background="yes"

depend() {
        need net
}

start_pre() {
        ulimit -n 999999
}
EOF
        chmod +x /etc/init.d/R2bX
        rc-update add R2bX default
    else
        rm -f /etc/systemd/system/R2bX.service
        cat <<EOF > /etc/systemd/system/R2bX.service
[Unit]
Description=R2bX Service
After=network.target nss-lookup.target
Wants=network.target

[Service]
User=root
Group=root
Type=simple
LimitAS=infinity
LimitRSS=infinity
LimitCORE=infinity
LimitNPROC=infinity
LimitNOFILE=999999
TasksMax=infinity
WorkingDirectory=/usr/local/R2bX/
ExecStart=/usr/local/R2bX/R2bX server
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl stop R2bX >/dev/null 2>&1 || true
        systemctl enable R2bX
    fi
    echo -e "${green}R2bX ${last_version}${plain} 安装完成，已设置开机自启"

    if [[ $machine_mode == true ]]; then
        write_machine_config
        start_and_check
    elif [[ ! -f /etc/R2bX/config.json ]]; then
        [[ -f config.json ]] && cp config.json /etc/R2bX/config.json
        echo -e "\n全新安装，请先编辑 /etc/R2bX/config.json 后运行 r2bx start"
    else
        start_and_check
    fi

    mkdir -p /etc/sysctl.d
    if [[ ! -f /etc/sysctl.d/99-r2bx-performance.conf && -f 99-r2bx-performance.conf ]]; then
        cp 99-r2bx-performance.conf /etc/sysctl.d/99-r2bx-performance.conf
    fi
    sysctl --system >/dev/null 2>&1 || true

    if [[ $machine_mode == true ]]; then
        local bbr_url="https://raw.githubusercontent.com/${repo}/HEAD/scripts/bbr.sh"
        if curl -fsSL --connect-timeout 10 -o /tmp/r2bx-bbr.sh "$bbr_url" || curl -fsSL --connect-timeout 15 -o /tmp/r2bx-bbr.sh "https://ghfast.top/${bbr_url}"; then
            sh /tmp/r2bx-bbr.sh || true
        else
            echo -e "${yellow}下载 BBR 脚本失败，可稍后在面板执行${plain}"
        fi
        rm -f /tmp/r2bx-bbr.sh
    fi

    local script_url="https://raw.githubusercontent.com/${repo}/HEAD/install/R2bX.sh"
    if curl -fsSL --connect-timeout 10 -o /usr/bin/R2bX "$script_url" || curl -fsSL --connect-timeout 15 -o /usr/bin/R2bX "https://ghfast.top/${script_url}"; then
        chmod +x /usr/bin/R2bX
        ln -sf /usr/bin/R2bX /usr/bin/r2bx
    fi

    cd "$cur_dir" || true
    echo -e "${green}安装流程全部完成！输入 r2bx 查看管理菜单${plain}"
}

echo -e "${green}开始安装 R2bX${plain}"
install_base
install_R2bX "$target_version"
