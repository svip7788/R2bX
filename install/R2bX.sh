#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
gray='\033[0;90m'
plain='\033[0m'

repo="svip7788/R2bX"
bin=/usr/local/R2bX/R2bX
conf=/etc/R2bX/config.json

[[ $EUID -ne 0 ]] && echo -e "${red}错误：必须使用 root 用户运行此脚本${plain}" && exit 1

if [[ -f /etc/alpine-release ]] || grep -qi alpine /etc/issue 2>/dev/null; then
    openrc=true
else
    openrc=false
fi

fetch() {
    local url="https://raw.githubusercontent.com/${repo}/HEAD/$1"
    curl -fsSL --connect-timeout 10 "$url" -o "$2" || curl -fsSL --connect-timeout 15 "https://ghfast.top/${url}" -o "$2"
}

svc() {
    if $openrc; then
        case $1 in
            enable) rc-update add R2bX ;;
            disable) rc-update del R2bX ;;
            *) service R2bX "$1" ;;
        esac
    else
        systemctl "$1" R2bX
    fi
}

installed() { [[ -f $bin ]]; }

running() {
    if $openrc; then
        service R2bX status 2>/dev/null | grep -q started
    else
        systemctl is-active --quiet R2bX
    fi
}

version() {
    local f v
    for f in /etc/R2bX/.panel_version /usr/local/R2bX/.version; do
        [[ -s $f ]] && v=$(head -n1 "$f") && [[ -n $v ]] && echo "$v" && return
    done
    installed && $bin version 2>/dev/null | awk 'NF {last=$2} END {print last}'
}

show_usage() {
    echo "R2bX 管理脚本用法:"
    echo "  r2bx start      - 启动 R2bX"
    echo "  r2bx stop       - 停止 R2bX"
    echo "  r2bx restart    - 重启 R2bX"
    echo "  r2bx status     - 查看 R2bX 状态"
    echo "  r2bx log        - 查看 R2bX 实时日志"
    echo "  r2bx version    - 查看 R2bX 版本"
    echo "  r2bx x25519     - 生成 REALITY X25519 密钥对"
    echo "  r2bx update [v] - 更新 R2bX 到最新或指定版本"
    echo "  r2bx uninstall  - 卸载 R2bX"
}

case "$1" in
    start) svc start && echo -e "${green}R2bX 已启动${plain}" ;;
    stop) svc stop && echo -e "${green}R2bX 已停止${plain}" ;;
    restart) svc restart && echo -e "${green}R2bX 已重启${plain}" ;;
    status)
        if $openrc; then service R2bX status; else systemctl status R2bX --no-pager -l; fi
        ;;
    log)
        if $openrc; then
            echo -e "${red}Alpine 暂不支持 journalctl 日志查看${plain}"
        else
            journalctl -u R2bX -n 200 --no-pager -f
        fi
        ;;
    version) echo "R2bX $(version)" ;;
    x25519) "$bin" x25519 ;;
    update)
        tmp=$(mktemp)
        fetch install/install.sh "$tmp" && bash "$tmp" "$2"
        rm -f "$tmp"
        ;;
    uninstall)
        svc stop 2>/dev/null || true
        svc disable 2>/dev/null || true
        rm -rf /usr/local/R2bX /etc/R2bX /etc/systemd/system/R2bX.service /etc/init.d/R2bX /usr/bin/R2bX /usr/bin/r2bx
        $openrc || systemctl daemon-reload 2>/dev/null || true
        echo -e "${green}R2bX 已卸载${plain}"
        ;;
    *) show_usage ;;
esac
