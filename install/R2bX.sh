#!/bin/bash

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
cyan='\033[0;36m'
gray='\033[0;90m'
plain='\033[0m'

repo="svip7788/R2bX"
bin=/usr/local/R2bX/R2bX
bak=/usr/local/R2bX/R2bX.bak
conf=/etc/R2bX/config.json

[[ $EUID -ne 0 ]] && echo -e "${red}错误：必须使用 root 用户运行此脚本${plain}" && exit 1

if [[ -f /etc/alpine-release ]] || grep -qi alpine /etc/issue 2>/dev/null; then
    openrc=true
else
    openrc=false
fi

# ---------- 基础工具 ----------

# 这里下载的脚本都会以 root 执行，而且没有校验值可比对，所以只信任 GitHub 官方域名。
# 第三方镜像可以任意替换内容；确实只能走镜像的机器，需显式设置 R2BX_INSECURE_SKIP_VERIFY=1。
fetch() {
    local url="https://raw.githubusercontent.com/${repo}/HEAD/$1"
    curl -fsSL --connect-timeout 10 "$url" -o "$2" && return 0
    if [[ "${R2BX_INSECURE_SKIP_VERIFY:-}" == "1" ]]; then
        echo -e "${yellow}警告：按 R2BX_INSECURE_SKIP_VERIFY=1 改用第三方镜像下载 $1（内容未校验）${plain}"
        curl -fsSL --connect-timeout 15 "https://ghfast.top/${url}" -o "$2" \
            || curl -fsSL --connect-timeout 15 "https://gh-proxy.com/${url}" -o "$2"
        return $?
    fi
    return 1
}

# 运行仓库里的脚本：先取 GitHub 官方最新版；取不到时退回随发布包安装到本机的副本
# （发布包经过 SHA256 校验）。$1 仓库内路径，$2 本机副本路径，$3 解释器，其余为脚本参数。
run_script() {
    local rel=$1 local_copy=$2 shell=$3 tmp rc
    shift 3
    tmp=$(mktemp) || return 1
    if fetch "$rel" "$tmp" && $shell -n "$tmp"; then
        $shell "$tmp" "$@"
        rc=$?
        rm -f "$tmp"
        return $rc
    fi
    rm -f "$tmp"
    if [[ -n $local_copy && -f $local_copy ]]; then
        echo -e "${gray}无法从 GitHub 获取 ${rel}，使用本机已安装版本自带的副本${plain}"
        $shell "$local_copy" "$@"
        return $?
    fi
    echo -e "${red}下载 ${rel} 失败，请检查本机能否访问 raw.githubusercontent.com${plain}"
    return 1
}

svc() {
    if $openrc; then
        case $1 in
            enable) rc-update add R2bX default ;;
            disable) rc-update del R2bX default ;;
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

enabled() {
    if $openrc; then
        rc-update show 2>/dev/null | grep -q R2bX
    else
        systemctl is-enabled --quiet R2bX 2>/dev/null
    fi
}

need_install() {
    installed && return 0
    echo -e "${red}R2bX 未安装${plain}"
    return 1
}

version() {
    local f v
    for f in /etc/R2bX/.panel_version /usr/local/R2bX/.version; do
        [[ -s $f ]] && v=$(head -n1 "$f") && [[ -n $v ]] && echo "$v" && return
    done
    installed && $bin version 2>/dev/null | awk 'NF {last=$2} END {print last}'
}

main_pid() {
    if $openrc; then
        [[ -f /run/R2bX.pid ]] && cat /run/R2bX.pid 2>/dev/null
    else
        # `--value` 需要 systemd 230+，CentOS 7 是 219
        systemctl show R2bX -p MainPID 2>/dev/null | cut -d= -f2
    fi
}

mem_rss_text() {
    local pid kb
    pid=$(main_pid)
    [[ -n $pid && $pid -gt 0 && -r /proc/$pid/status ]] || return
    kb=$(awk '/^VmRSS:/{print $2; exit}' "/proc/$pid/status" 2>/dev/null)
    [[ -n $kb && $kb -gt 0 ]] || return
    awk -v k="$kb" 'BEGIN { printf "%.1f MB", k / 1024.0 }'
}

pause() {
    [[ -n $cli ]] && return
    echo && read -rp "按回车返回主菜单" _
}

wait_state() {
    local want=$1 i
    for i in 1 2 3 4 5; do
        sleep 1
        if [[ $want == up ]]; then running && return 0; else running || return 0; fi
    done
    return 1
}

# ---------- 服务控制 ----------

start() {
    if running; then
        echo -e "${green}R2bX 已在运行${plain}"
        return
    fi
    if [[ -f $conf ]] && ! $bin check -c "$conf" >/dev/null 2>&1; then
        echo -e "${red}配置文件校验未通过，已阻止启动：${plain}"
        $bin check -c "$conf"
        return 1
    fi
    svc start
    if wait_state up; then echo -e "${green}R2bX 启动成功${plain}"; else echo -e "${red}R2bX 启动失败，请运行 r2bx log 查看日志${plain}"; return 1; fi
}

stop() {
    svc stop
    if wait_state down; then echo -e "${green}R2bX 已停止${plain}"; else echo -e "${red}R2bX 停止失败${plain}"; return 1; fi
}

restart() {
    if [[ -f $conf ]] && ! $bin check -c "$conf" >/dev/null 2>&1; then
        echo -e "${red}配置文件校验未通过，已取消重启（原服务继续运行）：${plain}"
        $bin check -c "$conf"
        return 1
    fi
    svc restart
    if wait_state up; then echo -e "${green}R2bX 重启成功${plain}"; else echo -e "${red}R2bX 启动失败，请运行 r2bx log 查看日志${plain}"; return 1; fi
}

# 零中断热重载：先校验 config.json，再发送 SIGHUP 触发差量重载与面板同步
reload() {
    if ! running; then
        echo -e "${yellow}R2bX 当前未运行，将直接启动${plain}"
        start
        return
    fi
    if [[ -f $conf ]]; then
        if ! $bin check -c "$conf"; then
            echo -e "${red}配置校验失败，已拒绝热重载，线上服务保持不变${plain}"
            return 1
        fi
    fi
    if $openrc; then
        svc reload 2>/dev/null || kill -HUP "$(main_pid)" 2>/dev/null
    else
        systemctl reload R2bX 2>/dev/null || kill -HUP "$(main_pid)" 2>/dev/null
    fi
    echo -e "${green}已发送零中断热重载信号 (SIGHUP)，未变更节点不断线${plain}"
}

check_config() {
    [[ -f $conf ]] || { echo -e "${red}配置文件不存在: ${conf}${plain}"; return 1; }
    $bin check -c "$conf"
}

status() {
    if $openrc; then
        service R2bX status
    else
        systemctl status R2bX --no-pager -l
    fi
}

show_log() {
    if $openrc; then
        echo -e "${red}Alpine 暂不支持 journalctl 日志查看${plain}"
        return 1
    fi
    echo -e "${gray}Ctrl+C 退出实时日志${plain}"
    trap ':' INT
    journalctl -u R2bX -n 200 --no-pager -f
    trap - INT
}

toggle_enable() {
    if enabled; then
        svc disable >/dev/null 2>&1 && echo -e "${green}已取消开机自启${plain}"
    else
        svc enable >/dev/null 2>&1 && echo -e "${green}已设置开机自启${plain}"
    fi
}

# ---------- 安装、更新与回滚 ----------

do_install() {
    if installed; then
        echo -e "${yellow}R2bX 已安装，如需升级请选择更新${plain}"
        return
    fi
    run_script install/install.sh "" bash "$@"
}

update() {
    local ver=$1
    if [[ -z $cli && -z $ver ]]; then
        read -rp "输入版本号（回车安装最新版）: " ver
    fi
    is_machine && echo -e "${gray}提示：机器模式也可直接在面板点击「升级」${plain}"
    run_script install/install.sh /usr/local/R2bX/install.sh bash $ver && echo -e "${green}更新完成${plain}"
}

rollback() {
    if [[ ! -x $bak ]]; then
        echo -e "${red}未找到备份版本 ${bak}，无法回滚${plain}"
        return 1
    fi
    local bak_ver
    bak_ver=$($bak version 2>&1) || { echo -e "${red}备份二进制自检失败: ${bak_ver}${plain}"; return 1; }
    echo -e "准备回滚至备份版本: ${cyan}${bak_ver}${plain}"
    if [[ -z $cli ]]; then
        read -rp "确认回滚？[y/N]: " yn
        [[ $yn == [Yy] ]] || return
    fi
    cp -f "$bin" "${bin}.before_rollback" 2>/dev/null || true
    install -m 755 "$bak" "${bin}.new"
    mv -f "${bin}.new" "$bin"
    local short_ver
    short_ver=$(echo "$bak_ver" | awk '{print $2}')
    if [[ -n $short_ver ]]; then
        echo "$short_ver" > /usr/local/R2bX/.version
        echo "$short_ver" > /etc/R2bX/.panel_version
    fi
    restart && echo -e "${green}已回滚至 ${bak_ver}${plain}"
}

update_shell() {
    local tmp
    tmp=$(mktemp) || return 1
    if fetch install/R2bX.sh "$tmp" && bash -n "$tmp"; then
        install -m 755 "$tmp" /usr/bin/R2bX
        ln -sf /usr/bin/R2bX /usr/bin/r2bx
        rm -f "$tmp"
        echo -e "${green}管理脚本已更新，请重新运行 r2bx${plain}"
        exit 0
    fi
    rm -f "$tmp"
    echo -e "${red}下载或校验管理脚本失败${plain}"
}

uninstall() {
    read -rp "确定卸载 R2bX？配置文件 /etc/R2bX 将一并删除 [y/N]: " yn
    [[ $yn == [Yy] ]] || return
    svc stop >/dev/null 2>&1 || true
    svc disable >/dev/null 2>&1 || true
    if $openrc; then
        rm -f /etc/init.d/R2bX
    else
        rm -f /etc/systemd/system/R2bX.service
        rm -rf /etc/systemd/system/R2bX.service.d
        systemctl daemon-reload 2>/dev/null || true
        systemctl reset-failed 2>/dev/null || true
    fi
    rm -rf /etc/R2bX /usr/local/R2bX /etc/sysctl.d/99-r2bx-performance.conf
    echo -e "${green}卸载完成${plain}，如需删除管理命令：rm -f /usr/bin/R2bX /usr/bin/r2bx"
    exit 0
}

# ---------- 配置与系统调优 ----------

is_machine() { [[ -f $conf ]] && grep -q '"Machines\?"' "$conf"; }

edit_config() {
    is_machine && echo -e "${yellow}机器模式：节点配置由面板下发，这里只有面板对接信息${plain}" && sleep 1
    ${EDITOR:-vi} "$conf"
    if ! $bin check -c "$conf"; then
        echo -e "${red}配置校验未通过，请修正后再重载/重启${plain}"
        return 1
    fi
    if running; then
        read -rp "配置校验通过！是否立即热重载 (SIGHUP，不断线)？[Y/n]: " yn
        [[ $yn == [Nn] ]] || reload
    else
        read -rp "配置校验通过！是否立即启动 R2bX？[Y/n]: " yn
        [[ $yn == [Nn] ]] || start
    fi
}

bbr_on() { [[ $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null) == bbr ]]; }

enable_bbr() {
    if bbr_on; then
        echo -e "${green}BBR 已开启（如需重跑内存自适应调优可继续）${plain}"
    fi
    # 优先用随当前版本安装、已校验的副本，与正在运行的二进制保持一致。
    if [[ -f /usr/local/R2bX/bbr.sh ]]; then
        sh /usr/local/R2bX/bbr.sh
    else
        run_script scripts/bbr.sh "" sh
    fi
}

tune() {
    [[ -f /etc/sysctl.d/99-r2bx-performance.conf ]] || { echo -e "${red}未找到 /etc/sysctl.d/99-r2bx-performance.conf${plain}"; return 1; }
    { sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-r2bx-performance.conf >/dev/null; } \
        && echo -e "${green}内核网络参数已重载${plain}"
}

open_ports() {
    read -rp "将关闭 firewalld/ufw 并清空 iptables 规则，确定？[y/N]: " yn
    [[ $yn == [Yy] ]] || return
    systemctl disable --now firewalld 2>/dev/null || true
    ufw disable 2>/dev/null || true
    setenforce 0 2>/dev/null || true
    iptables -P INPUT ACCEPT 2>/dev/null || true
    iptables -P FORWARD ACCEPT 2>/dev/null || true
    iptables -P OUTPUT ACCEPT 2>/dev/null || true
    iptables -t nat -F 2>/dev/null || true
    iptables -t mangle -F 2>/dev/null || true
    iptables -F 2>/dev/null || true
    iptables -X 2>/dev/null || true
    netfilter-persistent save 2>/dev/null || true
    echo -e "${green}已放行全部端口${plain}"
}

x25519() { need_install && $bin x25519; }

# ---------- 交互式状态头与菜单 ----------

uptime_text() {
    local ts s
    ts=$(systemctl show R2bX -p ActiveEnterTimestamp 2>/dev/null | cut -d= -f2-)
    [[ -n $ts ]] || return
    ts=$(date -d "$ts" +%s 2>/dev/null) || return
    s=$(($(date +%s) - ts))
    if ((s >= 86400)); then
        echo "$((s / 86400)) 天 $((s % 86400 / 3600)) 小时"
    elif ((s >= 3600)); then
        echo "$((s / 3600)) 小时 $((s % 3600 / 60)) 分"
    else
        echo "$((s / 60)) 分钟"
    fi
}

header() {
    local state boot mode bbr since rss
    if ! installed; then
        state="${red}未安装${plain}"
    elif running; then
        $openrc || since=$(uptime_text)
        rss=$(mem_rss_text)
        state="${green}运行中${plain}${since:+ ${gray}(已运行 ${since})${plain}}${rss:+  内存: ${cyan}${rss}${plain}}"
    else
        state="${red}未运行${plain}"
    fi
    enabled && boot="${green}是${plain}" || boot="${yellow}否${plain}"
    bbr_on && bbr="${green}已开启${plain}" || bbr="${yellow}未开启${plain}（r2bx bbr）"
    if is_machine; then
        mode="机器模式 · $(grep -o '"ApiHost": *"[^"]*"' "$conf" | sed -E 's/.*"https?:\/\/([^"/]+).*/\1/' | sort -u | paste -sd ' ' -)"
    elif [[ -f $conf ]]; then
        mode="单节点模式"
    fi
    echo -e "
  ${green}R2bX 管理脚本${plain}  ${gray}github.com/${repo}${plain}
  版本: ${green}$(version)${plain}${mode:+   ${mode}}
  状态: ${state}
  自启: ${boot}   BBR: ${bbr}"
}

show_menu() {
    while true; do
        header
        echo -e "  ————————————————————————————————————
  ${green}1.${plain} 启动        ${green}2.${plain} 停止        ${green}3.${plain} 重启
  ${green}4.${plain} 热重载      ${green}5.${plain} 运行状态    ${green}6.${plain} 实时日志
  ${green}7.${plain} 开机自启    ${green}8.${plain} 校验配置    ${green}9.${plain} 编辑配置
  ————————————————————————————————————
  ${green}10.${plain} 更新 R2bX  ${green}11.${plain} 回滚上版   ${green}12.${plain} 更新管理脚本
  ${green}13.${plain} 生成 X25519  ${green}14.${plain} 优化 BBR  ${green}15.${plain} 放行全部端口
  ————————————————————————————————————
  ${green}i.${plain} 安装        ${red}u.${plain} 卸载        ${green}0.${plain} 退出"
        echo && read -rp "请选择: " num
        echo
        case $num in
            1) need_install && start ;;
            2) need_install && stop ;;
            3) need_install && restart ;;
            4) need_install && reload ;;
            5) need_install && status ;;
            6) need_install && show_log ;;
            7) need_install && toggle_enable ;;
            8) need_install && check_config ;;
            9) need_install && edit_config ;;
            10) need_install && update ;;
            11) need_install && rollback ;;
            12) update_shell ;;
            13) x25519 ;;
            14) enable_bbr ;;
            15) open_ports ;;
            i | I) do_install ;;
            u | U) need_install && uninstall ;;
            0 | q | "") exit 0 ;;
            *) echo -e "${red}无效选择${plain}" ;;
        esac
        pause
    done
}

usage() {
    echo "用法: r2bx [命令]（不带命令打开交互菜单，大小写不敏感）
  start | stop | restart | status | log   服务控制
  reload                                  零中断热重载配置与节点 (SIGHUP)
  check                                   校验 /etc/R2bX/config.json 配置
  enable | disable                        开机自启
  update [版本]                           原子更新 R2bX（保留旧版备份）
  rollback                                一键回滚到上一版本 (R2bX.bak)
  update_shell                            更新管理脚本
  install | uninstall                     安装 / 卸载
  config                                  编辑配置（自动校验并支持热重载）
  x25519                                  生成 REALITY X25519 密钥对
  bbr                                     开启/重调 BBR 与内存自适应参数
  tune                                    重载内核网络参数
  open_ports                              放行防火墙全部端口
  version                                 查看版本"
}

if [[ $# -eq 0 ]]; then
    show_menu
fi

cli=1
cmd=${1,,}
case $cmd in
    start | stop | restart | reload | status) need_install && $cmd ;;
    check | test) need_install && check_config ;;
    log) need_install && show_log ;;
    enable | disable) need_install && svc "$cmd" ;;
    update) need_install && update "$2" ;;
    rollback) need_install && rollback ;;
    update_shell) update_shell ;;
    install) shift; do_install "$@" ;;
    uninstall) need_install && uninstall ;;
    config) need_install && edit_config ;;
    x25519) x25519 ;;
    bbr) enable_bbr ;;
    tune) tune ;;
    open_ports) open_ports ;;
    version) version ;;
    *) usage ;;
esac
