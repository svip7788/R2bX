# R2bX

**R2bX** 是一款专为 Linux (`x86_64` / `arm64`) 打造的纯 Rust 单二进制高性能代理节点引擎，完整兼容 **Xboard-pro** 面板（含机器模式多站点、WebSocket 实时同步、V2 合并上报与远程运维命令），旨在将节点 CPU 与内存占用压到极致。

## 核心特性

- **纯 Rust 静态单二进制（~9 MB）**：无 Go GC 停顿与额外运行时开销，集成 `mimalloc` 与 `aws-lc-rs` 硬件加速（AES-NI / ARMv8 Crypto / AVX2），冷启动约 13 ms，空载内存 ~10 MB，空闲连接 **0 字节缓冲内存**（buffer-on-read + 线程本地池）。
- **聚焦 3 大现代主力协议**：
  - **VLESS + REALITY + XTLS-Vision**：同时支持传统 `X25519` 与后量子 `X25519MLKEM768`、RFC 8446 `KeyUpdate`、透明 `dest` 回落（含 PROXY protocol v1/v2）、零 `unsafe` 外层 TLS 卸载直通（`CMD_PADDING_DIRECT`）、`CMD_UDP` 与 Xray `CMD_MUX`（XUDP）。
  - **Hysteria2**：基于 `quinn` + 原生自适应 `BBR -> Brutal` 拥塞控制 + 无锁 `Salamander` BLAKE2b 混淆 + Linux UDP GSO/GRO + HTTP/3 233 认证 / 404 伪装 + 分片 UDP 重组。
  - **AnyTLS**：v1/v2 帧协议 + 动态 Padding Scheme + 透明回落 + sing-box UoT v2 UDP。
- **Xboard-pro 全功能兼容**：
  - 机器模式（单站/多站 `sync.nodes` / `machine.command`: `status` / `logs` / `bbr` / `reload` / `restart` / `upgrade`）。
  - 极速原子安装与升级：临时目录下载 + 官方 GitHub SHA256 强校验 + 多镜像并发测速 + 流式落盘零内存峰值 + 新版本冒烟自检 + 保留 `R2bX.bak` 支持 `r2bx rollback` 一键回滚。
  - 零中断热重载：`SIGHUP`（`r2bx reload` / `systemctl reload R2bX`）与 `-w/--watch` 配置监听，按节点/面板精准 Diff 重载，复用用户表与未上报流量计数器（零认证空窗、零流量丢失、配置错误自动拒绝不炸服）。
  - WebSocket 实时下发（`sync.config` 热更新不掉线、`sync.users` / `sync.user.delta`、`sync.devices` 超限踢出、`speed.limit` / `speed.share`）。
  - 无锁 GCRA 令牌桶限速（单机 + 全局动态限速）、IPv4 前缀设备合并、并发连接限制、BT 嗅探封禁、22 端口防扫描（SSHGuard）、80 端口明文探针本地秒回（支持 `mihomo unified-delay` Keep-Alive）、用户分流/指定出口（`bind:IP` / `socks5` / `http`）。

## 一键安装（Xboard-pro 机器模式）

```bash
curl -fsSL https://raw.githubusercontent.com/svip7788/R2bX/main/install/install.sh | bash -s -- \
  --panel https://your-panel.example.com \
  --machine-id 1 \
  --token YOUR_MACHINE_TOKEN
```

## 常用命令

```bash
r2bx                                    # 打开交互式管理菜单（显示实时版本/运行时长/内存 RSS/BBR）
r2bx reload                             # 零中断热重载配置与节点 (SIGHUP)
r2bx check                              # 校验 /etc/R2bX/config.json 语法与字段
r2bx update [版本]                      # 原子更新到最新或指定版本
r2bx rollback                           # 一键回滚到上一版本 (R2bX.bak)
R2bX server -c /etc/R2bX/config.json    # 启动节点服务（默认开启 -w 配置热监听）
R2bX check -c /etc/R2bX/config.json     # 校验配置文件
R2bX version                            # 查看版本
R2bX x25519                             # 生成 REALITY X25519 密钥对
R2bX machine set --panel URL --machine-id 1 --token TOKEN
R2bX machine remove --panel URL
```

## 面板「指定 DNS」路由

默认所有域名都用本机系统 DNS 解析（`/etc/resolv.conf`，机房的解锁 DNS 配在这里），面板下发的 `dns` 路由不生效，与 V2bX 一致。需要按面板路由走指定 DNS（`https://` DoH、`tls://` DoT、`tcp://`、`udp://` 或 IP）时，在 `/etc/R2bX/config.json` 顶层加：

```json
"AllowCustomDNS": true
```

然后执行 `r2bx reload`。转发规则和独享 IP 优先于 DNS 规则。

## 从源码编译

```bash
cargo test --workspace
cargo build --release --bin R2bX
```

## License

MPL-2.0
