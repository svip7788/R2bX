# R2bX 全量访问审计日志系统设计文档（企业级高吞吐方案）

- 日期：2026-12-25
- 状态：已落地实施（Implemented）
- 适用范围：`R2bX` 节点内核（`r2bx-common` / `r2bx-core` / `r2bx-cli`）+ 独立审计日志服务端（`r2bx-auditd`）+ ClickHouse 存储与部署 + `Xboard-pro` 站点后台单机/批量控制与异常仪表板

---

## 1. 背景与目标（Intent & Why）

节点承载约 **90 TB/天** 代理流量（按实测均值 ~400 KB/连接，折合 **~2.2–2.5 亿条连接/天**，晚高峰 6,000–8,000 条/秒，遭遇 CC 攻击时瞬时可达 10 万+ 条/秒）。由于存在用户利用节点发起外部攻击导致机房/目标站点发来通报，需要全量记录用户访问目标明细以进行快速反查、排查、统计和事中告警。

### 核心目标（Goals）
1. **零业务降速**：节点转发热路径不触碰网络、不落本地盘、不等待阻塞锁；即使日志服不可达或节点遭遇 CC 洪水，代理转发延迟、吞吐和内存占用均不受影响。
2. **数据面与站点/面板彻底解耦**：所有访问日志由节点直接推送至独立日志服务器，绝不经过业务站点/面板服务器。
3. **高保真全量明细 + 抗攻击不丢证据**：正常流量逐条记录完整 11 维明细（与参考截图一致：开始时间、持续时间、站点、节点 ID、用户 ID、用户 IP、协议、访问地址、目标 IP、上行、下行）；遇到单用户短时 CC 突发自动折叠成带 `conns` 计数的聚合记录，避免打爆队列丢失攻击证据。
4. **亿级日志亚秒级反查与统计**：给定通报中的「UTC/本地时间段 + 目标 IP 或域名 (+ 端口)」，在百毫秒级定位到肇事 `(站点, 节点, UID, 用户 IP)` 及连接次数/流量；顶部实时汇总总条数、总连接数、总上下行。
5. **事中主动告警**：采集网关侧实时滑动窗口检测高频单一目标打击（CC 嫌疑）与多目标扫描（Scan 嫌疑），推送 Webhook / Telegram 告警并落库备查。
6. **单机高性价比起步，平滑横向扩展**：90 TB/天体量单台 **4C 8G–8C 16G + 500G NVMe** 即可轻松运行，支持可选 7 天热数据 + 90 天 R2/S3 冷存储分层，并保留向多网关 + ClickHouse 分片 + Redpanda 演进的清晰边界。

### 非目标（Non-Goals）
- 不解密 HTTPS/TLS 应用层内容（代理层只能获取 SNI / HTTP Host / QUIC SNI 与目标 IP:端口，不记录 URL 路径、Cookie 或报文载荷）。
- 不替代现有管理员单用户实时观看功能 `livelog`（`livelog` 保留给面板实时流式查看，审计日志专注持久化排查与统计）。
- 本期不引入 Kafka / Redpanda / ZooKeeper / Elasticsearch / ClickHouse 多副本分片集群。
- `Xboard-pro` 仅作为控制面（下发机器级开关与配置）和低频管理员查询代理，绝不承接任何节点访问日志写入流量。

### 绝对红线（Anti-Goals）
- **绝不阻塞代理转发**：采集端入队必须使用非阻塞 `try_send`，队列满宁可丢日志并记指标，绝不允许反压拖慢 `anytls` / `hysteria2` / `vless` 转发协程。
- **绝不把节点内存撑爆**：节点采集队列和断网重试队列都必须有严格字节/条数上限。
- **绝不污染 `r2bx-cli` 二进制体积与依赖**：`r2bx-auditd` 服务端依赖（Web 框架、ClickHouse 写入、静态前端等）不得进入 `r2bx-cli` 的编译依赖树。
- **绝不误把中转 IP 当成目标 IP**：经 SOCKS5 / HTTP / Shadowsocks `relay` 出站且目标为域名时，绝不把 `TcpStream::peer_addr()`（中转机 IP）记为 `target_ip`。
- **绝不对 ClickHouse 产生高频小批次写入**：多台节点上报必须经网关合并成大块写入，杜绝 `Too many parts`。

---

## 2. 方案对比与架构选型（Approaches）

| 方案 | 说明 | 取舍与结论 |
| :--- | :--- | :--- |
| **方案 1（选定）：R2bX 二进制+Zstd 批量上报 + `crates/r2bx-auditd` 独立单二进制网关/查询台 + ClickHouse** | 在同一 Cargo workspace 下新增独立二进制 crate `r2bx-auditd`（与节点通过 `r2bx-common` 共享线协议类型），承担多节点合批写入 ClickHouse、本地 NVMe 环形 WAL 防丢、实时异常告警、查询 API 及内置仿截图 Web 排查页。 | **推荐并选定**。零外部中间件（仅 ClickHouse + 1 个二进制），协议编译期强一致，写入抗抖动且不丢数，查通报体验一步到位；未来扩至 500 TB–1 PB/天时节点端零改动。 |
| 方案 2（放弃）：R2bX 直推 Nginx(Token 鉴权) → ClickHouse(`async_insert`) + Grafana | 服务端零自研代码，靠 Nginx 鉴权与 ClickHouse 内置异步写，用 Grafana 做图表与表格查询。 | 缺少本地 WAL 防丢与事中 CC 告警；Grafana 在通报反查、一键下钻与中文明细表体验上不如专用查询页。 |
| 方案 3（放弃）：Kafka + Logstash/Vector + Elasticsearch / MySQL | 传统重量级日志栈。 | 运维重、内存与存储成本高 3–5 倍，在 90 TB/天规模下属于过度设计。 |

### 独立服务仓库组织决策（设计提案）
将独立日志服务放在本仓库 Cargo workspace 下的独立 crate：**`crates/r2bx-auditd`**（而非另建独立仓库）：
- **编译隔离**：`cargo build --release -p r2bx-cli` 只产节点二进制，`cargo build --release -p r2bx-auditd` 只产独立日志服务端二进制，互不拖带多余依赖。
- **零协议漂移**：共享线协议定义放在 `crates/r2bx-common`（零新增重依赖，仅复用已有的 `serde` + `rmp-serde`），字段升级编译期双向校验。
- **端到端测试闭环**：可在单仓库内用 `cargo test` 完整测试「节点采集 → 热点折叠 → Zstd 传输 → 网关合批 → WAL 恢复 → 异常检测 → 查询 API」。

---

## 3. 总体架构与数据流

```text
+-------------------------------------------------------------------+
|  R2bX 节点 (r2bx-cli, 多台，单机支持多站点 Machines / Nodes)        |
|                                                                   |
|  VLESS / AnyTLS / Hysteria2                                       |
|    └── 连接结束 / UDP 目标回收 ──(try_send, 无锁非阻塞)──► 有界队列   |
|                                                            │      |
|    后台打包任务 (3s / 4096条):                              ▼      |
|      1. IgnoreHosts 过滤 (可选)                           内存缓冲  |
|      2. 突发热点折叠 (同键 >20次/批 → conns=N)               │      |
|      3. 站点字符串字典去重 + MessagePack + Zstd(L1)         ▼      |
|      4. HTTP/2 长连接 POST /api/v1/ingest (主备故障切换 + 32MB重试)  |
+-------------------------------------------------------------------+
                                 │  (直连独立日志机，不经站点服务器)
                                 ▼
+-------------------------------------------------------------------+
|  独立日志服务器 (r2bx-auditd 单二进制 + ClickHouse 单机)            |
|                                                                   |
|  [Axum HTTP Server]                                               |
|    ├── POST /api/v1/ingest (Bearer Token, 解压防炸弹上限 64MB)      |
|    │     ├──► [实时滑动窗口异常检测] ──► Webhook/TG + anomalies 表  |
|    │     └──► [跨节点合批器 (2s / 10万行)]                          |
|    │                │                                             |
|    │                ├──► 编码 RowBinary + Zstd ──► ClickHouse HTTP |
|    │                └──► 失败时落 [NVMe 环形 WAL (20GB)] 自动追平   |
|    ├── GET  /api/v1/logs | /forensics | /stats | /anomalies | CSV |
|    ├── GET  /metrics (Prometheus 指标)                             |
|    └── GET  / (内嵌单页 Web 排查台: 明细 / 通报反查 / 统计与告警)     |
+-------------------------------------------------------------------+
                                 │
                                 ▼
+-------------------------------------------------------------------+
|  ClickHouse (按天分区 + 30天 TTL + 可选 R2/S3 90天冷热分层)         |
|    ├── access_logs (明细表 + 主键按小时/目标IP/域名 + Bloom/Token)  |
|    ├── mv_user_hourly (每小时×站点×用户自动物化视图)                |
|    ├── mv_target_hourly (每小时×目标IP/域名自动物化视图)            |
|    └── anomalies (异常告警历史表, 90天 TTL)                         |
+-------------------------------------------------------------------+
```

---

## 4. 数据模型与线协议（Shared Wire Contract）

定义于 `crates/r2bx-common/src/audit_proto.rs`（`r2bx-common` 与 `r2bx-auditd` 共用）。

### 4.1 单条逻辑记录字段（与截图一一对应并补齐排查字段）

| 字段 | 类型 | 含义与来源 |
| :--- | :--- | :--- |
| `started_at_ms` | `i64` | 连接/UDP 目标首次开始时间（UTC 毫秒时间戳） |
| `duration_ms` | `u32` | 持续时长（毫秒；折叠记录为该批内最大/跨度时长） |
| `site` | `String` | 站点标识：从节点 tag `[api_host]-type:id` 解析出的 `api_host`（去掉尾部 `/`）；无法解析时为 `"local"` |
| `node_id` | `u32` | 节点 ID（从节点 tag 解析，与 `livelog::node_id` 一致） |
| `uid` | `u32` | 面板用户 ID |
| `client_ip` | `IpAddr` | 用户来源公网 IP（IPv4/IPv6；兼容 ProxyProtocol 透传后的真实客户端 IP） |
| `net` | `u8` | `1 = tcp`, `2 = udp` |
| `proto` | `String` | 嗅探到的应用协议：`"tls"`, `"http"`, `"quic"`, `"bittorrent"`, `""` |
| `host` | `String` | 访问地址主机名（优先非 ECH 嗅探域名 / HTTP Host / QUIC SNI；否则保留客户端请求的域名或 IP 字符串；ECH 时见 5.2 说明） |
| `port` | `u16` | 目标端口 |
| `target_ip` | `Option<IpAddr>` | 实际连接的远端目标 IP（直连/BindIp/Dns 取 `peer_addr` 或 UDP 解析 IP；走代理中转且目标为域名时为 `None`，ClickHouse 存 `::`） |
| `up` | `u64` | 上行字节数 |
| `down` | `u64` | 下行字节数 |
| `conns` | `u32` | 连接次数（普通逐条明细为 `1`；CC 热点折叠时为合并条数 `>1`） |
| `out` | `u8` | 出站类型：`1 = direct`（含 BindIp/Dns/用户独立出口），`2 = relay`（面板中转规则） |

### 4.2 批次线格式（`POST /api/v1/ingest`）
- **HTTP 头**：
  - `Authorization: Bearer <token>`
  - `Content-Type: application/msgpack`
  - `Content-Encoding: zstd`
- **批次结构 `AuditBatch`**（使用 `rmp_serde::to_vec` 紧凑数组序列化，省去每行重复字段名）：
  ```rust
  pub struct AuditBatch {
      pub version: u8,              // 固定 1
      pub agent: String,            // 节点标识（hostname 或配置项 AgentName）
      pub sent_at_ms: i64,          // 发送时刻 UTC ms
      pub dropped: u64,             // 上一次成功上报至今该节点丢弃的条数（用于监控告警）
      pub sites: Vec<String>,       // 批次内 site 字典表，每条记录仅存 u16 下标
      pub protos: Vec<String>,      // 批次内 proto 字典表，每条记录仅存 u8 下标
      pub records: Vec<WireRecord>, // 紧凑记录列表（IP 以 4 或 16 字节数组存储，避免字符串格式化开销）
  }
  ```
- **响应**：
  - `202 Accepted`（或 `200 OK`）：网关已接收进入内存缓冲/WAL，节点释放该批次。
  - `401 Unauthorized` / `400 Bad Request`：配置或协议错误，节点记 `warn` 日志并丢弃该坏批次（不死循环重试）。
  - `429` / `5xx` / 网络超时：节点保留该已压缩批次进入内存重试环，按退避策略切备用 Endpoint 重试。

---

## 5. R2bX 节点内核侧设计

### 5.1 配置结构（`crates/r2bx-common/src/config.rs`）

在顶层 `Conf` 中新增可选字段 `AccessLog`（默认关闭，向后 100% 兼容现有 `config.json`）：

```json
{
  "AccessLog": {
    "Enable": true,
    "Endpoints": [
      "https://audit-primary.example.com/api/v1/ingest",
      "https://audit-backup.example.com/api/v1/ingest"
    ],
    "Token": "your-secret-ingest-token",
    "AgentName": "",
    "QueueCapacity": 65536,
    "MaxRetryBytes": 33554432,
    "FlushIntervalMs": 3000,
    "MaxBatchSize": 4096,
    "FoldThreshold": 20,
    "IgnoreHosts": [],
    "TimeoutMs": 5000,
    "AllowInsecureTls": false
  }
}
```

- **热重载**：在 `RunningRuntime::apply`（`crates/r2bx-cli/src/main.rs`）中调用 `auditlog::reconfigure(&conf.access_log)`；支持不停节点动态开关、更换 Endpoint/Token 或调整忽略域名列表。
- **开关零开销**：`Enable = false` 时热路径仅做 1 次 `AtomicBool::load(Ordering::Relaxed)`，零堆分配、不启动后台上传协程。
- **校验**：`R2bX check` 检查当 `AccessLog.Enable == true` 时 `Endpoints` 非空且为合法 `http://` / `https://` URL、`Token` 非空。

### 5.2 连接采集钩子（覆盖全部 3 个协议）

在 `r2bx-common/src/auditlog.rs` 实现全局采集器，并在 `UserSlot`（`crates/r2bx-common/src/user_table.rs`）上新增可选 per-connection 追踪句柄 `audit: Option<Arc<AuditConn>>`（与现有 `live: Option<Arc<LiveConn>>` 并存且互不干扰）：

1. **TCP 连接（4 处接入点）**：
   - `crates/r2bx-core/src/protocol/anytls.rs` (`run_stream_task`)
   - `crates/r2bx-core/src/protocol/hysteria2/mod.rs` (`handle_tcp_stream`)
   - `crates/r2bx-core/src/protocol/vless/mod.rs` (`handle_reality_vless` & `handle_generic_vless`)
   - **采集时机**：
     - 仅在通过规则检查且 `dial_tcp` **成功**后标记 `audit_open`（被规则拦截、本地 HTTP 探针快回 `match_probe_response`、或拨号失败的流不作为有效访问记入）。
     - `target_ip` 采集规则：
       - `override_outbound` 为 `None` / `BindIp` / `Dns` 时：取 `tcp.peer_addr().ok().map(|a| normalize_ip(a.ip()))`。
       - `override_outbound` 为 `Socks5` / `Http` / `Shadowsocks` 时：仅当客户端原始请求 `orig_ip.is_some()` 时记 `orig_ip`，否则为 `None`（绝不误记中转机 IP）。
     - **ECH 域名记录规则**：`dest.host` 遵循现有逻辑保持真实路由主机（非 ECH 嗅探已改写为 SNI；ECH 时保持客户端请求的域名或 IP，若客户端请求为 IP 且存在 `ech_sni`，保留 `dest.host` 作为 `host` 以确保不误把外层伪装域名当真实目标，同时 `target_ip` 准确记录实际连出 IP）。
     - 字节计数：`UserSlot::add_up` / `add_down` 同步做一次 `AtomicU64::fetch_add(n, Ordering::Relaxed)`。
     - **上报时机**：`AuditConn::drop` 时把记录非阻塞 `try_send` 进采集通道（记录创建到关闭的精确 `duration_ms` 与总 `up`/`down`）。
2. **单目标 UDP（2 处接入点）**：
   - `crates/r2bx-core/src/protocol/vless/mod.rs` (`handle_reality_udp` & `handle_generic_udp`)
   - 在首次 `send_dest_target` 时捕获解析后的 `target_ip`（若为中转出口仅在 `orig_ip` 存在时填充），并在 `QuicSingle` 嗅探到 `QuicSniff::Sni(sni)` 时将 `host` 升级为该 SNI、`proto` 标为 `"quic"`；会话结束时由 `Drop` 上报一条完整记录。
3. **多目标 UDP（4 处接入点）**：
   - `anytls.rs` (`run_uot_v2_stream`)、`hysteria2/mod.rs` (`run_udp_session_worker`)、`vless/mod.rs` (`handle_reality_xudp` & `handle_generic_xudp`)
   - 在每个多目标 UDP 会话内维护轻量 `UdpAuditTracker`（仅在 `auditlog::enabled()` 时初始化，关闭时为 `None`）：
     - 内部 `FxHashMap<Destination, UdpFlowAgg>`，上限 `MAX_UDP_AUDIT_DESTS = 1024`。
     - 上行调用 `SessionUdpRouter::send` 返回 `Option<SocketAddr>` 时更新该 `dest` 的 `first_seen_ms` / `last_seen_ms` / `target_ip` / `proto` / `up`；下行收到回复包按来源 `Destination` 累加 `down`。
     - 若通过 `SessionUdpRouter` 嗅探到 QUIC SNI（`QuicSniff::Sni`），顺手回填该目标的 `host` 与 `proto = "quic"`。
     - 当 `map.len() >= 1024` 时，将最久未活跃的 256 个目标刷出到采集队列并移除（防扫描类多目标 UDP 撑爆内存）；会话结束（`Drop`）时将其余目标全部刷出。

### 5.3 节点端打包、突发热点折叠与故障切换
- **有界采集通道**：`tokio::sync::mpsc::channel(queue_capacity)`（默认 65,536）；发送端只用 `try_send`，满则 `DROPPED.fetch_add(1, Relaxed)`。
- **后台聚合与压缩任务**（单 Tokio task）：
  - 每 `FlushIntervalMs`（默认 3s）或收满 `MaxBatchSize`（默认 4096 条）打包一次。
  - **可选过滤**：若配置了 `IgnoreHosts`，按精确匹配或 `.suffix` 匹配丢弃探针域名（默认空列表，全量保留）。
  - **突发热点折叠（Flood Guard）**：若 `FoldThreshold > 0`（默认 20），在当前批次内按 `(site, node_id, uid, net, host, target_ip, port)` 统计出现次数：
    - 出现次数 `<= FoldThreshold`：逐条原样保留（`conns = 1`），保留全部单条时间戳与持续时长精度。
    - 出现次数 `> FoldThreshold`：保留前 `FoldThreshold` 条样本明细，超出部分折叠为 **1 条聚合记录**（`conns = 超出条数`，`up`/`down` 求和，`started_at_ms` 取最早，`duration_ms` 取窗口跨度）。
    - **效果**：正常浏览 100% 逐条明细；CC 攻击（如 10,000 次/3秒）被压缩成 21 条记录，队列绝不溢出、证据完整保留、网关实时告警精确累加 `conns`！
  - **压缩与重试环**：
    - 用 `zstd::bulk::compress(&msgpack_bytes, 1)` 压缩（在 `spawn_blocking` 或直接执行；每 3s 压 ~200 KB 仅需 <0.5 ms）。
    - 压缩后的 `Bytes` 放进内存重试队列（FIFO `VecDeque<Bytes>`，总字节严格受 `MaxRetryBytes` 默认 32 MB 限制；超限时丢弃最旧批次并把该批记录数计入 `dropped`）。
    - **主备 Endpoint 切换**：按 `Endpoints` 顺序优先发主地址；主地址连续失败 3 次后切下一个地址，每 60 秒探测恢复主地址；每次请求超时 `TimeoutMs`（默认 5s），指数退避（1s → 2s → 4s → 最大 30s）。
- **优雅退出**：进程收到 `SIGINT`/`SIGTERM` 时，给后台上传任务最多 2 秒冲刷内存残余批次，不阻塞进程退出。

---

## 6. 独立日志服务端设计（`crates/r2bx-auditd`）

### 6.1 配置文件（`auditd.json`，支持环境变量覆盖敏感密码）

```json
{
  "Listen": "0.0.0.0:9100",
  "IngestTokens": ["your-secret-ingest-token"],
  "MaxCompressedBodyBytes": 16777216,
  "MaxDecompressedBodyBytes": 67108864,
  "ClickHouse": {
    "Url": "http://127.0.0.1:8123",
    "Database": "r2bx_audit",
    "User": "default",
    "Password": "",
    "FlushIntervalMs": 2000,
    "MaxBatchRows": 100000,
    "QueryTimeoutSec": 30
  },
  "Wal": {
    "Dir": "/var/lib/r2bx-auditd/wal",
    "MaxBytes": 21474836480
  },
  "Anomaly": {
    "Enable": true,
    "WindowSec": 60,
    "CooldownSec": 300,
    "CcConnThreshold": 2000,
    "ScanTargetThreshold": 300,
    "WebhookUrl": "",
    "TelegramBotToken": "",
    "TelegramChatId": ""
  },
  "Web": {
    "Enable": true,
    "Username": "admin",
    "Password": "change-me-strong-password",
    "MaxExportRows": 100000
  }
}
```

### 6.2 极速合批写入与本地 NVMe WAL 防丢
1. **接入鉴权与安全防护**：
   - `POST /api/v1/ingest` 使用常量时间比对校验 `Authorization: Bearer <token>`（支持配置多个 Token 以便平滑轮换）。
   - 流式限制压缩体 `<= MaxCompressedBodyBytes`（16 MB），Zstd 流式解压严格限制解压后 `<= MaxDecompressedBodyBytes`（64 MB），防范压缩炸弹。
   - 校验字段合法性后将记录送入内存合批通道（有界，满时返回 `503 Service Unavailable` 让节点走重试环/切备用机）。
2. **ClickHouse RowBinary + Zstd 合批器**：
   - 后台单/双写入协程把跨节点的记录攒到 `MaxBatchRows`（100,000 行）或 `FlushIntervalMs`（2 秒），直接编码为 ClickHouse 原生 **`RowBinary`** 二进制格式并做 **Zstd(level 1)** 压缩，一次 HTTP POST `INSERT INTO access_logs FORMAT RowBinary` 写入。
   - **性能**：10 万行 RowBinary 仅约 ~6 MB 原始 / ~1.5 MB Zstd，单核写入吞吐轻松 >50 万行/秒，ClickHouse 每秒仅产生 ~0.5 个 Part，彻底杜绝 `Too many parts`。
3. **本地 NVMe 环形 WAL**：
   - 当 ClickHouse POST 返回非 2xx 或连接失败时，将该已编码的 Zstd RowBinary 字节块原子写入 `{Wal.Dir}/{unix_ms}_{seq}.wal.zst`（先写 `.tmp` 再 `rename`）。
   - 启动一个后台 WAL 回放协程：当 WAL 目录非空时按文件名有序读取并重试回写 ClickHouse，成功则删除该 `.wal.zst` 文件；当目录总大小超过 `Wal.MaxBytes`（默认 20 GB）时淘汰最旧段并累加 `auditd_wal_dropped_segments_total` 指标。

### 6.3 实时异常检测旁路（事中防攻击）
- 在 ingest 解码完成后旁路写入纯内存滑动窗口（按 10 秒分桶 × 6 个桶 = 60 秒窗口，零锁分片或轻量 Mutex，内存上限封顶 10 万个活跃键，超限 LRU/清空最旧，绝不 OOM）：
  - **规则 1（CC / 单目标高频攻击）**：同一 `(site, uid, target_key)` 在 `WindowSec` 内累计 `sum(conns) >= CcConnThreshold`（默认 2,000 次/分钟）。
  - **规则 2（扫描行为）**：同一 `(site, uid)` 在 `WindowSec` 内访问不同 `(target_ip_or_host, port)` 数 `>= ScanTargetThreshold`（默认 300 个/分钟）。
- **去重与通知**：命中后按 `(rule, site, uid, target_key)` 冷却 `CooldownSec`（默认 300 秒）避免刷屏；同时异步写入 ClickHouse `anomalies` 表，并异步推送至：
  - 通用 JSON Webhook（`WebhookUrl`），方便对接面板自动封禁/飞书/钉钉/企业微信；
  - 可选原生 Telegram Bot API（`TelegramBotToken` + `TelegramChatId`），直接推送可读中文警报（含站点、节点、UID、用户 IP、目标、1 分钟连接数/流量）。

### 6.4 查询 API 与内嵌单页 Web 排查台
- **认证**：`/api/v1/*`（除 `/api/v1/ingest` 和 `/healthz`）与 Web 页面采用 HTTP Session Cookie 登录（`POST /api/v1/auth/login` 验证 `Username`/`Password`，签发 `HttpOnly + SameSite=Strict` HMAC 会话 Cookie；同时兼容 `X-Admin-Token` 头给自动化脚本调用）。
- **防 SQL 注入**：所有 ClickHouse 查询参数统一通过 ClickHouse HTTP 参数化查询（`param_<name>=...` + `{name:Type}` 占位符）传递，严禁字符串拼接用户输入。
- **核心接口**：
  1. `GET /api/v1/logs`：
     - 过滤条件：`start_ms`, `end_ms`（必填，默认近 1 小时，防无时间全表扫），`site`, `node_id`, `uid`, `client_ip`（支持单个 IP 或 CIDR 如 `39.144.0.0/16`）, `net`, `host`（支持子串/后缀匹配）, `target_ip`（支持单 IP 或 CIDR）, `port`, `min_conns`。
     - 排序：`sort_by` ∈ `{started_at, duration_ms, up, down, conns}`，`sort_dir` ∈ `{desc, asc}`，分页 `page`, `page_size`（默认 50，上限 500）。
     - 返回：`{ summary: { total_rows, total_conns, total_up, total_down }, items: [...], sites: [...] }`（顶部汇总条直接与截图一致：`共 N 条，上行 X，下行 Y`）。
  2. `GET /api/v1/forensics`（**一键通报反查**）：
     - 输入：`start_ms`, `end_ms`, `target_ip` 和/或 `host`（至少填其一），可选 `port`, `site`, `node_id`。
     - 返回按 `total_conns DESC` 排序的嫌疑用户聚合表：`site, uid, node_ids, client_ips, hit_rows, total_conns, total_up, total_down, first_seen_ms, last_seen_ms, sample_hosts`。
  3. `GET /api/v1/stats`：
     - 基于 `mv_user_hourly` 与 `mv_target_hourly` 极速返回：选定时间段（近 24h / 7d）的小时级流量与连接趋势、TOP 20 高连接/高流量用户、TOP 20 高频目标 IP/域名，以及 `r2bx-auditd` 实时健康状态（当前写入速率、各节点上报丢包数、WAL 积压字节数）。
  4. `GET /api/v1/anomalies`：查询历史触发的异常告警列表。
  5. `GET /api/v1/logs/export`：按当前筛选条件流式导出 CSV（上限 `MaxExportRows`，默认 100,000 行）。
  6. `GET /metrics`：Prometheus 文本格式指标（供 Grafana / 监控采集）。
- **内嵌 Web 排查台**：
  - 纯原生轻量 HTML + CSS + JS 单文件/静态资源通过 `include_str!` 打包进 `r2bx-auditd` 单二进制，**零 Node.js 运行时、零外部 CDN 依赖**。
  - 3 个核心标签页：
    - **访问明细**：完整复刻参考截图风格与字段（开始时间、持续时间、站点、节点 ID、用户 ID、用户 IP、协议、访问地址、目标 IP、上行、下行；折叠条带 `×N` 红色徽章），支持表头排序、点 UID/用户 IP/目标 IP 一键下钻过滤、顶部汇总栏、CSV 导出。
    - **通报反查**：专门给收到攻击通报时用——支持一键切换 UTC / 北京时间输入、粘贴目标 IP 或域名，毫秒级列出嫌疑 UID 排行，点击任意嫌疑人直接跳转该时段详细记录。
    - **统计与告警**：小时趋势图、TOP 异常用户与目标榜、近期 CC/扫描告警记录、采集健康仪表盘（写入速率、节点丢包、WAL 积压）。

---

## 7. ClickHouse 表结构、索引与冷热存储设计

文件位置：`deploy/auditd/schema.sql`

### 7.1 主明细表 `access_logs`

```sql
CREATE DATABASE IF NOT EXISTS r2bx_audit;

CREATE TABLE IF NOT EXISTS r2bx_audit.access_logs
(
    started_at  DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
    duration_ms UInt32               CODEC(T64, ZSTD(1)),
    site        LowCardinality(String),
    node_id     UInt32               CODEC(T64, ZSTD(1)),
    uid         UInt32               CODEC(T64, ZSTD(1)),
    client_ip   IPv6                 CODEC(ZSTD(1)),
    net         Enum8('tcp' = 1, 'udp' = 2),
    proto       LowCardinality(String),
    host        String               CODEC(ZSTD(1)),
    port        UInt16               CODEC(T64, ZSTD(1)),
    target_ip   IPv6                 CODEC(ZSTD(1)),
    up          UInt64               CODEC(T64, ZSTD(1)),
    down        UInt64               CODEC(T64, ZSTD(1)),
    conns       UInt32               CODEC(T64, ZSTD(1)),
    out         Enum8('direct' = 1, 'relay' = 2),

    INDEX idx_uid       uid       TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_client_ip client_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host_tok  host      TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(started_at)
ORDER BY (toStartOfHour(started_at), target_ip, host, site, uid, started_at)
TTL toDateTime(started_at) + INTERVAL 30 DAY DELETE
SETTINGS index_granularity = 8192, ttl_only_drop_parts = 1;
```

**索引与存储关键设计说明**：
- **IPv4 统一映射存储**：IPv4 以 IPv4-mapped IPv6（`::ffff:a.b.c.d`）存入 `IPv6` 列，前端展示与查询 API 自动剥离 `::ffff:` 还原标准 IPv4，并支持 IPv4/IPv6 CIDR（`isIPAddressInRange`）查询。缺失 `target_ip` 统一存 `::`，展示为空。
- **整分区秒删**：`ttl_only_drop_parts = 1` + 按天分区，每天自动 `DROP` 过期分区，零后台 Merge IO 抖动。
- **单行压缩**：实测结构化编码后 ~18–25 B/行，90 TB/天（2.2–2.5 亿行/天）仅 **4.5–6.5 GB/天**，30 天 **140–200 GB**。

### 7.2 实时物化视图（10 ms 级统计大盘）

```sql
CREATE TABLE IF NOT EXISTS r2bx_audit.user_hourly
(
    hour      DateTime('UTC'),
    site      LowCardinality(String),
    uid       UInt32,
    rows      UInt64,
    conns     UInt64,
    up        UInt64,
    down      UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, site, uid)
TTL hour + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS r2bx_audit.mv_user_hourly
TO r2bx_audit.user_hourly AS
SELECT
    toStartOfHour(started_at) AS hour,
    site,
    uid,
    count()    AS rows,
    sum(conns) AS conns,
    sum(up)    AS up,
    sum(down)  AS down
FROM r2bx_audit.access_logs
GROUP BY hour, site, uid;

CREATE TABLE IF NOT EXISTS r2bx_audit.target_hourly
(
    hour      DateTime('UTC'),
    target_ip IPv6,
    host      String,
    rows      UInt64,
    conns     UInt64,
    up        UInt64,
    down      UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, target_ip, host)
TTL hour + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS r2bx_audit.mv_target_hourly
TO r2bx_audit.target_hourly AS
SELECT
    toStartOfHour(started_at) AS hour,
    target_ip,
    host,
    count()    AS rows,
    sum(conns) AS conns,
    sum(up)    AS up,
    sum(down)  AS down
FROM r2bx_audit.access_logs
GROUP BY hour, target_ip, host;
```

### 7.3 异常告警表 `anomalies`

```sql
CREATE TABLE IF NOT EXISTS r2bx_audit.anomalies
(
    detected_at DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
    rule        LowCardinality(String),
    site        LowCardinality(String),
    node_id     UInt32,
    uid         UInt32,
    client_ip   IPv6,
    target_ip   IPv6,
    host        String,
    port        UInt16,
    metric_val  UInt64,
    window_sec  UInt16,
    detail      String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(detected_at)
ORDER BY (detected_at, site, uid)
TTL toDateTime(detected_at) + INTERVAL 90 DAY DELETE;
```

### 7.4 可选冷热分层模板（`deploy/auditd/storage_s3_r2.xml.example`）
提供现成的 ClickHouse `storage_configuration` 模板：最近 7 天热数据保留本地 NVMe，第 7–90 天自动 `MOVE TO VOLUME 'cold_s3'`（支持 Cloudflare R2 / AWS S3 / MinIO），第 90 天 `DELETE`。默认关闭（纯本地 30 天 TTL），按需启用即可。

---

## 8. 运维与部署交付物（`deploy/auditd/`）

1. `deploy/auditd/schema.sql`：ClickHouse 建库建表与物化视图脚本（自动挂载到 ClickHouse 初始化目录 `/docker-entrypoint-initdb.d/`）。
2. `deploy/auditd/docker-compose.yml`：一键拉起 ClickHouse + `r2bx-auditd`（含内存上限保护、WAL 卷挂载、健康检查）。
3. `deploy/auditd/auditd.example.json`：完整带注释的服务端示例配置。
4. `deploy/auditd/r2bx-auditd.service`：裸机 systemd 服务配置（适合不想用 Docker 直接跑单二进制）。
5. `deploy/auditd/storage_s3_r2.xml.example`：可选 7 天热 / 90 天冷分层配置模板。
6. `deploy/auditd/README.md`：部署步骤、Nginx/Caddy TLS 反代建议、节点 `config.json` 接入示例、常见通报反查流程与容量规划。

---

## 9. 留给实施阶段的工程细节（Left to the Builder）

以下实现细节由实施阶段自行定夺，无需回问需求方：
- `r2bx-auditd` 内部模块划分、Axum 路由组织、具体依赖版本选择（如 `axum`, `zstd`, `hmac`/`subtle` 等，保持零重型 ORM，ClickHouse 直连使用 `reqwest`）。
- RowBinary 编码器与 ClickHouse 类型的单元测试覆盖，以及本地端到端集成测试（mock ClickHouse HTTP endpoint + 真实 `r2bx-auditd` + 真实 `r2bx-common::auditlog`）。
- 节点端 `UdpAuditTracker` 的具体 LRU/淘汰实现细节及 QUIC SNI 回填接口签名。
- Web UI 的视觉细节、响应式排版、错误提示与快捷时间按钮（如 15 分钟 / 1 小时 / 6 小时 / 24 小时 / 7 天）。
- 进程关闭时内存批次与 WAL 的刷盘顺序与具体超时常量微调。
