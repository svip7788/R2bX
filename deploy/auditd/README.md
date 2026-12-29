# R2bX 独立访问审计日志服务器部署指南（`r2bx-auditd` + ClickHouse）

专为 **90 TB/天（~2.2 亿条连接/天）及以上** 代理节点集群设计的独立审计日志网关、实时异常告警引擎与极速通报反查后台。

## 推荐服务器配置（90 TB/天）
- **CPU / 内存**：4C 8G ~ 8C 16G
- **磁盘**：300~500 GB NVMe SSD（保留 30 天全量明细仅需 ~150~220 GB；如需 90 天可挂载 `storage_s3_r2.xml.example` 自动转存 Cloudflare R2 / S3）
- **带宽**：百兆口即可（全网 90 TB/天经 Zstd 压缩后总上报带宽仅约 ~1 Mbps）

## 快速部署

1. 在独立日志服务器上运行一键脚本（自动拉起 ClickHouse、初始化表/物化视图、安装 `r2bx-auditd` systemd 服务并生成强随机 Token）：
   ```bash
   bash install-auditd.sh --port 9100 --retention-days 30
   ```
2. 建议前挂 Caddy / Nginx 提供 HTTPS（HTTP/2）：
   ```caddy
   audit.example.com {
       reverse_proxy 127.0.0.1:9100
   }
   ```
3. 在 **Xboard-pro 后台 → 服务器管理 → 机器设置** 中填入：
   - 节点上报地址：`https://audit.example.com/api/v1/ingest`
   - 节点上报 Token：`IngestTokens[0]`
   - 日志查询地址：`https://audit.example.com`
   - 日志查询密钥：`Web.AdminToken`
4. 在 **Xboard-pro 后台 → 服务器管理** 勾选任意单台或批量 R2bX 机器，点击「开启访问日志」，**1 秒热生效、不重启不掉线**，日志流量由 R2bX 节点直连日志机，完全不经站点服务器。

## 独立节点本地配置方式（非 Xboard-pro 机器模式）
在 `/etc/R2bX/config.json` 顶层添加：
```json
{
  "AccessLog": {
    "Enable": true,
    "Endpoints": ["https://audit.example.com/api/v1/ingest"],
    "Token": "你的 IngestToken",
    "FoldThreshold": 20,
    "IgnoreHosts": []
  }
}
```

## 风险榜和规律低流量账号

### 升级顺序与兼容性

先升级 `r2bx-auditd`，再逐步升级节点。沿用原有配置和 ClickHouse 表，无须清理历史数据。旧节点仍可上报。旧版规则的告警保留原文，标为待复核，不参与新评分。历史回放只做比较，不会把旧告警改成新告警。

新版节点约每 5 秒采集一次 TCP、UDP 字节增量，首段通常为 5 到 10 秒。增量仅用于实时检测，不写入访问明细。会话结束时仍保留完整连接记录，避免重复计算连接数和上下行。每个上报通道最多跟踪 65,536 个活跃会话。采样满载时保留普通完整记录，上传检测可能漏报。网关在单进程内按请求体摘要记住近 10 分钟已接收的批次，最多 65,536 批，写入队列拒绝的批次不参与检测。网关重启或多个独立网关之间不共享此状态。

### 如何理解评分

网关按站点和 UID 区分账号。默认窗口为 60 秒，同一规则按独立时间窗口计分，取最高一项。分数用于确定审核顺序。70 分起为高危，35 分起为中危，低于 35 分为关注。页面展示前 30 个账号和最近 20 条告警，人数和事件数取全量统计。访问流量按连接开始时刻的整点汇总，告警按触发时刻计算。

| 行为 | 1 个时段 | 2 个时段 | 3 个时段 | ≥4 个时段 |
|---|---:|---:|---:|---:|
| 单目标多端口探测 | 55 | 75 | 85 | 95 |
| 集中高频短连接、批量服务探测 | 40 | 55 | 70 | 80 |
| TCP、UDP 高上行 | 20 | 35 | 45 | 50 |
| 疑似连通性检测、重试等弱信号 | 15 | 15 | 15 | 15 |

- 高频连接按同一主机和端口统计，关注不超过 10 秒的 TCP 连接，结合有效响应、节点分布和目标用途判断。分散且相似的测速流量会被过滤。邮件端口反复重连仅供复核。连接数不能直接证明 HTTP 请求次数。
- 扫描只统计已记录的低下行短 TCP 连接。普通网页端口的批量连接需要额外的同网段、直连 IP 和低数据量证据。单目标多端口和跨目标批量访问分别判断，展示命中数和节点分布。
- 旧节点只采用完全落在检测窗口内的记录。新节点的增量与对应的完整记录不会叠加。默认 TCP 上行门槛为 512 MiB 且至少 100 个连接，UDP 上行门槛取配置值与 300 MiB 的较小值。两者还需上行超过保守估计的下行上界 8 倍。时间片边界采取保守统计，可能少计。高上行本身不能证明攻击。
- 告警详情显示贡献较大的目标和节点，以及各自占比。多个目标权重相同的场景只展示一个代表样本。关注类规则 `probe_watch` 和 `other_watch` 不推送外部通知。

### 规律低流量排查

在仪表板选择站点，点击“排查规律低流量账号”。管理接口为 `GET /api/v1/regular-accounts?days=3&max_mib=5`，可选 `site` 参数。按北京时间最近 3 或 7 个完整自然日统计。每日上下行合计上限可选 1、5、10 MiB。候选必须每天有连接，站点每天 24 小时均有汇总，每个账号每日明细流量和连接数必须与小时汇总一致。今天不计入规律和展示总量，但今天的流量若已超限也会排除。

同一 UID 和来源 IP 在统计期至查询时刻出现于多个站点时，排除涉及的站点和账号，防止只看到某个域名下的少量流量。此检查在站点筛选前进行，不合并不同站点的数据。共用 IP 可能让不同用户被一并排除，变更 IP 也可能漏掉关联。规律和跨站检查按天数缓存 30 分钟，跨日失效。每次查询都会重新核对入选账号的小时汇总，完整日数据发生变化时暂不展示该账号。

审计服务只能看到已上报的连接，未开启审计的节点、过滤的域名和未结束的会话可能造成缺漏。处理前请核对面板所有倍率的每日用量。“导出全部 CSV”保存本次查询的全部分页结果，流量单位为字节。修改筛选条件后需重新查询。

- **固定时段**要求每天的连接开始时间落在同一段跨度不超过 15 分钟的时间内，也可每天重复出现 2 到 4 个这样的时段，时段之间至少间隔 60 分钟。
- **周期访问**按建连时间去重到分钟，每天至少 5 个不同分钟，典型间隔不短于 5 分钟。每天至少 80% 的相邻间隔接近同一周期，允许 1 至 3 分钟偏差。
- 同一站点内按节点 ID 求各日交集。参考域名占比仅用于辅助判断，正常浏览和客户端测速均可能命中。定时任务、自动检测、间歇使用都可能入选。报告不参与风险评分、外部告警或自动处置。

### 只读回放

以下示例使用默认 60 秒窗口，按会话结束时间排序，预热一小时。输入为现有 `access_logs` 的 15 列 RowBinary，列顺序与 `schema.sql` 一致。在有数据库读取权限的主机上执行。大范围回放可按时间顺序分段输出到同一进程，以保留窗口和冷却状态。

```bash
set -euo pipefail
end_ms=$(($(date +%s) * 1000))
start_ms=$((end_ms - 3600000))
docker exec r2bx-clickhouse clickhouse-client --readonly=1 --max_threads=4 \
  --max_bytes_before_external_sort=536870912 --query "
    SELECT started_at,duration_ms,site,node_id,uid,client_ip,net,proto,
           host,port,target_ip,up,down,conns,out
    FROM r2bx_audit.access_logs
    PREWHERE started_at >= fromUnixTimestamp64Milli($((start_ms-3660000)))
         AND started_at < fromUnixTimestamp64Milli($end_ms)
    WHERE toUnixTimestamp64Milli(started_at)+duration_ms >= $((start_ms-3600000))
      AND toUnixTimestamp64Milli(started_at)+duration_ms < $end_ms
    ORDER BY toUnixTimestamp64Milli(started_at)+duration_ms, node_id, uid, started_at
    FORMAT RowBinary" |
  r2bx-auditd replay --config /etc/r2bx-auditd/auditd.json \
    --from-ms "$start_ms" --to-ms "$end_ms"
```

默认输出匿名统计，增加 `--accounts` 才会输出站点和 UID。回放使用估算的会话结束时间模拟批次到达。历史明细没有每个时段的真实字节增量、失败连接或原始上报延迟，无法还原实时峰值。告警数量变化只能衡量筛查范围，不能直接当作误报率。
