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
