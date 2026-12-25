CREATE DATABASE IF NOT EXISTS r2bx_audit;

-- 1. Main per-connection access log table (tuned for 200M-300M+ rows/day on single-node NVMe)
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

-- 2. Hourly per-user rollup (powers 10ms anomaly dashboard & top user stats)
CREATE TABLE IF NOT EXISTS r2bx_audit.user_hourly
(
    hour  DateTime('UTC'),
    site  LowCardinality(String),
    uid   UInt32,
    rows  UInt64,
    conns UInt64,
    up    UInt64,
    down  UInt64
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

-- 3. Hourly per-target rollup (per-site isolated; spots attacked targets / top websites in 10ms)
CREATE TABLE IF NOT EXISTS r2bx_audit.target_hourly
(
    hour      DateTime('UTC'),
    site      LowCardinality(String),
    target_ip IPv6,
    host      String,
    rows      UInt64,
    conns     UInt64,
    up        UInt64,
    down      UInt64
)
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(hour)
ORDER BY (hour, site, target_ip, host)
TTL hour + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS r2bx_audit.mv_target_hourly
TO r2bx_audit.target_hourly AS
SELECT
    toStartOfHour(started_at) AS hour,
    site,
    target_ip,
    host,
    count()    AS rows,
    sum(conns) AS conns,
    sum(up)    AS up,
    sum(down)  AS down
FROM r2bx_audit.access_logs
GROUP BY hour, site, target_ip, host;

-- 4. Real-time anomaly alert history
CREATE TABLE IF NOT EXISTS r2bx_audit.anomalies
(
    detected_at DateTime64(3, 'UTC') CODEC(Delta(8), ZSTD(1)),
    rule        LowCardinality(String),
    site        LowCardinality(String),
    node_id     UInt32               CODEC(T64, ZSTD(1)),
    uid         UInt32               CODEC(T64, ZSTD(1)),
    client_ip   IPv6                 CODEC(ZSTD(1)),
    target_ip   IPv6                 CODEC(ZSTD(1)),
    host        String               CODEC(ZSTD(1)),
    port        UInt16               CODEC(T64, ZSTD(1)),
    metric_val  UInt64               CODEC(T64, ZSTD(1)),
    window_sec  UInt16               CODEC(T64, ZSTD(1)),
    detail      String               CODEC(ZSTD(1))
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(detected_at)
ORDER BY (detected_at, site, uid)
TTL toDateTime(detected_at) + INTERVAL 90 DAY DELETE;
