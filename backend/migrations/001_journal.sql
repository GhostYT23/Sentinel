CREATE TABLE IF NOT EXISTS sentinel_v1 (
    kind LowCardinality(String),
    id String,
    timestamp_ms Int64,
    host LowCardinality(String),
    event_type LowCardinality(String),
    payload String CODEC(ZSTD(3)),
    revision UInt64,
    expires DateTime
)
ENGINE = MergeTree
ORDER BY (kind, timestamp_ms, host, id)
TTL expires DELETE
SETTINGS index_granularity = 4096
