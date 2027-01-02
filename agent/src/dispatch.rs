use crate::{
    config::Config,
    proto::{Batch, Event, ingest_client::IngestClient},
};
use anyhow::{Result, bail};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use tokio::{
    sync::mpsc,
    time::{self, Duration, Instant},
};
use tonic::{Code, transport::Channel};
use tracing::{info, warn};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const HEARTBEAT: Duration = Duration::from_secs(10);
const MAX_BATCH: usize = 256;

#[derive(Default)]
pub struct Counters {
    received: AtomicU64,
    lost: AtomicU64,
    discarded: AtomicU64,
    transmitted: AtomicU64,
}

impl Counters {
    pub fn enqueue(&self, tx: &mpsc::Sender<Event>, event: Option<Event>) {
        self.received.fetch_add(1, Relaxed);
        if event.is_none_or(|e| tx.try_send(e).is_err()) {
            self.discarded.fetch_add(1, Relaxed);
        }
    }

    pub fn kernel_loss(&self, count: u64) {
        self.lost.store(count, Relaxed);
    }

    pub fn unconfirmed(&self) -> u64 {
        self.received
            .load(Relaxed)
            .saturating_sub(self.transmitted.load(Relaxed))
            .saturating_sub(self.discarded.load(Relaxed))
    }

    fn snapshot(&self, batch: &mut Batch, queued: usize, uptime: Duration) {
        let lost = self.lost.load(Relaxed);
        batch.observed = self.received.load(Relaxed) + lost;
        batch.dropped = self.discarded.load(Relaxed) + lost;
        batch.transmitted = self.transmitted.load(Relaxed);
        batch.queued = queued as u32;
        batch.uptime = uptime.as_secs();
    }
}

fn report(batch: &Batch, connected: bool) {
    info!(
        connected,
        version = VERSION,
        observed = batch.observed,
        transmitted = batch.transmitted,
        dropped = batch.dropped,
        queued = batch.queued,
        capacity = batch.capacity,
        uptime = batch.uptime,
        "dispatcher"
    );
}

fn backoff(failures: u32) -> Duration {
    Duration::from_millis(250 << failures.min(5))
}

async fn publish(client: &mut IngestClient<Channel>, batch: &Batch) -> Result<(), Code> {
    match time::timeout(Duration::from_secs(6), client.publish(batch.clone())).await {
        Ok(Ok(response)) if response.get_ref().accepted as usize <= batch.events.len() => Ok(()),
        Ok(Ok(_)) => Err(Code::DataLoss),
        Ok(Err(status)) => Err(status.code()),
        Err(_) => Err(Code::DeadlineExceeded),
    }
}

pub async fn deliver(
    config: &Config,
    counters: &Counters,
    rx: mpsc::Receiver<Event>,
) -> Result<()> {
    let mut client =
        IngestClient::new(config.endpoint.connect_lazy()).max_decoding_message_size(1024);
    deliver_with(config, counters, rx, async |batch: &Batch| {
        publish(&mut client, batch).await
    })
    .await
}

async fn deliver_with(
    config: &Config,
    counters: &Counters,
    mut rx: mpsc::Receiver<Event>,
    mut send: impl AsyncFnMut(&Batch) -> Result<(), Code>,
) -> Result<()> {
    let start = Instant::now();
    let mut next = start;
    let mut batch = Batch {
        agent: config.agent.clone(),
        host: config.host.clone(),
        version: VERSION.into(),
        capabilities: vec![
            "exec".into(),
            "exit".into(),
            "creator".into(),
            "tcp4".into(),
            "tcp6".into(),
            "tcp-outcome".into(),
        ],
        capacity: config.capacity as u32,
        ..Default::default()
    };
    if !config.containers.is_empty() {
        batch.capabilities.push("cgroup-map".into());
    }
    if config.cgroup_root.is_some() {
        batch.capabilities.push("container-id".into());
    }

    loop {
        batch.events.clear();
        // A closed channel is the shutdown barrier. Drain all enqueued events
        // before reporting counters one final time to the backend.
        let done = tokio::select! {
            n = rx.recv_many(&mut batch.events, MAX_BATCH) => n == 0,
            _ = time::sleep_until(next) => false,
        };
        let mut failures = 0u32;
        loop {
            counters.snapshot(&mut batch, rx.len(), start.elapsed());
            match send(&batch).await {
                Ok(()) => {
                    counters
                        .transmitted
                        .fetch_add(batch.events.len() as u64, Relaxed);
                    if Instant::now() >= next || failures != 0 || done {
                        report(&batch, true);
                        next = Instant::now() + HEARTBEAT;
                    }
                    break;
                }
                Err(Code::InvalidArgument) if !batch.events.is_empty() => {
                    counters
                        .discarded
                        .fetch_add(batch.events.len() as u64, Relaxed);
                    warn!(
                        count = batch.events.len(),
                        "batch rejected by server; check clock and schema"
                    );
                    break;
                }
                Err(
                    code @ (Code::PermissionDenied
                    | Code::Unauthenticated
                    | Code::InvalidArgument
                    | Code::Unimplemented
                    | Code::DataLoss),
                ) => {
                    bail!(
                        "ingestion rejected ({code:?}); check certificate, identity and API version"
                    );
                }
                Err(code) => {
                    report(&batch, false);
                    let delay = backoff(failures);
                    warn!(?code, ?delay, "publish failed; retrying same event IDs");
                    time::sleep(delay).await;
                    failures = failures.saturating_add(1);
                }
            }
        }
        if done {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::transport::Endpoint;

    #[test]
    fn bounded_buffer_and_loss_accounting() {
        let (tx, mut rx) = mpsc::channel(1);
        let counts = Counters::default();
        counts.enqueue(
            &tx,
            Some(Event {
                id: "first".into(),
                ..Default::default()
            }),
        );
        counts.enqueue(&tx, Some(Event::default()));
        counts.enqueue(&tx, None);
        counts.kernel_loss(7);
        let mut batch = Batch::default();
        counts.snapshot(&mut batch, rx.len(), Duration::from_secs(3));
        assert_eq!(
            (batch.observed, batch.dropped, batch.queued, batch.uptime),
            (10, 9, 1, 3)
        );
        assert_eq!(counts.unconfirmed(), 1);
        assert_eq!(rx.try_recv().unwrap().id, "first");
    }

    #[tokio::test]
    async fn failed_connection_does_not_acknowledge() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            Endpoint::from_shared(format!("http://{}", socket.local_addr().unwrap())).unwrap();
        drop(socket);
        let mut client = IngestClient::new(endpoint.connect_lazy());
        assert!(publish(&mut client, &Batch::default()).await.is_err());
        assert!(backoff(2) > backoff(1));
        assert_eq!(backoff(1000), Duration::from_secs(8));
    }

    #[tokio::test]
    async fn retry_preserves_ids_and_shutdown_flushes_counters() {
        let config = Config {
            agent: "worker".into(),
            host: "host".into(),
            capacity: 1,
            endpoint: Endpoint::from_static("https://localhost:9443"),
            containers: Default::default(),
            cgroup_root: None,
        };
        let counts = Counters::default();
        let (tx, rx) = mpsc::channel(1);
        counts.enqueue(
            &tx,
            Some(Event {
                id: "retry".into(),
                ..Default::default()
            }),
        );
        drop(tx);
        let mut ids = Vec::new();
        let mut last_transmitted = 0;
        deliver_with(&config, &counts, rx, async |batch: &Batch| {
            last_transmitted = batch.transmitted;
            if let Some(record) = batch.events.first() {
                ids.push(record.id.clone());
                if ids.len() == 1 {
                    return Err(Code::Unavailable);
                }
            }
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(ids, ["retry", "retry"]);
        assert_eq!(last_transmitted, 1);
        assert_eq!(counts.unconfirmed(), 0);
    }

    #[tokio::test]
    async fn heartbeat_names_the_container_sources() {
        for (cgroup_root, labels, expected) in [
            (None, false, &[][..]),
            (Some("/sys/fs/cgroup".into()), false, &["container-id"]),
            (None, true, &["cgroup-map"]),
        ] {
            let mut config = Config {
                agent: "worker".into(),
                host: "host".into(),
                capacity: 1,
                endpoint: Endpoint::from_static("https://localhost:9443"),
                containers: Default::default(),
                cgroup_root,
            };
            if labels {
                config.containers.insert(1, "data".into());
            }
            let (tx, rx) = mpsc::channel(1);
            drop(tx);
            let mut sent = Vec::new();
            deliver_with(&config, &Counters::default(), rx, async |batch: &Batch| {
                sent = batch.capabilities.clone();
                Ok(())
            })
            .await
            .unwrap();
            assert_eq!(&sent[6..], expected);
        }
    }

    // Only compiled into the test target. Run against an isolated test server.
    #[tokio::test]
    #[ignore = "requires a dedicated mTLS integration server"]
    async fn publish_fixture() {
        let config = Config::load().unwrap();
        let counters = Counters::default();
        let (tx, rx) = mpsc::channel(config.capacity);
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let attempt = uuid::Uuid::new_v4().to_string();
        for kind in ["exec", "connect", "outcome"] {
            let mut event = Event {
                id: uuid::Uuid::new_v4().to_string(),
                schema_version: 1,
                r#type: kind.into(),
                timestamp_ms: at,
                pid: 40001,
                process: "sentinel-test".into(),
                ..Default::default()
            };
            if kind != "exec" {
                event.protocol = "tcp".into();
                event.dst = "203.0.113.42".into();
                event.dport = 9876;
                event.state = "SYN_SENT".into();
            }
            match kind {
                "connect" => event.id = attempt.clone(),
                "outcome" => {
                    event.attempt_id = attempt.clone();
                    event.state = "CLOSE".into();
                }
                _ => {}
            }
            counters.enqueue(&tx, Some(event));
        }
        drop(tx);
        time::timeout(Duration::from_secs(12), deliver(&config, &counters, rx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(counters.transmitted.load(Relaxed), 3);
        assert_eq!(counters.unconfirmed(), 0);
    }
}
