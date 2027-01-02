mod capture;
mod cgroup;
mod config;
mod dispatch;
mod event;
mod platform;
mod proto {
    tonic::include_proto!("sentinel.v1");
}

use anyhow::{Result, bail};
use tokio::{
    sync::mpsc,
    time::{Duration, timeout},
};
use tracing::info;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .init();
    let check = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [arg] if arg == "--check" => true,
        [arg] if arg == "--version" => {
            println!("sentinel-agent {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        _ => bail!("usage: sentinel-agent [--check | --version]"),
    };
    let short = platform::check()?;
    if check {
        info!(
            short,
            "preflight passed; kernel verifier and attachment not tested"
        );
        return Ok(());
    }
    let config = config::Config::load()?;
    let capture = capture::Capture::attach(short)?;
    let mut resolver = cgroup::Resolver::new(config.cgroup_root.clone(), config.containers.clone());
    let counters = dispatch::Counters::default();
    let (tx, rx) = mpsc::channel(config.capacity);
    let work = dispatch::deliver(&config, &counters, rx);
    tokio::pin!(work);
    tokio::select! {
        result = capture.run(&mut resolver,tx,&counters) => result?,
        result = &mut work => return result,
    }
    if let Ok(result) = timeout(Duration::from_secs(6), work).await {
        result
    } else {
        bail!(
            "shutdown deadline exceeded; {} records unconfirmed",
            counters.unconfirmed()
        );
    }
}
