use crate::cgroup;
use anyhow::{Context, Result, ensure};
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::{env, fs, time::Duration};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

pub type Containers = HashMap<u64, String>;
pub struct Config {
    pub agent: String,
    pub host: String,
    pub capacity: usize,
    pub endpoint: Endpoint,
    pub containers: Containers,
    pub cgroup_root: Option<PathBuf>,
}

fn identifier(input: &str) -> bool {
    (1..=64).contains(&input.len())
        && input
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c))
}

fn containers(input: &str) -> Result<Containers> {
    let mut ids = Containers::new();
    for line in input.lines().filter(|s| !s.trim().is_empty()) {
        let mut pair = line.split_whitespace();
        let id = pair.next().context("missing cgroup ID")?.parse::<u64>()?;
        let name = pair.next().context("missing container name")?;
        ensure!(
            id > 0 && identifier(name) && pair.next().is_none(),
            "invalid cgroup mapping"
        );
        ensure!(
            ids.insert(id, name.to_owned()).is_none(),
            "duplicate cgroup ID"
        );
    }
    Ok(ids)
}

fn tls_target(address: &str) -> Result<Endpoint> {
    let endpoint = Endpoint::from_shared(address.to_owned())?;
    let uri = endpoint.uri();
    ensure!(
        uri.scheme_str() == Some("https")
            && uri.host().is_some()
            && uri.path() == "/"
            && uri.query().is_none()
            && !address.contains('@'),
        "SENTINEL_ENDPOINT must be an HTTPS origin without credentials"
    );
    Ok(endpoint)
}

fn required(key: &'static str) -> Result<String> {
    env::var(key).with_context(|| format!("set {key}"))
}

fn capacity(value: Option<String>) -> Result<usize> {
    let size = value.as_deref().unwrap_or("4096").parse::<usize>()?;
    ensure!(
        (1..=65536).contains(&size),
        "SENTINEL_QUEUE must be 1..65536"
    );
    Ok(size)
}

impl Config {
    pub fn load() -> Result<Self> {
        let agent = required("SENTINEL_AGENT")?;
        let host = required("SENTINEL_HOST")?;
        ensure!(
            identifier(&agent) && identifier(&host),
            "invalid agent or host name"
        );
        let target = tls_target(&required("SENTINEL_ENDPOINT")?)?;
        let key = required("SENTINEL_KEY")?;
        let private = fs::metadata(&key).context("cannot stat agent key")?;
        ensure!(
            private.is_file() && private.permissions().mode() & 0o077 == 0,
            "agent key must be a regular file readable only by its owner (0400 or 0600)"
        );
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(fs::read(required("SENTINEL_CA")?)?))
            .identity(Identity::from_pem(
                fs::read(required("SENTINEL_CERT")?)?,
                fs::read(key)?,
            ));
        let endpoint = target
            .tls_config(tls)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5));
        let containers = env::var_os("SENTINEL_CONTAINERS")
            .map(|path| containers(&fs::read_to_string(path)?))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            agent,
            host,
            endpoint,
            containers,
            cgroup_root: cgroup::root(),
            capacity: capacity(env::var("SENTINEL_QUEUE").ok())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_limits_and_identity() {
        assert!(capacity(None).is_ok());
        for v in ["0", "65537", "-1", ""] {
            assert!(capacity(Some(v.into())).is_err());
        }
        assert!(!identifier("agent\n"));
        assert!(!identifier(&"x".repeat(65)));
        assert!(identifier("node-1"));
        assert!(containers("123 data-1\n123 data-2").is_err());
        assert_eq!(containers("123 data-1").unwrap()[&123], "data-1");
    }

    #[test]
    fn refuses_insecure_or_ambiguous_origins() {
        for target in [
            "http://localhost:1234",
            "https://token@localhost",
            "https://a/?a=1",
            "https://a/path",
        ] {
            assert!(tls_target(target).is_err());
        }
        assert!(tls_target("https://localhost:9443").is_ok());
    }
}
