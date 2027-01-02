use crate::{cgroup::Resolver, dispatch::Counters, event, platform::HOOKS, proto::Event};
use anyhow::{Context, Result, bail};
use aya::{
    Ebpf, include_bytes_aligned,
    maps::{Map, MapData, RingBuf},
    programs::TracePoint,
};
use rustix::{
    mm::{MapFlags, ProtFlags, mmap, munmap},
    thread::{CapabilitySet, CapabilitySets, set_capabilities, set_no_new_privs},
};
use std::{
    ffi::c_void,
    os::fd::AsFd,
    ptr::null_mut,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};
use tokio::{
    io::unix::AsyncFd,
    sync::mpsc,
    time::{self, Duration},
};
use tracing::info;

const OBJECT: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/events.o"));

/// The kernel's count of records that did not fit in the ring, mapped read-only.
/// Before Linux 5.19 map lookups need a capability when unprivileged BPF is
/// disabled, which is a common default, and the sensor has dropped them all.
struct Lost(*mut c_void);

impl Lost {
    fn map(fd: impl AsFd) -> Result<Self> {
        // SAFETY: A fresh mapping chosen by the kernel aliases no Rust memory.
        let page = unsafe {
            mmap(
                null_mut(),
                size_of::<u64>(),
                ProtFlags::READ,
                MapFlags::SHARED,
                fd,
                0,
            )
        };
        Ok(Self(page.context("cannot map LOST")?))
    }

    fn count(&self) -> u64 {
        // SAFETY: The page outlives self and starts with the only array element,
        // which the probes update atomically.
        unsafe { AtomicU64::from_ptr(self.0.cast()) }.load(Relaxed)
    }
}

impl Drop for Lost {
    fn drop(&mut self) {
        // SAFETY: Unmaps exactly what map() created. No reference to it escapes.
        let _ = unsafe { munmap(self.0, size_of::<u64>()) };
    }
}

pub struct Capture {
    programs: Ebpf,
    ring: AsyncFd<RingBuf<MapData>>,
    lost: Lost,
}

impl Capture {
    pub fn attach(short: bool) -> Result<Self> {
        let mut programs = Ebpf::load(OBJECT)
            .context("cannot load BPF object; check capabilities and memory limits")?;
        let map = RingBuf::try_from(programs.take_map("EVENTS").context("missing EVENTS")?)?;
        // SAFETY: RingBuf owns its MapData FD. We only consume records, never
        // close the FD or replace the map while it is registered with Tokio.
        let ring = unsafe { AsyncFd::register_with_interest(map, tokio::io::Interest::READABLE) }
            .map_err(std::io::Error::from)?;
        let Some(Map::Array(lost)) = programs.map("LOST") else {
            bail!("missing LOST")
        };
        let lost = Lost::map(lost.fd())?;
        for (group, name, probe) in HOOKS {
            let selected = if short && probe == "on_fork" {
                "on_fork_short"
            } else {
                probe
            };
            let hook: &mut TracePoint = programs
                .program_mut(selected)
                .context("missing probe")?
                .try_into()?;
            hook.load()
                .with_context(|| format!("kernel rejected {selected}"))?;
            hook.attach(group, name)
                .with_context(|| format!("cannot attach {group}/{name}"))?;
        }
        // The current-thread runtime has not spawned DNS or connection workers yet.
        // Retain links and map FDs, but drop the ability to load new programs.
        set_no_new_privs(true)?;
        let empty = CapabilitySet::empty();
        set_capabilities(
            None,
            CapabilitySets {
                effective: empty,
                permitted: empty,
                inheritable: empty,
            },
        )?;
        info!(
            version = env!("CARGO_PKG_VERSION"),
            "tracepoints attached, capabilities dropped"
        );
        Ok(Self {
            programs,
            ring,
            lost,
        })
    }

    pub async fn run(
        mut self,
        resolver: &mut Resolver,
        tx: mpsc::Sender<Event>,
        counters: &Counters,
    ) -> Result<()> {
        let session = uuid::Uuid::new_v4().simple().to_string();
        let mut interval = time::interval(Duration::from_secs(1));
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = interrupt.recv() => break,
                _ = interval.tick() => counters.kernel_loss(self.lost.count()),
                result = self.ring.readable_mut() => {
                    let mut guard=result?;
                    for _ in 0..256 {
                        let Some(record)=guard.get_inner_mut().next() else {
                            guard.clear_ready();
                            break;
                        };
                        counters.enqueue(&tx,event::decode(&record,&session,resolver));
                    }
                }
            }
            // Let the sender run even with a constantly readable ring.
            tokio::task::yield_now().await;
        }
        drop(self.programs);
        while let Some(record) = self.ring.get_mut().next() {
            counters.enqueue(&tx, event::decode(&record, &session, resolver));
        }
        counters.kernel_loss(self.lost.count());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_object_has_expected_abi() {
        let object = aya_obj::Object::parse(OBJECT).unwrap();
        for name in HOOKS.iter().map(|h| h.2).chain(["on_fork_short"]) {
            assert!(object.programs.contains_key(name), "{name}");
        }
        assert_eq!(object.maps["EVENTS"].max_entries(), 1 << 22);
        assert_eq!(object.maps["CREATORS"].max_entries(), 65536);
        assert_eq!(object.maps["LOST"].value_size(), 8);
    }
}
