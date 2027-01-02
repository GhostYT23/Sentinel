use crate::{cgroup::Resolver, proto::Event};
use bytemuck::{Pod, Zeroable};
use rustix::time::{ClockId, clock_gettime};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

// Mirrors ebpf/events.c. Pod rejects padding and uninitialized bytes at build time.
#[repr(C)]
#[derive(Clone, Copy, Pod, Zeroable, Default)]
struct Record {
    boot_ns: u64,
    cgroup: u64,
    attempt_ns: u64,
    pid: u32,
    creator: u32,
    comm: [u8; 16],
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
    family: u16,
    kind: u16,
}
const _: () = assert!(size_of::<Record>() == 88);

fn address(family: u16, bytes: [u8; 16]) -> Option<IpAddr> {
    match family {
        2 => Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into()),
        10 => Some(Ipv6Addr::from(bytes).into()),
        _ => None,
    }
}

fn now_ns(clock: ClockId) -> i64 {
    let time = clock_gettime(clock);
    time.tv_sec * 1_000_000_000 + time.tv_nsec
}

/// `session` identifies this run of the sensor. Together with the attempt time and
/// PID it names a connection attempt, so its outcome can refer to it without state.
pub fn decode(bytes: &[u8], session: &str, resolver: &mut Resolver) -> Option<Event> {
    let record = bytemuck::try_pod_read_unaligned::<Record>(bytes).ok()?;
    let boot = now_ns(ClockId::Boottime);
    let at = i64::try_from(record.boot_ns).ok()?;
    if record.pid == 0 || at == 0 || at > boot {
        return None;
    }
    // Rounding only the result keeps an outcome from sorting before its attempt.
    let timestamp_ms = (now_ns(ClockId::Realtime) - (boot - at)) / 1_000_000;
    let kind = match record.kind {
        1 => "exec",
        2 => "exit",
        3 => "connect",
        4 | 5 => "outcome",
        _ => return None,
    };
    // comm is arbitrary bytes; normalize control and non-ASCII characters to prevent
    // invalid names from causing rejection of unrelated records in the same batch.
    let process = record
        .comm
        .into_iter()
        .take_while(|b| *b != 0)
        .map(|b| {
            if (32..=126).contains(&b) {
                char::from(b)
            } else {
                '\u{fffd}'
            }
        })
        .collect();
    let mut event = Event {
        id: Uuid::new_v4().to_string(),
        schema_version: 1,
        r#type: kind.into(),
        timestamp_ms,
        pid: record.pid,
        ppid: (record.creator > 0).then_some(record.creator),
        process,
        container: resolver.resolve(record.cgroup).unwrap_or_default(),
        ..Default::default()
    };
    if record.kind >= 3 {
        let src = address(record.family, record.src)?;
        let dst = address(record.family, record.dst)?;
        if record.dport == 0 || dst.is_unspecified() {
            return None;
        }
        let attempt = format!("c-{session}-{:x}-{:x}", record.attempt_ns, record.pid);
        if record.kind == 3 {
            event.id = attempt;
        } else {
            event.attempt_id = attempt;
        }
        event.protocol = "tcp".into();
        event.state = match record.kind {
            3 => "SYN_SENT",
            4 => "ESTABLISHED",
            _ => "CLOSE",
        }
        .into();
        if !src.is_unspecified() {
            event.src = src.to_string();
        }
        event.dst = dst.to_string();
        event.sport = record.sport.into();
        event.dport = record.dport.into();
    }
    Some(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cgroup::tests::{ID, Tree},
        config::Containers,
    };
    use bytemuck::bytes_of;
    use prost::Message;

    fn decode(bytes: &[u8], resolver: &mut Resolver) -> Option<Event> {
        super::decode(bytes, "session", resolver)
    }

    #[test]
    fn exec_serialization() {
        let mut r = Record {
            boot_ns: 1,
            pid: 7,
            creator: 5,
            kind: 1,
            cgroup: 12,
            ..Default::default()
        };
        r.comm[..4].copy_from_slice(b"foo\n");
        let mut labelled = Resolver::new(None, Containers::from([(12, "worker".into())]));
        let mut unlabelled = Resolver::new(None, Containers::new());
        let e = decode(bytes_of(&r), &mut labelled).unwrap();
        assert_eq!(e.process, "foo\u{fffd}");
        assert_eq!(e.container, "worker");
        assert_eq!(e.ppid, Some(5));
        assert_eq!(Event::decode(e.encode_to_vec().as_slice()).unwrap(), e);
        r.kind = 2;
        let e = decode(bytes_of(&r), &mut unlabelled).unwrap();
        assert_eq!(e.r#type, "exit");
        assert_eq!(e.ppid, Some(5));
        r.creator = 0;
        assert_eq!(decode(bytes_of(&r), &mut unlabelled).unwrap().ppid, None);
        assert!(e.container.is_empty());
    }

    #[test]
    fn container_comes_from_the_cgroup_tree() {
        let tree = Tree::new();
        let cgroup = tree.add(format!("docker-{ID}.scope"));
        let mut resolver = Resolver::new(Some(tree.0.clone()), Containers::new());
        let mut r = Record {
            boot_ns: 1,
            pid: 7,
            kind: 1,
            cgroup,
            ..Default::default()
        };
        let e = decode(bytes_of(&r), &mut resolver).unwrap();
        assert_eq!(e.container, &ID[..12]);
        r.cgroup = u64::MAX;
        let e = decode(bytes_of(&r), &mut resolver).unwrap();
        assert!(e.container.is_empty());
    }

    #[test]
    fn network_families_and_invalid_records() {
        let mut ids = Resolver::new(None, Containers::new());
        assert!(decode(&[0; 87], &mut ids).is_none());
        let mut r = Record {
            kind: 3,
            boot_ns: 1,
            pid: 1,
            family: 2,
            dport: 443,
            ..Default::default()
        };
        assert!(decode(bytes_of(&r), &mut ids).is_none());
        r.dst[..4].copy_from_slice(&[192, 0, 2, 1]);
        let e = decode(bytes_of(&r), &mut ids).unwrap();
        assert_eq!(e.dst, "192.0.2.1");
        assert_eq!(e.dport, 443);
        assert_eq!(e.sport, 0);
        assert_eq!(e.ppid, None);
        r.creator = 42;
        assert_eq!(decode(bytes_of(&r), &mut ids).unwrap().ppid, Some(42));
        r.family = 10;
        r.dst = Ipv6Addr::LOCALHOST.octets();
        assert_eq!(decode(bytes_of(&r), &mut ids).unwrap().dst, "::1");
        r.family = 1;
        assert!(decode(bytes_of(&r), &mut ids).is_none());
        r.kind = 0;
        assert!(decode(bytes_of(&r), &mut ids).is_none());
    }

    #[test]
    fn outcomes_name_their_attempt() {
        let mut ids = Resolver::new(None, Containers::new());
        let mut r = Record {
            kind: 3,
            boot_ns: 1,
            attempt_ns: u64::MAX,
            pid: u32::MAX,
            family: 2,
            dport: 443,
            ..Default::default()
        };
        r.dst[..4].copy_from_slice(&[192, 0, 2, 1]);
        let session = Uuid::max().simple().to_string();
        let mut run = |r: &Record| super::decode(bytes_of(r), &session, &mut ids).unwrap();
        let attempt = run(&r);
        assert!(attempt.id.len() <= 64, "{}", attempt.id);
        assert!(attempt.attempt_id.is_empty());
        for (kind, state) in [(4, "ESTABLISHED"), (5, "CLOSE")] {
            r.kind = kind;
            let outcome = run(&r);
            assert_eq!(outcome.r#type, "outcome");
            assert_eq!(outcome.state, state);
            assert_eq!(outcome.attempt_id, attempt.id);
            assert_ne!(outcome.id, attempt.id);
            assert_eq!((outcome.pid, outcome.dport), (attempt.pid, 443));
        }
        r.kind = 3;
        r.attempt_ns -= 1;
        assert_ne!(run(&r).id, attempt.id);
    }
}
