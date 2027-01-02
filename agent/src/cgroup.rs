use crate::config::Containers;
use std::{
    collections::HashMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SCAN_INTERVAL: Duration = Duration::from_secs(1);
const SCAN_LIMIT: usize = 16_384;
// Removed cgroups are remembered for late ring records, up to this many entries.
const KNOWN_LIMIT: usize = 4 * SCAN_LIMIT;

/// The cgroup v2 mount, on unified or hybrid hosts.
pub fn root() -> Option<PathBuf> {
    find_root(&["/sys/fs/cgroup", "/sys/fs/cgroup/unified"])
}

fn find_root(candidates: &[impl AsRef<Path>]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(AsRef::as_ref)
        .find(|root| root.join("cgroup.controllers").is_file())
        .map(Path::to_owned)
}

/// The short ID, as `docker ps` prints it, of a runtime's cgroup directory name.
pub fn container_id(name: &str) -> Option<&str> {
    // conmon scopes keep a "conmon-" after the prefix, so they never match.
    let id = match name.strip_suffix(".scope") {
        Some(scope) => ["docker-", "cri-containerd-", "crio-", "libpod-"]
            .into_iter()
            .find_map(|prefix| scope.strip_prefix(prefix))?,
        None => name,
    };
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    (id.len() == 64 && id.bytes().all(hex)).then(|| &id[..12])
}

// Breadth first, so a truncated scan keeps the shallow directories where runtimes
// live. A directory without a container name of its own inherits its parent's.
fn scan(root: &Path) -> HashMap<u64, Option<String>> {
    let mut found = HashMap::new();
    let Ok(metadata) = fs::symlink_metadata(root) else {
        return found;
    };
    let mut dirs = vec![(root.to_owned(), None::<String>)];
    found.insert(metadata.ino(), None);
    let mut next = 0;
    while next < dirs.len() && dirs.len() < SCAN_LIMIT {
        let (path, inherited) = dirs[next].clone();
        next += 1;
        let Ok(entries) = fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            if dirs.len() == SCAN_LIMIT {
                break;
            }
            // Neither call follows symlinks. The type check avoids a stat per file.
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let container = entry
                .file_name()
                .to_str()
                .and_then(container_id)
                .map(str::to_owned)
                .or_else(|| inherited.clone());
            found.insert(metadata.ino(), container.clone());
            dirs.push((entry.path(), container));
        }
    }
    found
}

struct Entry {
    container: Option<String>,
    scan: u64,
}

/// Maps kernel cgroup IDs, which are cgroup v2 directory inodes, to containers.
pub struct Resolver {
    root: Option<PathBuf>,
    labels: Containers,
    // Every scanned cgroup, so that host processes do not keep triggering scans.
    known: HashMap<u64, Entry>,
    scans: u64,
    next_scan: Option<Instant>,
}

impl Resolver {
    pub fn new(root: Option<PathBuf>, labels: Containers) -> Self {
        Self {
            root,
            labels,
            known: HashMap::new(),
            scans: 0,
            next_scan: None,
        }
    }

    pub fn resolve(&mut self, id: u64) -> Option<String> {
        self.resolve_at(id, Instant::now())
    }

    fn resolve_at(&mut self, id: u64, now: Instant) -> Option<String> {
        if let Some(label) = self.labels.get(&id) {
            return Some(label.clone());
        }
        if !self.known.contains_key(&id)
            && self.next_scan.is_none_or(|next| now >= next)
            && let Some(root) = &self.root
        {
            let started = Instant::now();
            let found = scan(root);
            // Count the interval from the end, so slow scans cannot run back to back.
            self.next_scan = Some(now + started.elapsed() + SCAN_INTERVAL);
            self.scans += 1;
            self.remember(found);
        }
        self.known.get(&id)?.container.clone()
    }

    fn remember(&mut self, found: HashMap<u64, Option<String>>) {
        let scan = self.scans;
        self.known.extend(
            found
                .into_iter()
                .map(|(id, container)| (id, Entry { container, scan })),
        );
        let excess = self.known.len().saturating_sub(KNOWN_LIMIT);
        if excess > 0 {
            let mut ages: Vec<_> = self.known.iter().map(|(id, e)| (e.scan, *id)).collect();
            ages.select_nth_unstable(excess - 1);
            for (_, id) in &ages[..excess] {
                self.known.remove(id);
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::{
        ffi::OsStr,
        os::unix::{
            ffi::OsStrExt,
            fs::{PermissionsExt, symlink},
        },
    };

    pub const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    pub struct Tree(pub PathBuf);

    impl Tree {
        pub fn new() -> Self {
            let path = std::env::temp_dir().join(format!("sentinel-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        /// Creates a directory and returns its inode.
        pub fn add(&self, path: impl AsRef<Path>) -> u64 {
            let path = self.0.join(path);
            fs::create_dir_all(&path).unwrap();
            fs::metadata(path).unwrap().ino()
        }

        fn resolver(&self) -> Resolver {
            Resolver::new(Some(self.0.clone()), Containers::new())
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn short() -> Option<String> {
        Some(ID[..12].into())
    }

    #[test]
    fn recognizes_runtime_directory_names() {
        for name in [
            format!("docker-{ID}.scope"),
            format!("cri-containerd-{ID}.scope"),
            format!("crio-{ID}.scope"),
            format!("libpod-{ID}.scope"),
            ID.to_string(),
        ] {
            assert_eq!(container_id(&name), Some(&ID[..12]), "{name}");
        }
        for name in [
            format!("libpod-conmon-{ID}.scope"),
            format!("crio-conmon-{ID}.scope"),
            "ssh.service".into(),
            format!("docker-{}.scope", &ID[..12]),
            ID[..63].to_string(),
            format!("{ID}0"),
            ID.to_uppercase(),
            format!("docker-{}.scope", ID.to_uppercase()),
            format!("docker-{ID}"),
            format!("{ID}.scope"),
            format!("docker-{ID}.service"),
            format!("docker-{}é.scope", &ID[..62]),
            String::new(),
        ] {
            assert_eq!(container_id(&name), None, "{name}");
        }
    }

    #[test]
    fn nested_cgroups_inherit_the_nearest_container() {
        let tree = Tree::new();
        let slice = tree.add("system.slice");
        let scope = tree.add(format!("system.slice/docker-{ID}.scope"));
        let child = tree.add(format!("system.slice/docker-{ID}.scope/init/deeper"));
        let inner = "f".repeat(64);
        let nested = tree.add(format!("system.slice/docker-{ID}.scope/docker/{inner}"));
        let mut resolver = tree.resolver();
        assert_eq!(resolver.resolve(scope), short());
        assert_eq!(resolver.resolve(child), short());
        assert_eq!(resolver.resolve(nested), Some(inner[..12].into()));
        assert_eq!(resolver.resolve(slice), None);
    }

    #[test]
    fn manual_labels_win() {
        let tree = Tree::new();
        let scope = tree.add(format!("docker-{ID}.scope"));
        let labels = Containers::from([(scope, "database".into())]);
        let mut resolver = Resolver::new(Some(tree.0.clone()), labels.clone());
        assert_eq!(resolver.resolve(scope), Some("database".into()));
        assert_eq!(resolver.scans, 0);
        assert_eq!(
            Resolver::new(None, labels).resolve(scope),
            Some("database".into())
        );
        assert_eq!(Resolver::new(None, Containers::new()).resolve(scope), None);
    }

    #[test]
    fn unknown_ids_scan_at_most_once_a_second() {
        let tree = Tree::new();
        let mut resolver = tree.resolver();
        let start = Instant::now();
        assert_eq!(resolver.resolve_at(u64::MAX, start), None);
        let scope = tree.add(format!("docker-{ID}.scope"));
        for ms in [0, 1, 500, 999] {
            let now = start + Duration::from_millis(ms);
            assert_eq!(resolver.resolve_at(scope, now), None);
            assert_eq!(resolver.resolve_at(u64::MAX, now), None);
        }
        assert_eq!(resolver.scans, 1);
        let later = start + Duration::from_secs(60);
        assert_eq!(resolver.resolve_at(scope, later), short());
        assert_eq!(resolver.scans, 2);
        // Known cgroups, containers or not, never scan again.
        let root = fs::metadata(&tree.0).unwrap().ino();
        let much_later = later + Duration::from_secs(60);
        assert_eq!(resolver.resolve_at(root, much_later), None);
        assert_eq!(resolver.resolve_at(scope, much_later), short());
        assert_eq!(resolver.scans, 2);
    }

    #[test]
    fn scans_are_bounded() {
        let tree = Tree::new();
        for n in 0..SCAN_LIMIT + 10 {
            fs::create_dir(tree.0.join(n.to_string())).unwrap();
        }
        let mut resolver = tree.resolver();
        resolver.resolve(u64::MAX);
        assert_eq!(resolver.known.len(), SCAN_LIMIT);
    }

    #[test]
    fn symlinks_are_not_followed() {
        let (tree, outside) = (Tree::new(), Tree::new());
        let target = outside.add(format!("docker-{ID}.scope"));
        symlink(&outside.0, tree.0.join("link.slice")).unwrap();
        symlink(
            outside.0.join(format!("docker-{ID}.scope")),
            tree.0.join(format!("docker-{ID}.scope")),
        )
        .unwrap();
        symlink(&tree.0, tree.0.join("loop")).unwrap();
        let mut resolver = tree.resolver();
        assert_eq!(resolver.resolve(target), None);
        assert_eq!(resolver.known.len(), 1);
    }

    #[test]
    fn odd_and_unreadable_directories_do_not_stop_a_scan() {
        let tree = Tree::new();
        let odd = tree.add(OsStr::from_bytes(b"bad-\xff"));
        let under_odd = tree.add(Path::new(OsStr::from_bytes(b"bad-\xff")).join(ID));
        // Root can read this anyway; the sibling must resolve either way.
        tree.add("locked");
        let locked = tree.0.join("locked");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let scope = tree.add(format!("docker-{ID}.scope"));
        let mut resolver = tree.resolver();
        assert_eq!(resolver.resolve(scope), short());
        assert_eq!(resolver.resolve(under_odd), short());
        assert_eq!(resolver.resolve(odd), None);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        let gone = Some(tree.0.join("gone"));
        assert_eq!(Resolver::new(gone, Containers::new()).resolve(1), None);
    }

    #[test]
    fn removed_cgroups_stay_resolvable_up_to_a_cap() {
        let tree = Tree::new();
        let scope = tree.add(format!("docker-{ID}.scope"));
        let mut resolver = tree.resolver();
        let start = Instant::now();
        assert_eq!(resolver.resolve_at(scope, start), short());
        fs::remove_dir(tree.0.join(format!("docker-{ID}.scope"))).unwrap();
        resolver.resolve_at(u64::MAX, start + Duration::from_secs(60));
        assert_eq!(resolver.scans, 2);
        assert_eq!(resolver.resolve_at(scope, start), short());

        // Filling past the cap evicts the entries unseen for longest.
        let mut resolver = Resolver::new(None, Containers::new());
        let batch = |from: usize, len: usize| {
            (from..from + len)
                .map(|id| (id as u64, None))
                .collect::<HashMap<_, _>>()
        };
        for (scan, from) in [0, 1, 2, 3].into_iter().zip((0..).step_by(SCAN_LIMIT)) {
            resolver.scans = scan;
            resolver.remember(batch(from, SCAN_LIMIT));
        }
        assert_eq!(resolver.known.len(), KNOWN_LIMIT);
        resolver.scans = 4;
        resolver.remember(batch(KNOWN_LIMIT, 100));
        assert_eq!(resolver.known.len(), KNOWN_LIMIT);
        let first = |id: &u64| *id < SCAN_LIMIT as u64;
        assert_eq!(
            resolver.known.keys().filter(|id| first(id)).count(),
            SCAN_LIMIT - 100
        );
        assert!(
            (KNOWN_LIMIT..KNOWN_LIMIT + 100).all(|id| resolver.known.contains_key(&(id as u64)))
        );
    }

    #[test]
    fn root_needs_cgroup_controllers() {
        let (v1, v2) = (Tree::new(), Tree::new());
        fs::write(v2.0.join("cgroup.controllers"), "").unwrap();
        assert_eq!(find_root(&[&v1.0, &v2.0]), Some(v2.0.clone()));
        assert_eq!(find_root(&[&v1.0]), None);
    }
}
