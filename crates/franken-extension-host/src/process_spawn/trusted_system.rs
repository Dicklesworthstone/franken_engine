//! Descriptor-pinned validation for an explicitly trusted system executable.
//!
//! This mode trusts privileged host administration and the backing filesystem.
//! It does not claim immutable bytes against either authority. Root ownership
//! and protected ancestors prevent an ordinary non-root writer from changing
//! the admitted image or replacing a component of its canonical pathname.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use super::*;
use rustix::fs::{Access, AtFlags, Mode, OFlags};
use std::io::Seek;
use std::os::unix::fs::MetadataExt;
use std::path::Component;

fn unprotected(detail: impl Into<String>) -> ProcessSpawnError {
    policy_error("trusted_system_executable_unprotected", detail)
}

/// Filesystem identity observed through a held descriptor. Include change
/// time so a replacement or ownership change invalidates a prior observation.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ComponentIdentity {
    device: u64,
    inode: u64,
    mode: u32,
    changed: i64,
    changed_ns: i64,
}

impl From<&std::fs::Metadata> for ComponentIdentity {
    fn from(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            changed: metadata.ctime(),
            changed_ns: metadata.ctime_nsec(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostExecutable {
    digest: [u8; 32],
    components: Vec<ComponentIdentity>,
}

/// Host observations for a single supervised worker. Transfer this only on
/// an authenticated supervisor channel, never as part of guest configuration.
/// The signed policy independently grants every path and content digest.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedSystemSnapshot {
    files: BTreeMap<String, HostExecutable>,
}

/// A namespace overflow UID can represent *any* unmapped owner. The worker
/// needs both its actual mapping and an exact host identity at every step.
pub(super) struct WorkerOwnership {
    root_uid: u32,
    snapshot: TrustedSystemSnapshot,
}

fn uid_mapping() -> Result<[u32; 3], ProcessSpawnError> {
    let map = std::fs::read_to_string("/proc/self/uid_map")
        .map_err(|_| unprotected("cannot inspect the current user namespace"))?;
    parse_uid_mapping(&map)
}

fn parse_uid_mapping(map: &str) -> Result<[u32; 3], ProcessSpawnError> {
    let mut lines = map.lines();
    let mut fields = lines.next().unwrap_or_default().split_ascii_whitespace();
    let mut mapping = [0; 3];
    for field in &mut mapping {
        *field = fields
            .next()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or_else(|| unprotected("invalid user namespace mapping"))?;
    }
    let [inside, outside, count] = mapping;
    if fields.next().is_some()
        || lines.next().is_some()
        || count == 0
        || inside.checked_add(count).is_none()
        || outside.checked_add(count).is_none()
    {
        return Err(unprotected("expected one nonempty user namespace mapping"));
    }
    Ok(mapping)
}

fn worker_root_uid(mapping: [u32; 3], euid: u32, overflow: u32) -> Result<u32, ProcessSpawnError> {
    match mapping {
        [0, 0, u32::MAX] => Ok(0),
        [0, 0, 1] if euid == 0 => Ok(0),
        [inside, _, 1]
            if inside == euid
                && euid != 0
                && overflow != 0
                && overflow != u32::MAX
                && overflow != euid =>
        {
            Ok(overflow)
        }
        _ => Err(unprotected("unverified worker user namespace mapping")),
    }
}

impl TrustedSystemSnapshot {
    /// Validate every signed system path in the host namespace. The walk
    /// includes the filesystem root and the executable before and after the
    /// digest read. Only UID zero is accepted here.
    pub fn capture(policy: &ProcessSpawnPolicy) -> Result<Self, ProcessSpawnError> {
        if uid_mapping()? != [0, 0, u32::MAX] {
            return Err(unprotected(
                "system executables require a host ownership check",
            ));
        }
        validate_policy(policy)?;
        let mut files = BTreeMap::new();
        for path in &policy.trusted_system_executables {
            let expected = policy.allowed_executables.get(path).ok_or_else(|| {
                unprotected("system executable missing from the signed allowlist")
            })?;
            let mut components = Vec::new();
            let (_, digest) = open_checked(
                Path::new(path),
                Some(expected),
                policy.limits.max_executable_bytes,
                &UnrestrictedProcessSpawnControl,
                &mut |metadata| {
                    components.push(ComponentIdentity::from(metadata));
                    metadata.uid() == 0
                },
            )?;
            files.insert(path.clone(), HostExecutable { digest, components });
        }
        Ok(Self { files })
    }

    pub(super) fn activate(
        self,
        policy: &ProcessSpawnPolicy,
    ) -> Result<WorkerOwnership, ProcessSpawnError> {
        if self.files.is_empty()
            || self
                .files
                .keys()
                .ne(policy.trusted_system_executables.iter())
            || self.files.iter().any(|(path, file)| {
                policy.allowed_executables.get(path) != Some(&file.digest)
                    || file.components.len() != Path::new(path).components().count() + 1
            })
        {
            return Err(unprotected(
                "host observations do not match the process policy",
            ));
        }
        let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok())
            .ok_or_else(|| unprotected("cannot inspect kernel overflow UID"))?;
        let root_uid = worker_root_uid(
            uid_mapping()?,
            rustix::process::geteuid().as_raw(),
            overflow,
        )?;
        Ok(WorkerOwnership {
            root_uid,
            snapshot: self,
        })
    }
}

fn check_directory(
    directory: &File,
    owner: &mut dyn FnMut(&std::fs::Metadata) -> bool,
) -> Result<(), ProcessSpawnError> {
    let metadata = directory
        .metadata()
        .map_err(|error| ProcessSpawnError::Io {
            operation: "inspect trusted system executable directory".to_string(),
            detail: error.to_string(),
        })?;
    // A POSIX ACL's effective group-class permissions are bounded by these
    // group mode bits, so a named-user ACL cannot grant write through this mask.
    if !metadata.is_dir() || metadata.mode() & 0o022 != 0 || !owner(&metadata) {
        return Err(unprotected(
            "every executable directory must be root-owned and not group/other writable",
        ));
    }
    Ok(())
}

fn check_executable(
    file: &File,
    owner: &mut dyn FnMut(&std::fs::Metadata) -> bool,
) -> Result<std::fs::Metadata, ProcessSpawnError> {
    let metadata = file.metadata().map_err(|error| ProcessSpawnError::Io {
        operation: "inspect trusted system executable identity".to_string(),
        detail: error.to_string(),
    })?;
    if !metadata.is_file() || metadata.mode() & 0o022 != 0 || !owner(&metadata) {
        return Err(unprotected(
            "executable must be a root-owned regular file without group/other write permission",
        ));
    }
    if metadata.mode() & 0o6000 != 0 {
        return Err(policy_error(
            "trusted_system_executable_privileged",
            "setuid and setgid executables are not permitted",
        ));
    }
    // Presence is enough to refuse execution; never interpret capability
    // contents or allocate based on an untrusted attribute length. ERANGE also
    // establishes that an attribute exists and is larger than our fixed buffer.
    let mut capabilities = [0_u8; 64];
    match rustix::fs::fgetxattr(file, "security.capability", &mut capabilities) {
        Ok(_) | Err(rustix::io::Errno::RANGE) => {
            return Err(policy_error(
                "trusted_system_executable_privileged",
                "executables with file capabilities are not permitted",
            ));
        }
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::OPNOTSUPP) => {}
        Err(error) => {
            return Err(unprotected(format!(
                "could not establish absence of executable file capabilities: {error}"
            )));
        }
    }
    Ok(metadata)
}

pub(super) fn open(
    executable: &Path,
    expected_digest: Option<&[u8; 32]>,
    maximum_bytes: u64,
    control: &dyn ProcessSpawnControl,
    ownership: Option<&WorkerOwnership>,
) -> Result<(File, [u8; 32]), ProcessSpawnError> {
    let Some(ownership) = ownership else {
        return open_checked(
            executable,
            expected_digest,
            maximum_bytes,
            control,
            &mut |metadata| metadata.uid() == 0,
        );
    };
    let witness = ownership
        .snapshot
        .files
        .get(&path_string(executable)?)
        .filter(|file| Some(&file.digest) == expected_digest)
        .ok_or_else(|| unprotected("missing host observation for system executable"))?;
    let mut identities = witness.components.iter();
    let verified = open_checked(
        executable,
        expected_digest,
        maximum_bytes,
        control,
        &mut |metadata| {
            metadata.uid() == ownership.root_uid
                && identities.next() == Some(&ComponentIdentity::from(metadata))
        },
    )?;
    if identities.next().is_some() {
        return Err(unprotected("unexpected trailing system path identities"));
    }
    Ok(verified)
}

fn open_checked(
    executable: &Path,
    expected_digest: Option<&[u8; 32]>,
    maximum_bytes: u64,
    control: &dyn ProcessSpawnControl,
    owner: &mut dyn FnMut(&std::fs::Metadata) -> bool,
) -> Result<(File, [u8; 32]), ProcessSpawnError> {
    control.checkpoint()?;
    let mut components = executable.components();
    if components.next() != Some(Component::RootDir) {
        return Err(unprotected(
            "trusted system executable path must be canonical and absolute",
        ));
    }
    let mut components = components.peekable();
    let mut directory = rustix::fs::open("/", working_directory_flags(), Mode::empty())
        .map(File::from)
        .map_err(|error| ProcessSpawnError::Io {
            operation: "open trusted system executable root".to_string(),
            detail: error.to_string(),
        })?;
    check_directory(&directory, owner)?;
    let name = loop {
        control.checkpoint()?;
        let Some(Component::Normal(name)) = components.next() else {
            return Err(unprotected(
                "trusted system executable path requires only normal components beneath root",
            ));
        };
        if components.peek().is_none() {
            break name;
        }
        directory = rustix::fs::openat(&directory, name, working_directory_flags(), Mode::empty())
            .map(File::from)
            .map_err(|error| ProcessSpawnError::Io {
                operation: "open trusted system executable directory".to_string(),
                detail: error.to_string(),
            })?;
        check_directory(&directory, owner)?;
    };
    let mut file = rustix::fs::openat(
        &directory,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|error| ProcessSpawnError::Io {
        operation: "open trusted system executable identity".to_string(),
        detail: error.to_string(),
    })?;
    let metadata = check_executable(&file, owner)?;
    enforce_limit("executable_bytes", metadata.len(), maximum_bytes)?;

    // Check the held source, including ACL and noexec restrictions. No mutable
    // caller pathname is reopened after the protected component walk.
    rustix::fs::accessat(
        rustix::fs::CWD,
        pinned_process_file_path(&file)?,
        Access::EXEC_OK,
        AtFlags::EACCESS,
    )
    .map_err(|error| ProcessSpawnError::Io {
        operation: "check executable execution permission".to_string(),
        detail: error.to_string(),
    })?;

    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total_bytes = 0_u64;
    loop {
        control.checkpoint()?;
        let read = file
            .read(&mut buffer)
            .map_err(|error| ProcessSpawnError::Io {
                operation: "hash trusted system executable identity".to_string(),
                detail: error.to_string(),
            })?;
        if read == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        enforce_limit("executable_bytes", total_bytes, maximum_bytes)?;
        digest.update(&buffer[..read]);
    }
    control.checkpoint()?;
    let metadata = check_executable(&file, owner)?;
    enforce_limit("executable_bytes", metadata.len(), maximum_bytes)?;
    let actual_digest: [u8; 32] = digest.finalize().into();
    if expected_digest.is_some_and(|expected| expected != &actual_digest) {
        return Err(policy_error(
            "executable_digest_mismatch",
            format!("digest changed for {}", executable.display()),
        ));
    }
    file.rewind().map_err(|error| ProcessSpawnError::Io {
        operation: "rewind trusted system executable identity".to_string(),
        detail: error.to_string(),
    })?;
    control.checkpoint()?;
    Ok((file, actual_digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_requires_a_single_valid_mapping_and_distinct_overflow_identity() {
        let host = parse_uid_mapping("         0          0 4294967295\n").unwrap();
        let nested = parse_uid_mapping("      1000          0          1\n").unwrap();
        assert_eq!(worker_root_uid(host, 1000, 65534).unwrap(), 0);
        assert_eq!(worker_root_uid([0, 0, 1], 0, 65534).unwrap(), 0);
        assert_eq!(worker_root_uid(nested, 1000, 65534).unwrap(), 65534);
        for map in [
            "",
            "1000 0",
            "1000 0 0",
            "1000 0 x",
            "1000 0 1 1",
            "1000\n0 1",
            "1000 0 1\n0 1000 1",
            "4294967295 0 1",
            "1 4294967294 2",
        ] {
            assert!(parse_uid_mapping(map).is_err(), "{map:?}");
        }
        for (mapping, euid, overflow) in [
            (nested, 8888, 65534),
            (nested, 1000, 0),
            (nested, 1000, 1000),
            (nested, 1000, u32::MAX),
            ([0, 1000, 1], 0, 65534),
            ([1000, 0, 2], 1000, 65534),
        ] {
            assert!(worker_root_uid(mapping, euid, overflow).is_err());
        }
    }

    #[test]
    fn host_observations_require_the_exact_signed_paths_and_digests() {
        let mut policy = ProcessSpawnPolicy::jailed("/").unwrap();
        let path = policy
            .authorize_trusted_system_executable("/bin/true")
            .unwrap();
        let snapshot = TrustedSystemSnapshot::capture(&policy).unwrap();
        let encoded = serde_json::to_vec(&snapshot).unwrap();
        let restore = || serde_json::from_slice::<TrustedSystemSnapshot>(&encoded).unwrap();
        let mut short = restore();
        short.files.get_mut(&path).unwrap().components.pop();
        assert!(short.activate(&policy).is_err());
        let mut substituted = restore();
        substituted.files.get_mut(&path).unwrap().digest[0] ^= 1;
        assert!(substituted.activate(&policy).is_err());
        let mut extended = policy.clone();
        extended
            .authorize_trusted_system_executable("/bin/false")
            .unwrap();
        assert!(restore().activate(&extended).is_err());
        assert!(
            TrustedSystemSnapshot::capture(&extended)
                .unwrap()
                .activate(&policy)
                .is_err()
        );
        let mut sealed = policy.clone();
        sealed.authorize_executable(&path).unwrap();
        assert!(snapshot.activate(&sealed).is_err());
        assert!(NativeProcessSpawn::new_with_host_snapshot(policy, restore()).is_ok());
    }

    #[test]
    fn held_system_descriptor_rechecks_every_host_identity_before_use() {
        let mut policy = ProcessSpawnPolicy::jailed("/").unwrap();
        let path = policy
            .authorize_trusted_system_executable("/bin/true")
            .unwrap();
        let digest = policy.allowed_executables.get(&path).unwrap();
        let mut ownership = TrustedSystemSnapshot::capture(&policy)
            .unwrap()
            .activate(&policy)
            .unwrap();
        let verify = |observation: &WorkerOwnership| {
            open(
                Path::new(&path),
                Some(digest),
                policy.limits.max_executable_bytes,
                &UnrestrictedProcessSpawnControl,
                Some(observation),
            )
        };
        assert_eq!(verify(&ownership).unwrap().1, *digest);
        let count = ownership.snapshot.files[&path].components.len();
        assert_eq!(count, Path::new(&path).components().count() + 1);
        for index in 0..count {
            ownership.snapshot.files.get_mut(&path).unwrap().components[index].inode ^= 1;
            assert!(
                verify(&ownership).is_err(),
                "identity {index} went unchecked"
            );
            ownership.snapshot.files.get_mut(&path).unwrap().components[index].inode ^= 1;
        }
        ownership.root_uid = 65534;
        assert!(verify(&ownership).is_err());
    }
}
