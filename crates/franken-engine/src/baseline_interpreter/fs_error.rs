//! A failed file operation as Node reports it:
//! `ENOENT: no such file or directory, open 'a.txt'`, with `errno`, `code`,
//! `syscall`, `path` and `dest` on the error object.
//!
//! The host's own text stays in the effect ledger. It names steps of the
//! sandbox ("resolve parent for ..."), which mean nothing to a program.

use frankenengine_extension_host::host_io::FsOperation;
use serde::{Deserialize, Serialize};

/// `fs.rmSync` on a directory without `recursive`. Node checks this itself, so
/// the code is not one of the system's.
const RM_ON_DIRECTORY: &str = "ERR_FS_EISDIR";

/// Linux error numbers with the texts of libuv, which Node prints.
const SYSTEM_ERRORS: &[(&str, i64, &str)] = &[
    ("EPERM", 1, "operation not permitted"),
    ("ENOENT", 2, "no such file or directory"),
    ("EIO", 5, "i/o error"),
    ("EBADF", 9, "bad file descriptor"),
    ("EACCES", 13, "permission denied"),
    ("EBUSY", 16, "resource busy or locked"),
    ("EEXIST", 17, "file already exists"),
    ("EXDEV", 18, "cross-device link not permitted"),
    ("ENOTDIR", 20, "not a directory"),
    ("EISDIR", 21, "illegal operation on a directory"),
    ("EINVAL", 22, "invalid argument"),
    ("EMFILE", 24, "too many open files"),
    ("EFBIG", 27, "file too large"),
    ("ENOSPC", 28, "no space left on device"),
    ("EROFS", 30, "read-only file system"),
    ("ENAMETOOLONG", 36, "name too long"),
    ("ENOTEMPTY", 39, "directory not empty"),
    ("ELOOP", 40, "too many symbolic links encountered"),
];

/// The fields that Node adds to the error object beside `code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedFsCall {
    pub(super) errno: i64,
    pub(super) syscall: String,
    pub(super) path: Option<String>,
    pub(super) dest: Option<String>,
}

impl FailedFsCall {
    /// The message and the fields for `code`, or nothing for a code that does
    /// not come from a system call. `path` is what the program passed.
    pub(super) fn describe(
        operation: FsOperation,
        code: &str,
        path: String,
        dest: Option<String>,
    ) -> Option<(String, Self)> {
        if code == RM_ON_DIRECTORY {
            let message =
                format!("Path is a directory: rm returned EISDIR (is a directory) {path}");
            return Some((
                message,
                Self {
                    errno: 21,
                    syscall: "rm".to_string(),
                    path: Some(path),
                    dest: None,
                },
            ));
        }
        let (_, number, text) = SYSTEM_ERRORS.iter().find(|(name, ..)| *name == code)?;
        let syscall = syscall(operation, code);
        let path = match operation {
            // Opening a directory succeeds; reading from it is what fails.
            FsOperation::Read if syscall == "read" => None,
            FsOperation::ReadFd
            | FsOperation::WriteFd
            | FsOperation::Fsync
            | FsOperation::Fdatasync
            | FsOperation::Ftruncate
            | FsOperation::Fchmod
            | FsOperation::Futimes
            | FsOperation::Fstat
            | FsOperation::CloseFd
            | FsOperation::CloseReadFd => None,
            FsOperation::Mkdtemp => Some(format!("{path}XXXXXX")),
            _ => Some(path),
        };
        let mut message = format!("{code}: {text}, {syscall}");
        if let Some(path) = &path {
            message.push_str(&format!(" '{path}'"));
        }
        if let Some(dest) = &dest {
            message.push_str(&format!(" -> '{dest}'"));
        }
        Some((
            message,
            Self {
                errno: -number,
                syscall: syscall.to_string(),
                path,
                dest,
            },
        ))
    }

    /// The class name that Node gives the error.
    pub(super) fn error_name(code: &str) -> &'static str {
        if code == RM_ON_DIRECTORY {
            "SystemError"
        } else {
            "Error"
        }
    }
}

/// The system call that Node names for a failure of `operation`.
fn syscall(operation: FsOperation, code: &str) -> &'static str {
    match operation {
        FsOperation::Read if code == "EISDIR" => "read",
        FsOperation::Read
        | FsOperation::Write
        | FsOperation::Append
        | FsOperation::Truncate
        | FsOperation::Open
        | FsOperation::OpenRead => "open",
        FsOperation::Exists | FsOperation::Access => "access",
        FsOperation::Stat => "stat",
        FsOperation::Lstat | FsOperation::Realpath => "lstat",
        FsOperation::Remove if code == "ENOENT" => "lstat",
        FsOperation::Remove => "rm",
        FsOperation::ReadDir => "scandir",
        FsOperation::Mkdir => "mkdir",
        FsOperation::Mkdtemp => "mkdtemp",
        FsOperation::Unlink => "unlink",
        FsOperation::RemoveDir => "rmdir",
        FsOperation::Rename => "rename",
        FsOperation::CopyFile => "copyfile",
        FsOperation::Symlink => "symlink",
        FsOperation::ReadLink => "readlink",
        FsOperation::Chmod => "chmod",
        FsOperation::Utimes => "utime",
        FsOperation::ReadFd => "read",
        FsOperation::WriteFd => "write",
        FsOperation::Fsync => "fsync",
        FsOperation::Fdatasync => "fdatasync",
        FsOperation::Ftruncate => "ftruncate",
        FsOperation::Fchmod => "fchmod",
        FsOperation::Futimes => "futime",
        FsOperation::Fstat => "fstat",
        FsOperation::CloseFd | FsOperation::CloseReadFd => "close",
    }
}
