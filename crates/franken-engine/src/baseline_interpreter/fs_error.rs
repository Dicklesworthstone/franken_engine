//! A failed file operation as Node reports it:
//! `ENOENT: no such file or directory, open 'a.txt'`, with `errno`, `code`,
//! `syscall`, `path` and `dest` on the error object.
//!
//! The host's own text stays in the effect ledger. It names steps of the
//! sandbox ("resolve parent for ..."), which mean nothing to a program.

use super::{JsString, percent_decode_js_string};
use frankenengine_extension_host::host_io::FsOperation;
use serde::{Deserialize, Serialize};
use url::Url;

/// `fs.rmSync` on a directory without `recursive`. Node checks this itself, so
/// the code is not one of the system's.
const RM_ON_DIRECTORY: &str = "ERR_FS_EISDIR";

/// Linux error numbers with the texts of libuv, in its order. Node prints
/// them, and `util.getSystemErrorMap()` lists them.
pub(super) const SYSTEM_ERRORS: &[(&str, i64, &str)] = &[
    ("E2BIG", 7, "argument list too long"),
    ("EACCES", 13, "permission denied"),
    ("EADDRINUSE", 98, "address already in use"),
    ("EADDRNOTAVAIL", 99, "address not available"),
    ("EAFNOSUPPORT", 97, "address family not supported"),
    ("EAGAIN", 11, "resource temporarily unavailable"),
    ("EAI_ADDRFAMILY", 3000, "address family not supported"),
    ("EAI_AGAIN", 3001, "temporary failure"),
    ("EAI_BADFLAGS", 3002, "bad ai_flags value"),
    ("EAI_BADHINTS", 3013, "invalid value for hints"),
    ("EAI_CANCELED", 3003, "request canceled"),
    ("EAI_FAIL", 3004, "permanent failure"),
    ("EAI_FAMILY", 3005, "ai_family not supported"),
    ("EAI_MEMORY", 3006, "out of memory"),
    ("EAI_NODATA", 3007, "no address"),
    ("EAI_NONAME", 3008, "unknown node or service"),
    ("EAI_OVERFLOW", 3009, "argument buffer overflow"),
    ("EAI_PROTOCOL", 3014, "resolved protocol is unknown"),
    ("EAI_SERVICE", 3010, "service not available for socket type"),
    ("EAI_SOCKTYPE", 3011, "socket type not supported"),
    ("EALREADY", 114, "connection already in progress"),
    ("EBADF", 9, "bad file descriptor"),
    ("EBUSY", 16, "resource busy or locked"),
    ("ECANCELED", 125, "operation canceled"),
    ("ECHARSET", 4080, "invalid Unicode character"),
    ("ECONNABORTED", 103, "software caused connection abort"),
    ("ECONNREFUSED", 111, "connection refused"),
    ("ECONNRESET", 104, "connection reset by peer"),
    ("EDESTADDRREQ", 89, "destination address required"),
    ("EEXIST", 17, "file already exists"),
    ("EFAULT", 14, "bad address in system call argument"),
    ("EFBIG", 27, "file too large"),
    ("EHOSTUNREACH", 113, "host is unreachable"),
    ("EINTR", 4, "interrupted system call"),
    ("EINVAL", 22, "invalid argument"),
    ("EIO", 5, "i/o error"),
    ("EISCONN", 106, "socket is already connected"),
    ("EISDIR", 21, "illegal operation on a directory"),
    ("ELOOP", 40, "too many symbolic links encountered"),
    ("EMFILE", 24, "too many open files"),
    ("EMSGSIZE", 90, "message too long"),
    ("ENAMETOOLONG", 36, "name too long"),
    ("ENETDOWN", 100, "network is down"),
    ("ENETUNREACH", 101, "network is unreachable"),
    ("ENFILE", 23, "file table overflow"),
    ("ENOBUFS", 105, "no buffer space available"),
    ("ENODEV", 19, "no such device"),
    ("ENOENT", 2, "no such file or directory"),
    ("ENOMEM", 12, "not enough memory"),
    ("ENONET", 64, "machine is not on the network"),
    ("ENOPROTOOPT", 92, "protocol not available"),
    ("ENOSPC", 28, "no space left on device"),
    ("ENOSYS", 38, "function not implemented"),
    ("ENOTCONN", 107, "socket is not connected"),
    ("ENOTDIR", 20, "not a directory"),
    ("ENOTEMPTY", 39, "directory not empty"),
    ("ENOTSOCK", 88, "socket operation on non-socket"),
    ("ENOTSUP", 95, "operation not supported on socket"),
    ("EOVERFLOW", 75, "value too large for defined data type"),
    ("EPERM", 1, "operation not permitted"),
    ("EPIPE", 32, "broken pipe"),
    ("EPROTO", 71, "protocol error"),
    ("EPROTONOSUPPORT", 93, "protocol not supported"),
    ("EPROTOTYPE", 91, "protocol wrong type for socket"),
    ("ERANGE", 34, "result too large"),
    ("EROFS", 30, "read-only file system"),
    (
        "ESHUTDOWN",
        108,
        "cannot send after transport endpoint shutdown",
    ),
    ("ESPIPE", 29, "invalid seek"),
    ("ESRCH", 3, "no such process"),
    ("ETIMEDOUT", 110, "connection timed out"),
    ("ETXTBSY", 26, "text file is busy"),
    ("EXDEV", 18, "cross-device link not permitted"),
    ("UNKNOWN", 4094, "unknown error"),
    ("EOF", 4095, "end of file"),
    ("ENXIO", 6, "no such device or address"),
    ("EMLINK", 31, "too many links"),
    ("EHOSTDOWN", 112, "host is down"),
    ("EREMOTEIO", 121, "remote I/O error"),
    ("ENOTTY", 25, "inappropriate ioctl for device"),
    ("EFTYPE", 4028, "inappropriate file type or format"),
    ("EILSEQ", 84, "illegal byte sequence"),
    ("ESOCKTNOSUPPORT", 94, "socket type not supported"),
    ("ENODATA", 61, "no data available"),
    ("EUNATCH", 49, "protocol driver not attached"),
    ("ENOEXEC", 8, "exec format error"),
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

/// Why a value is no path, as Node's `getValidatedPath` sees it.
#[derive(Debug)]
pub(super) enum BadPath {
    /// Neither a string, bytes nor a URL.
    Type,
    /// The path, which holds a NUL.
    Nul(String),
    /// A URL that names no file here: the code and the message.
    Url(&'static str, &'static str),
    /// A malformed percent escape in a URL.
    Escape,
}

/// Node's names for the first two arguments of `operation`.
pub(super) fn path_argument_names(operation: FsOperation) -> [&'static str; 2] {
    match operation {
        FsOperation::Rename => ["oldPath", "newPath"],
        FsOperation::CopyFile => ["src", "dest"],
        FsOperation::Symlink => ["target", "path"],
        FsOperation::Mkdtemp => ["prefix", ""],
        _ => ["path", ""],
    }
}

/// The path that a `file:` URL names on this system.
pub(super) fn file_url_path(url: &Url) -> Result<String, BadPath> {
    if url.scheme() != "file" {
        return Err(BadPath::Url(
            "ERR_INVALID_URL_SCHEME",
            "The URL must be of scheme file",
        ));
    }
    if url.host_str().is_some_and(|host| !host.is_empty()) {
        return Err(BadPath::Url(
            "ERR_INVALID_FILE_URL_HOST",
            FILE_URL_HOST_MESSAGE,
        ));
    }
    let encoded = url.path();
    if encoded.contains("%2f") || encoded.contains("%2F") {
        return Err(BadPath::Url(
            "ERR_INVALID_FILE_URL_PATH",
            "File URL path must not include encoded / characters",
        ));
    }
    let path = percent_decode_js_string(&JsString::from(encoded), "")
        .ok_or(BadPath::Escape)?
        .to_string();
    if path.contains('\0') {
        return Err(BadPath::Nul(path));
    }
    Ok(path)
}

/// Node ends it with `process.platform`.
pub(super) const FILE_URL_HOST_MESSAGE: &str = if cfg!(target_os = "macos") {
    "File URL host must be \"localhost\" or empty on darwin"
} else {
    "File URL host must be \"localhost\" or empty on linux"
};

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
        FsOperation::Remove if matches!(code, "ENOENT" | "ENAMETOOLONG") => "lstat",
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
