//! Single-entry Windows primitive preventing detached child processes from
//! inheriting the current process's standard I/O pipe handles.

/// Clear `HANDLE_FLAG_INHERIT` on the current process's `stdin`, `stdout`, and
/// `stderr` handles before spawning a detached background bridge on Windows.
///
/// Rust's `std::process::Command` invokes `CreateProcessW` with
/// `bInheritHandles = TRUE` without `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, so a
/// long-lived detached child otherwise inherits the CLI's parent `stdout`/`stderr`
/// pipes and prevents callers capturing CLI output from observing EOF.
#[cfg(windows)]
pub fn clear_stdio_inherit_flags() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    };

    for handle in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            // SAFETY: `handle` is a live process standard I/O handle borrowed from `std::io`,
            // verified non-null and not `INVALID_HANDLE_VALUE`. Clearing `HANDLE_FLAG_INHERIT`
            // does not close or invalidate the handle.
            unsafe {
                let _ = SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn clear_stdio_inherit_flags() {}
