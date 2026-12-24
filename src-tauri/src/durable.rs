//! Crash-safe replacement of the launcher's own state files.
//!
//! On Windows `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` returns only after
//! the move is flushed, so the path holds the old bytes or the new ones, never
//! a mix. Elsewhere it is a plain rename.
//!
//! Windows refuses the move while anything has the destination open, even for
//! reading (another thread, a virus scanner), so that is tried again for up to
//! half a second.

#[cfg(not(windows))]
use std::fs;
use std::path::Path;

#[cfg(not(windows))]
pub(crate) fn replace_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    fs::rename(source, destination)
}

#[cfg(windows)]
pub(crate) fn replace_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source_wide: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination_wide: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut tries = 0;
    loop {
        let moved = unsafe {
            MoveFileExW(
                source_wide.as_ptr(),
                destination_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved != 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        tries += 1;
        // 5 = ERROR_ACCESS_DENIED, 32 = ERROR_SHARING_VIOLATION
        if tries > 20 || !matches!(error.raw_os_error(), Some(5 | 32)) {
            return Err(error);
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn a_file_being_read_is_replaced_once_the_reader_is_done() {
        let dir = tempfile::tempdir().unwrap();
        let (new, old) = (dir.path().join("new"), dir.path().join("old"));
        std::fs::write(&new, b"new").unwrap();
        std::fs::write(&old, b"old").unwrap();
        let reader = std::fs::File::open(&old).unwrap();
        let done = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(reader);
        });
        replace_file(&new, &old).unwrap();
        done.join().unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"new");
    }

    #[test]
    fn a_file_that_stays_open_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (new, old) = (dir.path().join("new"), dir.path().join("old"));
        std::fs::write(&new, b"new").unwrap();
        std::fs::write(&old, b"old").unwrap();
        let _reader = std::fs::File::open(&old).unwrap();
        assert!(replace_file(&new, &old).is_err());
        assert_eq!(std::fs::read(&old).unwrap(), b"old");
    }
}
