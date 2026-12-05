//! DPAPI for the cookie key: on Windows, Chrome's `os_crypt` key is a DPAPI
//! blob bound to the current Windows user.

/// Encrypt `input` for the current Windows user. `None` when Windows refuses.
/// The cookie path's flags: Chrome reads what this writes, so they stay 0.
#[cfg(windows)]
pub fn protect(input: &[u8]) -> Option<Vec<u8>> {
    // SAFETY: `call` only reads `input` and frees the blob Windows allocated.
    unsafe { call(input, true, 0) }
}

/// Decrypt a blob `protect` produced for this Windows user.
#[cfg(windows)]
pub fn unprotect(input: &[u8]) -> Option<Vec<u8>> {
    // SAFETY: as for `protect`.
    unsafe { call(input, false, 0) }
}

#[cfg(windows)]
unsafe fn call(input: &[u8], protect: bool, flags: u32) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    };
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = if protect {
        CryptProtectData(
            &in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
            &mut out_blob,
        )
    } else {
        CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return None;
    }
    // An empty result may come back with a null pointer, which
    // `from_raw_parts` must never see.
    let out = if out_blob.cbData == 0 || out_blob.pbData.is_null() {
        Vec::new()
    } else {
        std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
    };
    if !out_blob.pbData.is_null() {
        LocalFree(out_blob.pbData as _);
    }
    Some(out)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn an_empty_secret_round_trips_through_dpapi() {
        let blob = protect(b"").expect("protect an empty input");
        assert_eq!(unprotect(&blob), Some(Vec::new()));
    }
}
