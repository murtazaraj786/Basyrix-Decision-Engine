//! Protection for the device token at rest. On Windows it is DPAPI under the signed-in user's key,
//! so the file copied off the disk is useless without that user's logon (docs/shield-edr.md,
//! "Device registry"). Elsewhere the agent refuses to store a token unless
//! `SHIELD_DEV_PLAINTEXT_STORE=1` is set, which only tests and developers' machines use.

#[cfg(windows)]
#[allow(unsafe_code)] // DPAPI is a C API; the unsafe blocks are documented where they are.
mod imp {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    /// Copies the output blob and frees the buffer Windows allocated for it.
    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if out.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: on success DPAPI sets pbData to cbData bytes it allocated with LocalAlloc; we copy
        // them out and release the buffer exactly once.
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
        unsafe { LocalFree(out.pbData as _) };
        bytes
    }

    pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        // SAFETY: `input` points at `data`, which outlives the call; `out` is written by the call.
        let ok = unsafe {
            CryptProtectData(&input, null(), null(), null(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            return Err("DPAPI could not protect the device token".into());
        }
        Ok(take(out))
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(data);
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        // SAFETY: as in `protect`.
        let ok = unsafe {
            CryptUnprotectData(&input, null_mut(), null(), null(), null_mut(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            return Err("DPAPI could not read the device token (a different user's logon?)".into());
        }
        Ok(take(out))
    }
}

#[cfg(not(windows))]
mod imp {
    fn dev_only() -> Result<(), String> {
        if std::env::var("SHIELD_DEV_PLAINTEXT_STORE").as_deref() == Ok("1") {
            Ok(())
        } else {
            Err("the device token can only be protected on Windows (DPAPI); set SHIELD_DEV_PLAINTEXT_STORE=1 for development".into())
        }
    }

    pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
        dev_only()?;
        Ok(data.to_vec())
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        dev_only()?;
        Ok(data.to_vec())
    }
}

pub use imp::{protect, unprotect};

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    #[test]
    fn plaintext_storage_is_refused_unless_explicitly_allowed() {
        std::env::remove_var("SHIELD_DEV_PLAINTEXT_STORE");
        assert!(super::protect(b"sdt_x").is_err());
    }
}
