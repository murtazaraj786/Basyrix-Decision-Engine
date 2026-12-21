//! Narrow platform adapter for resolving the system directory without environment or PATH lookup.
#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::io;
use std::path::PathBuf;

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(buffer: *mut u16, capacity: u32) -> u32;
}

pub fn system_directory() -> io::Result<PathBuf> {
    const CAPACITY: u32 = 32_768;
    let mut buffer = vec![0_u16; CAPACITY as usize];
    // SAFETY: The buffer holds CAPACITY writable u16 elements and lives until the call returns.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), CAPACITY) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= CAPACITY || buffer[length as usize] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid system directory length",
        ));
    }
    let path = String::from_utf16(&buffer[..length as usize])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let path = PathBuf::from(path);
    if !path.is_absolute() || !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid system directory",
        ));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolves_absolute_existing_directory() {
        let path = super::system_directory().unwrap();
        assert!(path.is_absolute());
        assert!(path.is_dir());
    }
}
