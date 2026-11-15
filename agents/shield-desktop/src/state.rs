//! What the agent keeps between runs: which backend it talks to, which device it is, and the token,
//! protected at rest. Default location: `%ProgramData%\Basyrix\Shield` on Windows; the
//! `SHIELD_STATE_DIR` variable overrides it for tests.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::protect;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub base_url: String,
    pub device_id: String,
    /// Empty for a personal device.
    #[serde(default)]
    pub organisation: String,
}

pub fn state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SHIELD_STATE_DIR") {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/var/lib"));
    base.join("Basyrix").join("Shield")
}

/// Writes the state and the protected token. Nothing is written until the token is protected, so
/// a failure never leaves a readable token behind.
pub fn save(dir: &Path, state: &State, token: &str) -> Result<(), String> {
    let sealed = protect::protect(token.as_bytes())?;
    fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    fs::write(dir.join("device.token"), hex(&sealed)).map_err(|e| format!("could not write the token: {e}"))?;
    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(dir.join("state.json"), json).map_err(|e| format!("could not write the state: {e}"))
}

pub fn load(dir: &Path) -> Result<(State, String), String> {
    let state: State = serde_json::from_str(
        &fs::read_to_string(dir.join("state.json")).map_err(|_| "this device is not enrolled (no state.json)".to_owned())?,
    )
    .map_err(|e| format!("state.json is unreadable: {e}"))?;
    let sealed = unhex(&fs::read_to_string(dir.join("device.token")).map_err(|_| "the device token is missing".to_owned())?)?;
    let token = String::from_utf8(protect::unprotect(&sealed)?).map_err(|_| "the device token is unreadable".to_owned())?;
    Ok((state, token))
}

/// Removes everything the agent stored. Used by `uninstall`.
pub fn forget(dir: &Path) -> Result<(), String> {
    for name in ["device.token", "state.json"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not remove {name}: {e}")),
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err("the device token file is damaged".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "the device token file is damaged".to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_damage() {
        let bytes = [0u8, 15, 255, 16];
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex("abc").is_err());
        assert!(unhex("zz").is_err());
    }

    #[test]
    fn forget_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("shield-forget-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        forget(&dir).unwrap();
        forget(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
