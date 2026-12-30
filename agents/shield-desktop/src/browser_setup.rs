//! Explicit owner-driven setup for the bundled, unsigned browser developer preview.
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

// Use the OS .NET framework primitive directly; some Windows PowerShell hosts do not load
// the Get-FileHash cmdlet. Stream only the explicitly identified local executable.
const EXECUTABLE_HASH_SCRIPT: &str = "$ErrorActionPreference='Stop'; $stream=[IO.File]::OpenRead($env:SHIELD_BROWSER_SETUP_PATH); try { if ($stream.Length -le 0 -or $stream.Length -gt 134217728) { throw 'Invalid executable size' }; $hash=[Security.Cryptography.SHA256]::Create(); try { [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','') } finally { $hash.Dispose() } } finally { $stream.Dispose() }";
const BUNDLE: &[(&str, &[u8])] = &[
    (
        "manifest.json",
        include_bytes!("../../../extensions/shield-browser/manifest.json"),
    ),
    (
        "background.js",
        include_bytes!("../../../extensions/shield-browser/background.js"),
    ),
    (
        "content.js",
        include_bytes!("../../../extensions/shield-browser/content.js"),
    ),
    (
        "options.css",
        include_bytes!("../../../extensions/shield-browser/options.css"),
    ),
    (
        "options.html",
        include_bytes!("../../../extensions/shield-browser/options.html"),
    ),
    (
        "options.js",
        include_bytes!("../../../extensions/shield-browser/options.js"),
    ),
    (
        "policy.js",
        include_bytes!("../../../extensions/shield-browser/policy.js"),
    ),
];
const MAX_EXECUTABLE_BYTES: u64 = 128 * 1024 * 1024;
type Browser = (&'static str, &'static str, &'static str);
const BROWSERS: &[Browser] = &[
    ("chrome", "Google Chrome", "chrome://extensions"),
    ("edge", "Microsoft Edge", "edge://extensions"),
    ("brave", "Brave", "brave://extensions"),
    ("vivaldi", "Vivaldi", "vivaldi://extensions"),
    ("opera", "Opera / Opera GX", "opera:extensions"),
    ("chromium", "Chromium", "chrome://extensions"),
];
fn recognized(raw: &str) -> Result<Vec<&'static Browser>, String> {
    let ids: Vec<String> =
        serde_json::from_str(raw).map_err(|_| "Invalid browser discovery response")?;
    Ok(BROWSERS
        .iter()
        .filter(|(id, _, _)| ids.iter().any(|v| v == id))
        .collect())
}
fn manifest_header_matches(value: &Value, size: u64) -> bool {
    let expected = &value["windows"];
    (1..=MAX_EXECUTABLE_BYTES).contains(&size)
        && value["version"].as_str() == Some(env!("CARGO_PKG_VERSION"))
        && value["preview"].as_bool() == Some(true)
        && value["signed"].as_bool() == Some(false)
        && expected["file"].as_str() == Some("basyrix-shield-windows-x64.exe")
        && expected["size"].as_u64() == Some(size)
}
fn manifest_matches(value: &Value, size: u64, sha256: &str) -> bool {
    manifest_header_matches(value, size)
        && sha256.len() == 64
        && sha256.bytes().all(|b| b.is_ascii_hexdigit())
        && value["windows"]["sha256"]
            .as_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(sha256))
}
fn confirm(prompt: &str) -> Result<bool, String> {
    print!("{prompt} [y/N] ");
    io::stdout()
        .flush()
        .map_err(|_| "Cannot display confirmation")?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|_| "Cannot read confirmation")?;
    Ok(answer.trim().eq_ignore_ascii_case("y"))
}
fn stage(parent: &Path) -> Result<PathBuf, String> {
    let dir = parent.join(format!(
        "basyrix-shield-browser-preview-{}",
        uuid::Uuid::new_v4()
    ));
    fs::create_dir(&dir).map_err(|_| "Cannot create a fresh preview directory")?;
    for (name, bytes) in BUNDLE {
        // Names are compile-time constants, never manifest/archive/registry input.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))
            .map_err(|_| "Cannot create preview file; do not load an incomplete directory")?;
        file.write_all(bytes)
            .map_err(|_| "Cannot write preview file; do not load an incomplete directory")?;
    }
    Ok(dir)
}
pub fn setup(args: &[String]) -> Result<(), String> {
    if args.len() == 1 && args[0] == "--dry-run" {
        let candidates = recognized(r#"["edge","chrome","unsupported","edge"]"#)?;
        for (_, title, page) in candidates {
            println!("Mock candidate: {title}; {page}");
        }
        println!("Dry-run: mock discovery only. No registry, browser, network or file changes.");
        return Ok(());
    }
    if !cfg!(windows) || args.len() != 1 {
        return Err("Usage on Windows: shield-desktop browser-setup <official-release-manifest.json> | browser-setup --dry-run".into());
    }
    println!("Basyrix Shield browser setup: unsigned developer preview, not a store-published extension.");
    println!("Only use a browser and Windows device that you own or are authorized to manage.");
    println!("This reads local installation candidates, not profiles. No browser is launched, modified or enrolled.");
    let raw =
        super::powershell_browser(include_str!("browser_discovery.ps1")).map_err(str::to_owned)?;
    let discovered = recognized(&raw)?;
    if discovered.is_empty() {
        println!("No recognized local Chromium browser candidates. Portable and other variants may require manual detection.");
        return Ok(());
    }
    let mut selected = Vec::new();
    for (_, title, page) in discovered {
        if confirm(&format!("Possible {title} installation (publisher not verified); prepare manual setup instructions?"))? {
            selected.push((title, page));
        }
    }
    if selected.is_empty() {
        println!("No browsers selected. Nothing changed.");
        return Ok(());
    }

    // Manifest must be obtained separately from the official HTTPS distribution endpoint.
    // A matching hash detects inconsistent bytes, NOT authenticity or trusted signing.
    println!("Use only the official release manifest obtained from https://spyshield.basyrix.com/downloads/agents/shield-agents-release.json.");
    if !confirm("Have you independently obtained that manifest from the official site, and accept the unsigned preview?")? {
        println!("Cancelled. Nothing changed.");
        return Ok(());
    }
    let mut bytes = Vec::new();
    fs::File::open(&args[0])
        .map_err(|_| "Cannot open release manifest")?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| "Cannot read release manifest")?;
    if bytes.len() > 65536 {
        return Err("Release manifest is too large".into());
    }
    let manifest: Value = serde_json::from_slice(&bytes).map_err(|_| "Invalid release manifest")?;
    let exe = std::env::current_exe().map_err(|_| "Cannot identify this executable")?;
    let metadata = fs::metadata(&exe).map_err(|_| "Cannot inspect this executable")?;
    let size = metadata.len();
    if !metadata.is_file() || !manifest_header_matches(&manifest, size) {
        return Err(
            "This executable's size or release metadata does not match; nothing staged".into(),
        );
    }
    let hash =
        super::powershell_browser_path(EXECUTABLE_HASH_SCRIPT, &exe).map_err(str::to_owned)?;
    if !manifest_matches(&manifest, size, hash.trim()) {
        return Err(
            "This executable does not match the official release manifest; nothing staged".into(),
        );
    }
    let bundled: Value =
        serde_json::from_slice(BUNDLE[0].1).map_err(|_| "Invalid embedded extension")?;
    if bundled["name"].as_str() != Some("Basyrix Shield")
        || bundled["version"].as_str() != Some(env!("CARGO_PKG_VERSION"))
        || bundled["manifest_version"].as_u64() != Some(3)
    {
        return Err("Embedded extension version/identity mismatch; nothing staged".into());
    }
    let parent = std::env::current_dir().map_err(|_| "Cannot determine current directory")?;
    let local =
        super::powershell_browser_path(include_str!("browser_staging_directory.ps1"), &parent)
            .map_err(|_| {
                "Choose a writable local fixed-drive directory without junctions or symbolic links"
            })?;
    if local.trim() != "local" {
        return Err(
            "Choose a writable local fixed-drive directory without junctions or symbolic links"
                .into(),
        );
    }
    println!("Checksum and version match; this does not establish a signed publisher or official extension ID.");
    println!("A NEW directory will be created inside {}. Keep that directory in place while using the preview.", parent.display());
    if !confirm("Stage the bundled extension files here?")? {
        println!("Cancelled. Nothing changed.");
        return Ok(());
    }
    let dir = stage(&parent)?;
    println!("Bundled preview ready at: {}", dir.display());
    for (title, page) in selected {
        println!(
            "\n{title}: open your genuine browser yourself; type {page} into its address bar."
        );
        println!("If your browser and organization allow developer previews, choose Developer mode then Load unpacked (Opera: Load Extension) and select the directory above.");
        println!("Review permissions and confirm in your browser. If it disallows developer previews, stop; do not bypass the restriction.");
    }
    println!("No installation or activation was performed. Chromium 120+ is required; non-Chrome/Edge variants are not end-to-end certified.");
    println!("To remove the preview, use each browser's own Extensions settings, then remove the staged directory.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_known_unique_browser_ids() {
        let v = recognized(r#"["chrome","chrome","../../evil","msedge.exe","edge","firefox","opera","vivaldi","brave","chromium"]"#).unwrap();
        assert_eq!(v.len(), 6);
        assert!(recognized("malformed").is_err());
        assert!(recognized("[]").unwrap().is_empty());
    }
    #[test]
    fn manifest_requires_exact_unsigned_build() {
        let hash = "a".repeat(64);
        let valid = serde_json::json!({"version":env!("CARGO_PKG_VERSION"),"signed":false,"preview":true,"windows":{"file":"basyrix-shield-windows-x64.exe","size":123,"sha256":hash}});
        assert!(manifest_matches(&valid, 123, &hash));
        assert!(!manifest_matches(&valid, 124, &hash));
        assert!(!manifest_matches(&valid, 123, "bad"));
        let mut oversized = valid.clone();
        oversized["windows"]["size"] = Value::from(MAX_EXECUTABLE_BYTES + 1);
        assert!(!manifest_matches(
            &oversized,
            MAX_EXECUTABLE_BYTES + 1,
            &hash
        ));
        for (key, val) in [
            ("signed", Value::Bool(true)),
            ("preview", Value::Bool(false)),
            ("version", Value::String("9.9.9".into())),
        ] {
            let mut wrong = valid.clone();
            wrong[key] = val;
            assert!(!manifest_matches(&wrong, 123, &hash));
        }
        let mut wrong = valid.clone();
        wrong["windows"]["file"] = Value::String("../other.exe".into());
        assert!(!manifest_matches(&wrong, 123, &hash));
    }
    #[test]
    fn stages_only_reviewed_files_in_fresh_directory() {
        let parent = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&parent).unwrap();
        fs::write(parent.join("manifest.json"), b"existing").unwrap();
        #[cfg(windows)]
        {
            // Use the actual release helper and non-secret path environment transport.
            let output = super::super::powershell_browser_path(
                include_str!("browser_staging_directory.ps1"),
                &parent,
            )
            .unwrap();
            assert_eq!(output.trim(), "local");
            assert!(super::super::powershell_browser_path(
                include_str!("browser_staging_directory.ps1"),
                &parent.join("..")
            )
            .is_err());
            let hash = super::super::powershell_browser_path(
                EXECUTABLE_HASH_SCRIPT,
                &parent.join("manifest.json"),
            )
            .unwrap();
            assert_eq!(
                hash.trim().to_ascii_lowercase(),
                "afafb16ac47b9b3da9825787ce354896fce376ae6cb1b5a157fa682a122011a1"
            );
            fs::write(parent.join("empty-fixture"), b"").unwrap();
            assert!(super::super::powershell_browser_path(
                EXECUTABLE_HASH_SCRIPT,
                &parent.join("empty-fixture")
            )
            .is_err());
        }
        let a = stage(&parent).unwrap();
        let b = stage(&parent).unwrap();
        assert_ne!(a, b);
        assert_eq!(fs::read(parent.join("manifest.json")).unwrap(), b"existing");
        assert_eq!(fs::read_dir(&a).unwrap().count(), BUNDLE.len());
        for (name, bytes) in BUNDLE {
            assert_eq!(fs::read(a.join(name)).unwrap(), *bytes);
        }
        fs::remove_dir_all(parent).unwrap();
    }
}
