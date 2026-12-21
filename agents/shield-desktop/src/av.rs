//! Local Shield add-on for the existing Windows Defender engine.
use std::time::Duration;

const USAGE: &str =
    "Usage: shield-desktop av status | av quick-scan --confirm | av update-signatures --confirm";

#[derive(Debug, PartialEq, Eq)]
enum Operation {
    Status,
    QuickScan,
    UpdateSignatures,
}

impl Operation {
    fn parse(args: &[String]) -> Result<Self, &'static str> {
        match args {
            [op] if op == "status" => Ok(Self::Status),
            [op, consent] if op == "quick-scan" && consent == "--confirm" => Ok(Self::QuickScan),
            [op, consent] if op == "update-signatures" && consent == "--confirm" => {
                Ok(Self::UpdateSignatures)
            }
            _ => Err(USAGE),
        }
    }

    fn command(&self) -> (&'static str, Duration) {
        match self {
            Self::Status => (
                "$ErrorActionPreference = 'Stop'; $s = Defender\\Get-MpComputerStatus; if ($null -eq $s) { throw 'Defender unavailable' }; $s | Select-Object AMRunningMode,AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,DefenderSignaturesOutOfDate,AntivirusSignatureVersion,QuickScanAge | ConvertTo-Json -Compress",
                Duration::from_secs(30),
            ),
            Self::QuickScan => (
                "$ErrorActionPreference = 'Stop'; Defender\\Start-MpScan -ScanType QuickScan",
                Duration::from_secs(120),
            ),
            Self::UpdateSignatures => (
                "$ErrorActionPreference = 'Stop'; Defender\\Update-MpSignature",
                Duration::from_secs(120),
            ),
        }
    }
}

pub(super) fn run(args: &[String]) -> Result<(), String> {
    let operation = Operation::parse(args)?;
    let executable = defender_executable()?;
    if !executable.is_absolute() || !executable.is_file() {
        return Err("Windows PowerShell is unavailable.".into());
    }
    let (script, deadline) = operation.command();
    let fixed_script = format!(
        "$ErrorActionPreference = 'Stop'; Import-Module (Join-Path $PSHOME 'Modules/Defender/Defender.psd1'); {script}"
    );
    let output = super::powershell_bounded(executable.as_os_str(), &fixed_script, None, deadline)
        .map_err(|error| match error {
            "windows_operation_timeout" => {
                "Defender did not respond in time. The operation may still be running in Windows Security."
            }
            _ => "Defender did not complete the request. Check that Defender is available and that your local account is permitted to run this operation.",
        })?;
    match operation {
        Operation::Status => {
            let value: serde_json::Value =
                serde_json::from_str(&output).map_err(|_| "Defender status was not readable.")?;
            if !value.is_object() {
                return Err("Defender status was not readable.".into());
            }
            println!(
                "{}",
                serde_json::json!({
                    "provider": "Microsoft Defender Antivirus",
                    "activeRealTimeProtection": active_protection(&value),
                    "status": value,
                })
            );
        }
        Operation::QuickScan => {
            println!("Defender accepted the quick-scan request. See Windows Security for results.");
        }
        Operation::UpdateSignatures => {
            println!(
                "Defender accepted the update request. Recheck status for the signature version."
            );
        }
    }
    Ok(())
}

fn active_protection(status: &serde_json::Value) -> bool {
    status["AMRunningMode"].as_str() == Some("Normal")
        && status["AMServiceEnabled"].as_bool() == Some(true)
        && status["AntivirusEnabled"].as_bool() == Some(true)
        && status["RealTimeProtectionEnabled"].as_bool() == Some(true)
}

#[cfg(windows)]
fn defender_executable() -> Result<std::path::PathBuf, String> {
    let system = shield_defender_system_path::system_directory()
        .map_err(|_| "Cannot resolve the Windows system directory.")?;
    Ok(system
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe"))
}

#[cfg(not(windows))]
fn defender_executable() -> Result<std::path::PathBuf, String> {
    Err("The Microsoft Defender Antivirus add-on is Windows-only.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Operation, &'static str> {
        Operation::parse(&args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>())
    }

    #[cfg(windows)]
    #[test]
    fn resolves_system_powershell_without_invoking_it() {
        let executable = defender_executable().unwrap();
        assert!(executable.is_absolute());
        assert!(executable.is_file());
    }

    #[test]
    fn active_requires_normal_mode_and_all_protection_flags() {
        let mut status = serde_json::json!({
            "AMRunningMode": "Normal",
            "AMServiceEnabled": true,
            "AntivirusEnabled": true,
            "RealTimeProtectionEnabled": true,
        });
        assert!(active_protection(&status));
        for mode in [
            "Passive Mode",
            "EDR Block Mode",
            "SxS Passive Mode",
            "unknown",
        ] {
            status["AMRunningMode"] = serde_json::json!(mode);
            assert!(!active_protection(&status));
        }
        status["AMRunningMode"] = serde_json::json!("Normal");
        status["RealTimeProtectionEnabled"] = serde_json::Value::Null;
        assert!(!active_protection(&status));
    }

    #[test]
    fn only_exact_local_opt_in_enables_mutation() {
        assert_eq!(parse(&["status"]), Ok(Operation::Status));
        assert_eq!(
            parse(&["quick-scan", "--confirm"]),
            Ok(Operation::QuickScan)
        );
        assert_eq!(
            parse(&["update-signatures", "--confirm"]),
            Ok(Operation::UpdateSignatures)
        );
        for invalid in [
            vec![],
            vec!["quick-scan"],
            vec!["update-signatures"],
            vec!["status", "--confirm"],
            vec!["quick-scan", "--confirm", "C:\\any"],
            vec!["update-signatures", "--confirm", "-UpdateSource"],
            vec!["quick-scan; echo a", "--confirm"],
            vec!["full-scan", "--confirm"],
        ] {
            assert_eq!(parse(&invalid), Err(USAGE));
        }
    }
}
