use std::process::Command;

#[test]
fn mutation_without_confirmation_is_rejected_before_os_dispatch() {
    for operation in ["quick-scan", "update-signatures"] {
        let output = Command::new(env!("CARGO_BIN_EXE_shield-desktop"))
            .args(["av", operation])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--confirm"));
        assert!(output.stdout.is_empty());
    }
}

#[cfg(not(windows))]
#[test]
fn unsupported_status_fails_without_running_the_agent() {
    let output = Command::new(env!("CARGO_BIN_EXE_shield-desktop"))
        .args(["av", "status"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Windows-only"));
    assert!(output.stdout.is_empty());
}
