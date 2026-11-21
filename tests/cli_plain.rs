//! With stdout piped, the guided gate fails and `fuuin` prints today's
//! classic output: no rail glyphs, no menu.

use std::process::{Command, Stdio};

#[test]
fn piped_check_output_unchanged() {
    let dir = std::env::temp_dir().join(format!("fuuin-cli-plain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sample.bin");
    std::fs::write(&file, b"hello fuuin").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_fuuin"))
        .arg("--check")
        .arg(&file)
        .env_remove("FUUIN_VT_API_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("fuuin "), "{stdout}");
    assert!(stdout.contains("No VirusTotal key provided"), "{stdout}");
    assert!(!stdout.contains('┌'), "{stdout}");
    assert!(!stdout.contains('◆'), "{stdout}");
}

#[test]
fn piped_no_mode_is_todays_usage_error() {
    let out = Command::new(env!("CARGO_BIN_EXE_fuuin"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("the following required arguments were not provided"),
        "{stderr}"
    );
    assert!(out.stdout.is_empty());
}
