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

fn scratch_home(tag: &str) -> std::path::PathBuf {
    let home = std::env::temp_dir().join(format!("fuuin-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join("sessions")).unwrap();
    home
}

fn fuuin_with_home(arg: &str, home: Option<&std::path::Path>) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_fuuin"));
    c.arg(arg)
        .env_remove("FUUIN_HOME")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match home {
        Some(h) => c.env("FUUIN_HOME", h),
        None => c.env_remove("HOME"),
    };
    c.output().unwrap()
}

#[test]
fn sessions_flag_prints_paths() {
    let home = scratch_home("sessions");
    let valid = home
        .join("sessions")
        .join("fuuin_a.bin_2026-11-21_10-00-00");
    std::fs::create_dir(&valid).unwrap();
    std::fs::create_dir(home.join("sessions").join("junk")).unwrap();

    let out = fuuin_with_home("--sessions", Some(&home));
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout, format!("{}\n", valid.display()));
    assert!(!stdout.contains('┌'), "{stdout}");
}

#[test]
fn session_dir_flag_prints_the_root() {
    let home = scratch_home("sessiondir");
    let out = fuuin_with_home("--session-dir", Some(&home));
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", home.join("sessions").display())
    );
}

#[test]
fn session_flags_without_home_fail() {
    for arg in ["--sessions", "--session-dir"] {
        let out = fuuin_with_home(arg, None);
        assert_eq!(out.status.code(), Some(1), "{arg}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "error: HOME is not set\n",
            "{arg}"
        );
        assert!(out.stdout.is_empty(), "{arg}");
    }
}
