use std::{fs, process::Command};

#[test]
fn cli_checks_profile_assets_without_a_mode_flag() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let home = temp.path().join("runtime");
    let shared = temp.path().join("shared files");
    fs::create_dir(&home)?;
    fs::create_dir(&shared)?;
    // An explicit startup profile may live outside the working directory.
    let profile = temp.path().join("profile.yaml");
    fs::write(
        &profile,
        "proxy-providers: {p: {type: file, path: '../shared files/nodes.yaml'}}",
    )?;

    let check = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_clash-rs"));
        command
            .arg("-d")
            .arg(&home)
            .arg("-f")
            .arg(&profile)
            .arg("-t")
            .env_remove("SAFE_PATHS")
            .env_remove("SKIP_SAFE_PATH_CHECK")
            .env_remove("CLASH_RS_COMPATIBILITY_MODE");
        command
    };
    let denied = check().output()?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("SAFE_PATHS"));
    for (key, value) in [
        ("SAFE_PATHS", shared.as_os_str()),
        ("SKIP_SAFE_PATH_CHECK", "true".as_ref()),
    ] {
        let output = check().env(key, value).output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}
