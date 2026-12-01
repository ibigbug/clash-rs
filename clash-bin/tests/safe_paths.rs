use std::{fs, path::Path, process::Command};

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

    let check = |exe: &Path, file: &Path| {
        let mut command = Command::new(exe);
        command
            .arg("-d")
            .arg(&home)
            .arg("-f")
            .arg(file)
            .arg("-t")
            .env_remove("SAFE_PATHS")
            .env_remove("SKIP_SAFE_PATH_CHECK")
            .env_remove("CLASH_RS_COMPATIBILITY_MODE");
        command
    };
    let exe = Path::new(env!("CARGO_BIN_EXE_clash-rs"));
    let denied = check(exe, &profile).output()?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("SAFE_PATHS"));
    for (key, value) in [
        ("SAFE_PATHS", shared.as_os_str()),
        ("SKIP_SAFE_PATH_CHECK", "true".as_ref()),
    ] {
        let output = check(exe, &profile).env(key, value).output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Reproduce the service's installation layout without installing a service.
    let cores = temp.path().join("clash-verge-service/cores");
    fs::create_dir_all(&cores)?;
    let managed = cores.join(exe.file_name().unwrap());
    fs::copy(exe, &managed)?;
    let external_profile = check(&managed, &profile)
        .env("SAFE_PATHS", &shared)
        .output()?;
    assert!(!external_profile.status.success());
    assert!(
        String::from_utf8_lossy(&external_profile.stderr).contains("SAFE_PATHS")
    );
    let prepared = home.join("config.yaml");
    fs::copy(&profile, &prepared)?;
    let denied = check(&managed, &prepared).output()?;
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("SAFE_PATHS"));
    let output = check(&managed, &prepared)
        .env("SAFE_PATHS", shared)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
