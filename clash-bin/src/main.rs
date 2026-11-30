#![feature(cfg_version)]
#![cfg_attr(not(version("1.88.0")), feature(let_chains))]

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

use human_panic::{Metadata, setup_panic};
#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap")))]
use tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap")))]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Tune jemalloc for low-memory environments (e.g. routers with 128MB RAM).
///
/// **On-demand activation**: only called when the user has opted into memory
/// limiting via `CLASH_RS_MEM_LIMIT_MB`.  Users who don't set the limit keep
/// jemalloc's defaults (10s decay) for maximum throughput.
///
/// Sets short decay times so freed pages are returned to the OS quickly,
/// instead of being cached indefinitely.  This trades a small amount of
/// CPU (more frequent madvise calls) for significantly lower RSS after
/// traffic bursts.
///
/// Override at runtime with `MALLOC_CONF=dirty_decay_ms:5000,...`.
#[cfg(all(feature = "jemallocator", not(feature = "dhat-heap")))]
fn tune_jemalloc() {
    // If MALLOC_CONF is explicitly provided by the user, honor it and avoid
    // overriding.
    if std::env::var("MALLOC_CONF").is_ok() {
        return;
    }

    // Only tune when the user has explicitly enabled memory limiting.
    // Otherwise keep jemalloc defaults (10s decay) for max throughput.
    let enabled = match std::env::var("CLASH_RS_MEM_LIMIT_MB") {
        Ok(val) => {
            let val = val.trim();
            let num_str = if let Some(rest) = val.strip_suffix(":hard") {
                rest
            } else if let Some(rest) = val.strip_suffix(":soft") {
                rest
            } else {
                val
            };
            match num_str.parse::<u64>() {
                Ok(mb) => mb > 0,
                Err(_) => false,
            }
        }
        Err(_) => false,
    };
    if !enabled {
        return;
    }

    // dirty_decay_ms: how long dirty pages are kept before being purged.
    // Shorter = faster RSS reclamation, slightly more CPU.
    //
    // tikv-jemalloc-ctl 0.7's `opt` module doesn't expose dirty_decay_ms /
    // muzzy_decay_ms (they are read-only startup options).  We use the raw
    // mallctl API to set per-arena decay values at runtime.
    //
    // IMPORTANT: raw::write requires null-terminated name strings (validated
    // by `validate_name` which asserts `*name.last() == b'\0'`).  We append
    // `\0` to every key.  The value type must match jemalloc's `ssize_t`:
    // on 64-bit it's i64, on 32-bit (e.g. armv7-musl) it's i32.  Using `isize`
    // matches the platform's native ssize_t size automatically.
    use tikv_jemalloc_ctl::raw;
    let decay_ms: isize = 1000;

    // Update decay for already-existing arenas.
    // (Setting `arenas.dirty_decay_ms` only affects FUTURE arenas created
    // after this call, and is read-only in some jemalloc builds — so we
    // iterate existing arenas directly.  New arenas are rare in a long-running
    // proxy, and they inherit a reasonable default.)
    let narenas = tikv_jemalloc_ctl::arenas::narenas::read().unwrap_or(0);
    for i in 0..narenas {
        // Use CString-style null-terminated bytes; format! + push('\0') avoids
        // allocating a CString and keeps the lifetime local to the call.
        let dirty_key = format!("arena.{}.dirty_decay_ms\0", i);
        let muzzy_key = format!("arena.{}.muzzy_decay_ms\0", i);
        unsafe {
            let _ = raw::write(dirty_key.as_bytes(), decay_ms);
            let _ = raw::write(muzzy_key.as_bytes(), decay_ms);
        }
    }
}

#[cfg(not(all(feature = "jemallocator", not(feature = "dhat-heap"))))]
fn tune_jemalloc() {}

extern crate clash_lib as clash;

mod signals;

use clap::Parser;
use clash::TokioRuntime;
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::exit,
};

#[derive(Parser, Debug)]
#[clap(author, about, long_about = None)]
struct Cli {
    #[clap(short, long, value_parser, value_name = "DIRECTORY")]
    directory: Option<PathBuf>,

    #[clap(
        short,
        long,
        visible_short_aliases = ['f'], // -f is used by clash, it is a compatibility option
        value_parser,
        value_name = "FILE",
        default_value = "config.yaml",
        help = "Specify configuration file"
    )]
    config: PathBuf,
    #[clap(
        short = 't',
        long,
        value_parser,
        default_value = "false",
        help = "Test configuration and exit"
    )]
    test_config: bool,
    #[clap(
        short,
        long,
        visible_short_aliases = ['V'],
        value_parser,
        default_value = "false",
        help = "Print clash-rs version and exit"
    )]
    version: bool,
    #[clap(short, long, help = "Additionally log to file")]
    log_file: Option<String>,

    #[clap(
        long,
        value_parser,
        default_value = "false",
        help = "Enable crash report to help improve clash"
    )]
    help_improve: bool,

    #[clap(
        long,
        visible_aliases = ["ext-ctl-pipe", "ext-ctl-unix"],
        value_parser,
        value_name = "IPC_PATH",
        help = "Specify the IPC path for the controller"
    )]
    controller_ipc: Option<String>,

    #[cfg(windows)]
    #[clap(
        long,
        env = "LISTEN_NAMEDPIPE_SDDL",
        hide_env_values = true,
        help = "Set the security descriptor for the controller named pipe"
    )]
    controller_pipe_sddl: Option<String>,

    #[clap(
        long,
        help = "Enable compatibility mode, which make behaviors more consistent \
                with mihomo but may cause some issues. It is recommended to enable \
                this if you are using clash verge."
    )]
    compatibility: bool,

    /// Confine configuration paths to the runtime directory prepared by the
    /// service.
    #[clap(long, requires = "directory", conflicts_with = "log_file")]
    service_mode: bool,

    #[clap(
        long,
        help = "Reject configuration files that contain unrecognised fields. By \
                default clash-rs silently ignores unknown fields so that profiles \
                shared with other clients (e.g. clash-for-android) load without \
                errors."
    )]
    strict_config: bool,
}

/// Returns `true` if the env var is set to `1` or `true` (case-insensitive).
fn env_truthy(name: &str) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"),
        Err(_) => false,
    }
}

#[cfg(windows)]
fn pipe_sddl_override(sddl: Option<String>) -> Option<String> {
    sddl.filter(|value| !value.is_empty())
}

fn main() -> anyhow::Result<()> {
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();

    // Tune jemalloc early so all subsequent allocations benefit from short
    // decay times (faster RSS reclamation on low-memory devices).
    tune_jemalloc();

    // Those arguments are for compatibility with `mihomo`
    // Technically, I do not think `mihomo` is a modern/standard POSIX Cli
    // program
    let args: Vec<String> = std::env::args()
        .map(|arg| match arg.as_str() {
            "-ext-ctl-unix" => "--ext-ctl-unix".to_string(),
            "-ext-ctl-pipe" => "--ext-ctl-pipe".to_string(),
            _ => arg,
        })
        .collect();
    let mut cli = Cli::parse_from(args);

    cli.compatibility = cli.service_mode
        || cli.compatibility
        || env_truthy("CLASH_RS_COMPATIBILITY_MODE");

    if cli.version {
        println!(
            "{} {}",
            env!("CARGO_PKG_NAME"),
            env!("CLASH_VERSION_OVERRIDE") // Generated by build.rs
        );
        exit(0)
    }

    // Older Verge services omit the confinement flag.
    if !cli.service_mode
        && let Some(parent) = std::env::current_exe()?.parent()
        && parent
            .file_name()
            .is_some_and(|s| s.eq_ignore_ascii_case("cores"))
        && parent
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|s| s.eq_ignore_ascii_case("clash-verge-service"))
    {
        anyhow::bail!("the Verge service must launch this core with --service-mode");
    }

    let directory =
        std::path::absolute(cli.directory.as_deref().unwrap_or(Path::new(".")))?;
    let paths = clash::config::safe_paths::SafePaths::install(
        &directory,
        cli.service_mode,
        cli.compatibility,
    )?;
    let file = if cli.service_mode {
        anyhow::ensure!(
            cli.test_config
                || cli.controller_ipc.as_deref().is_some_and(|p| !p.is_empty()),
            "service mode requires a controller IPC endpoint"
        );
        #[cfg(windows)]
        anyhow::ensure!(
            cli.test_config
                || cli
                    .controller_pipe_sddl
                    .as_deref()
                    .is_some_and(|s| !s.is_empty()),
            "service mode requires a named pipe security descriptor"
        );
        paths.config_file(&cli.config)?
    } else {
        directory.join(cli.config)
    }
    .to_string_lossy()
    .into_owned();

    if !cli.service_mode && !Path::new(&file).exists() {
        let default_config = "port: 7890";
        let mut config_file = match std::fs::File::create(&file) {
            Ok(config_file) => config_file,
            _ => {
                eprintln!("default profile cannot be created: {file}");
                exit(1);
            }
        };

        if config_file.write_all(default_config.as_bytes()).is_err() {
            eprintln!("default profile cannot be written: {file}");
            exit(1);
        };

        println!(
            "the configuration file cannot be found, the template has been created \
             and used: {file}"
        );
    }

    let parse_config = || {
        let cfg = clash::Config::File(file.clone());
        if cli.strict_config {
            cfg.try_parse_strict()
        } else {
            cfg.try_parse()
        }
    };

    if cli.test_config {
        match parse_config() {
            Ok(_) => {
                println!("configuration file {file} test is successful");
                exit(0);
            }
            Err(e) => {
                eprintln!("configuration file {file} test failed: {e}");
                exit(1);
            }
        }
    }

    // NOTE: set this up before Sentry
    setup_panic!(
        Metadata::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
            .authors(env!("CARGO_PKG_AUTHORS"))
            .homepage(env!("CARGO_PKG_HOMEPAGE"))
            .support(
                "Open an issue on GitHub: https://github.com/Watfaq/clash-rs/issues"
            )
    );

    let mut _guard = None;
    if cli.help_improve {
        let mut options = sentry::ClientOptions::default();
        options.release = sentry::release_name!();
        _guard = Some(sentry::init((env!("SENTRY_DSN"), options)));
    }

    let config = parse_config()
        .inspect_err(|err| eprintln!("Failed to parse configuration: {err}"))?;

    let mut launch_dir = None;
    if cli.compatibility {
        println!(
            "Compatibility mode enabled. This may cause some issues, but it is \
             recommended to enable this if you are using clash verge."
        );
        if cli.directory.is_some() && !cli.service_mode {
            // A restart returns to the launch directory, as relative
            // command-line arguments refer to it.
            launch_dir = std::env::current_dir().ok();
            std::env::set_current_dir(&directory)?;
        }
    }

    signals::handle()?;
    clash::start_scaffold_with_overrides(
        clash::Options {
            config: clash::Config::Internal(config),
            cwd: Some(directory.to_string_lossy().into_owned()),
            rt: Some(TokioRuntime::MultiThread),
            log_file: cli.log_file,
            config_path: Some(file),
        },
        clash::StartupOverrides {
            controller_ipc: cli.controller_ipc,
            #[cfg(windows)]
            controller_pipe_sddl: pipe_sddl_override(cli.controller_pipe_sddl),
            compatibility: cli.compatibility,
            standalone: true,
            launch_dir,
        },
    )
    .inspect_err(|err| eprintln!("Failed to start clash: {err}"))?;
    Ok(())
}

#[cfg(all(windows, test))]
#[test]
fn controller_pipe_sddl_accepts_env_and_prefers_cli() -> anyhow::Result<()> {
    use clap::CommandFactory;

    let key = "LISTEN_NAMEDPIPE_SDDL";
    let cmd = Cli::command();
    let option = cmd
        .get_arguments()
        .find(|arg| arg.get_id() == "controller_pipe_sddl")
        .unwrap();
    assert_eq!(option.get_env(), Some(std::ffi::OsStr::new(key)));
    assert_eq!(
        pipe_sddl_override(Cli::try_parse_from(["clash-rs"])?.controller_pipe_sddl),
        std::env::var(key).ok().filter(|sddl| !sddl.is_empty())
    );
    let explicit = "D:(A;;GA;;;SY)";
    for (value, expected) in [("", None), (explicit, Some(explicit))] {
        let cli =
            Cli::try_parse_from(["clash-rs", "--controller-pipe-sddl", value])?;
        assert_eq!(
            pipe_sddl_override(cli.controller_pipe_sddl).as_deref(),
            expected
        );
    }
    Ok(())
}

#[cfg(test)]
mod env_truthy_tests {
    use super::env_truthy;
    use std::sync::Mutex;

    const KEY: &str = "CLASH_RS_COMPATIBILITY_MODE_TEST";
    // Cargo runs tests in parallel — serialize env-var mutation within this
    // module so the three cases don't observe each other's writes.
    static GUARD: Mutex<()> = Mutex::new(());

    fn with<F: FnOnce()>(value: Option<&str>, f: F) {
        let _g = GUARD.lock().unwrap_or_else(|e| e.into_inner());
        match value {
            Some(v) => unsafe { std::env::set_var(KEY, v) },
            None => unsafe { std::env::remove_var(KEY) },
        }
        f();
        unsafe { std::env::remove_var(KEY) };
    }

    #[test]
    fn unset_is_false() {
        with(None, || assert!(!env_truthy(KEY)));
    }

    #[test]
    fn accepts_one_and_true_case_insensitive() {
        for v in ["1", "true", "TRUE", "True", " true ", "  1 "] {
            with(Some(v), || {
                assert!(env_truthy(KEY), "{v:?} should be truthy")
            });
        }
    }

    #[test]
    fn rejects_other_values() {
        for v in ["0", "false", "yes", "on", "", "2", "truthy"] {
            with(Some(v), || {
                assert!(!env_truthy(KEY), "{v:?} should be falsy")
            });
        }
    }
}
