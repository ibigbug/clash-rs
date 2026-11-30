//! File access policy for configuration-supplied paths in the CLI core.
use std::{
    path::{Component, Path, PathBuf},
    sync::OnceLock,
};

use crate::{
    Error, Result, StartupOverrides,
    common::tls::is_inline_pem,
    config::internal::{
        InternalConfig,
        config::RuleProviderDef,
        listener::{InboundOpts, InboundProviderDef},
        proxy::{
            OutboundProxy, OutboundProxyProtocol as Proxy, OutboundProxyProviderDef,
        },
    },
};

static ROOT: OnceLock<SafePaths> = OnceLock::new();

struct AllowedRoot {
    directory: PathBuf,
    canonical: PathBuf,
}

pub struct SafePaths {
    home: AllowedRoot,
    extra_roots: Vec<AllowedRoot>,
    skip_check: bool,
    managed: bool,
    compatibility: bool,
}

// Return the cleaned spelling to the caller so the filesystem sees the same
// components used to select the allowed root.
fn clean_absolute(path: &Path) -> PathBuf {
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                cleaned.pop();
            }
            Component::CurDir => (),
            part => cleaned.push(part.as_os_str()),
        }
    }
    cleaned
}

fn invalid_path() -> Error {
    Error::InvalidConfig(
        "path must be inside the working directory or SAFE_PATHS".into(),
    )
}

impl SafePaths {
    pub fn install(
        directory: &Path,
        managed: bool,
        compatibility: bool,
    ) -> Result<&'static Self> {
        let policy = Self::from_settings(
            directory,
            managed,
            compatibility,
            &std::env::var_os("SAFE_PATHS").unwrap_or_default(),
            &std::env::var("SKIP_SAFE_PATH_CHECK").unwrap_or_default(),
        )?;
        ROOT.set(policy)
            .map_err(|_| Error::InvalidConfig("path policy already set".into()))?;
        ROOT.get()
            .ok_or_else(|| Error::Operation("missing path policy".into()))
    }

    fn from_settings(
        directory: &Path,
        managed: bool,
        compatibility: bool,
        safe_paths: &std::ffi::OsStr,
        skip_check: &str,
    ) -> Result<Self> {
        // A privileged service only trusts its prepared runtime directory.
        let safe_paths = if managed {
            std::ffi::OsStr::new("")
        } else {
            safe_paths
        };
        let directory = std::path::absolute(directory)?;
        let canonical = std::fs::canonicalize(&directory)?;
        let extra_roots = std::env::split_paths(safe_paths)
            .map(|path| match path.to_str() {
                Some(s) => PathBuf::from(s.trim()),
                None => path,
            })
            .filter(|p| p.is_absolute())
            .map(|p| {
                let directory = clean_absolute(&p);
                // A configured provider cache directory may not exist yet.
                let canonical = std::fs::canonicalize(&directory)
                    .unwrap_or_else(|_| directory.clone());
                AllowedRoot {
                    directory,
                    canonical,
                }
            })
            .collect();
        Ok(Self {
            home: AllowedRoot {
                directory: clean_absolute(&directory),
                canonical,
            },
            extra_roots,
            // Go's strconv.ParseBool treats all other values as false or
            // invalid.
            skip_check: !managed
                && matches!(skip_check, "1" | "t" | "T" | "true" | "TRUE" | "True"),
            managed,
            compatibility,
        })
    }

    pub(crate) fn is_managed(&self) -> bool {
        self.managed
    }

    pub(crate) fn current() -> Option<&'static Self> {
        ROOT.get()
    }

    // Check existing ancestors even when the final asset has yet to be created.
    fn resolve(&self, path: &Path, config_file: bool) -> Result<PathBuf> {
        if self.skip_check {
            return Ok(self.home.directory.join(path));
        }
        if !path.is_absolute()
            && (path.has_root()
                || matches!(path.components().next(), Some(Component::Prefix(_))))
        {
            return Err(invalid_path());
        }
        if self.managed {
            return self
                .check_path(&self.home.directory.join(path), config_file, true)
                .map_err(|err| match err {
                    Error::InvalidConfig(_) => Error::InvalidConfig(
                        "path must name a file or directory below the service \
                         runtime directory"
                            .into(),
                    ),
                    other => other,
                });
        }
        let absolute = clean_absolute(&self.home.directory.join(path));
        // An explicitly named root can itself be a link. Use the destination
        // captured at startup even when a broader root also matches its name.
        let alias = self
            .extra_roots
            .iter()
            .filter(|root| root.directory != root.canonical)
            .filter_map(|root| {
                let suffix = absolute.strip_prefix(&root.directory).ok()?;
                Some((root, suffix))
            })
            .min_by_key(|(_, suffix)| suffix.components().count());
        if let Some((root, suffix)) = alias {
            // Apply reserved-name rules to the configured spelling too.
            self.check_path(&absolute, config_file, false)?;
            return self.check_path(&root.canonical.join(suffix), config_file, true);
        }
        self.check_path(&absolute, config_file, true)
    }

    fn check_path(
        &self,
        absolute: &Path,
        config_file: bool,
        check_filesystem: bool,
    ) -> Result<PathBuf> {
        let (root, relative) = std::iter::once(&self.home)
            .chain(&self.extra_roots)
            .find_map(|root| {
                let relative = absolute
                    .strip_prefix(&root.directory)
                    .or_else(|_| absolute.strip_prefix(&root.canonical))
                    .ok()?;
                Some((root, relative))
            })
            .ok_or_else(invalid_path)?;
        let mut resolved = root.canonical.clone();
        for component in relative.components() {
            let part = match component {
                Component::CurDir => continue,
                Component::Normal(name) => name.to_str().ok_or_else(invalid_path)?,
                _ => return Err(invalid_path()),
            };
            if self.managed
                && (part.to_ascii_lowercase().contains(".staging-")
                    || (resolved == self.home.canonical
                        && (part.eq_ignore_ascii_case(".runtime-manifest.json")
                            || (!config_file
                                && part.eq_ignore_ascii_case("config.yaml")))))
            {
                return Err(invalid_path());
            }
            #[cfg(windows)]
            {
                // DOS devices, alternate streams and short-name aliases also
                // work when the caller supplies a seemingly relative filename.
                let stem = part
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .trim_end()
                    .to_ascii_uppercase();
                let (base, extension) = part.split_once('.').unwrap_or((part, ""));
                // A long ASCII name cannot be a DOS 8.3 alias.
                let possible_alias = part.contains('~')
                    && (!part.is_ascii()
                        || (base.len() <= 8
                            && extension.len() <= 3
                            && !extension.contains('.')));
                if possible_alias
                    || part.contains([':', '/', '\\', '?', '*', '"', '<', '>', '|'])
                    || part.ends_with(['.', ' '])
                    || part.chars().any(char::is_control)
                    || matches!(
                        stem.as_str(),
                        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                    )
                    || stem
                        .strip_prefix("COM")
                        .or_else(|| stem.strip_prefix("LPT"))
                        .is_some_and(|n| {
                            (n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
                                || matches!(n, "¹" | "²" | "³")
                        })
                {
                    return Err(invalid_path());
                }
            }
            resolved.push(part);
            if !check_filesystem {
                continue;
            }
            match std::fs::symlink_metadata(&resolved) {
                Ok(metadata) => {
                    #[cfg(windows)]
                    if std::os::windows::fs::MetadataExt::file_attributes(&metadata)
                        & 0x400
                        != 0
                    {
                        return Err(invalid_path());
                    }
                    if !metadata.is_file() && !metadata.is_dir() {
                        return Err(invalid_path());
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        if resolved == root.canonical {
            return Err(invalid_path());
        }
        Ok(resolved)
    }

    pub fn config_file(&self, path: &Path) -> Result<PathBuf> {
        self.resolve(path, true)
    }

    pub(crate) fn asset_path(&self, path: &Path) -> Result<PathBuf> {
        self.resolve(path, false)
    }

    fn asset(&self, value: &mut String) -> Result<()> {
        *value = self
            .asset_path(Path::new(value))?
            .to_str()
            .ok_or_else(|| {
                Error::InvalidConfig("configuration path is not UTF-8".into())
            })?
            .to_owned();
        Ok(())
    }

    fn optional(&self, value: &mut Option<String>) -> Result<()> {
        if let Some(value) = value {
            self.asset(value)?;
        }
        Ok(())
    }

    fn pem(&self, value: &mut Option<String>) -> Result<()> {
        if let Some(value) = value
            && !is_inline_pem(value)
        {
            self.asset(value)?;
        }
        Ok(())
    }

    pub(crate) fn outbound(&self, proxy: &mut Proxy) -> Result<()> {
        let (cert, key) = match proxy {
            Proxy::Trojan(p) => (&mut p.tls_cert, &mut p.tls_key),
            Proxy::Anytls(p) => (&mut p.tls_cert, &mut p.tls_key),
            Proxy::Vmess(p) => (&mut p.tls_cert, &mut p.tls_key),
            Proxy::Vless(p) => (&mut p.tls_cert, &mut p.tls_key),
            Proxy::Hysteria2(p) => {
                self.optional(&mut p.ca)?;
                (&mut p.tls_cert, &mut p.tls_key)
            }
            #[cfg(feature = "tuic")]
            Proxy::Tuic(p) => (&mut p.tls_cert, &mut p.tls_key),
            #[cfg(feature = "naive")]
            Proxy::Naive(p) => {
                if self.managed && p.cronet_lib_path.is_some() {
                    return Err(Error::InvalidConfig(
                        "custom Cronet libraries are unavailable in service mode"
                            .into(),
                    ));
                }
                if !self.skip_check {
                    self.optional(&mut p.cronet_lib_path)?;
                }
                return self.pem(&mut p.ca_cert);
            }
            #[cfg(feature = "ssh")]
            Proxy::Ssh(p) => {
                if let Some(key) = &mut p.private_key
                    && !key.contains("PRIVATE KEY")
                {
                    self.asset(key)?;
                }
                return Ok(());
            }
            #[cfg(feature = "tailscale")]
            Proxy::Tailscale(p) => return self.optional(&mut p.state_dir),
            _ => return Ok(()),
        };
        self.pem(cert)?;
        self.pem(key)
    }

    pub(crate) fn inbound(&self, listener: &mut InboundOpts) -> Result<()> {
        if let InboundOpts::Anytls {
            certificate,
            private_key,
            ..
        }
        | InboundOpts::Hysteria2 {
            certificate,
            private_key,
            ..
        } = listener
        {
            self.pem(certificate)?;
            self.pem(private_key)?;
        }
        Ok(())
    }

    pub(crate) fn validate(&self, config: &mut InternalConfig) -> Result<()> {
        let overrides = StartupOverrides {
            compatibility: self.compatibility,
            ..Default::default()
        };
        self.asset_path(Path::new(overrides.profile_cache_name()))?;
        if self.managed {
            for path in [
                StartupOverrides::COMPAT_MMDB,
                StartupOverrides::COMPAT_GEOSITE,
            ] {
                self.asset_path(Path::new(path))?;
            }
        }
        let general = &mut config.general;
        for (path, default) in [
            (&mut general.mmdb, StartupOverrides::COMPAT_MMDB),
            (&mut general.geosite, StartupOverrides::COMPAT_GEOSITE),
        ] {
            if let Some(path) = path {
                self.asset(path)?;
            } else if self.compatibility && !self.managed {
                // Startup supplies this path after validation.
                self.asset_path(Path::new(default))?;
            }
        }
        self.optional(&mut general.asn_mmdb)?;
        let ui = &mut general.controller.external_ui;
        if ui.as_ref().is_some_and(|path| path.trim().is_empty()) {
            *ui = None;
        }
        self.optional(ui)?;
        let dns = &mut config.dns.listen;
        for (cert, key) in [
            dns.doh.as_mut().map(|p| (&mut p.ca_cert, &mut p.ca_key)),
            dns.doh3.as_mut().map(|p| (&mut p.ca_cert, &mut p.ca_key)),
            dns.dot.as_mut().map(|p| (&mut p.ca_cert, &mut p.ca_key)),
        ]
        .into_iter()
        .flatten()
        {
            self.optional(cert)?;
            self.optional(key)?;
        }
        for proxy in config.proxies.values_mut() {
            if let OutboundProxy::ProxyServer(proxy) = proxy {
                self.outbound(proxy)?;
            }
        }
        for mut listener in std::mem::take(&mut config.listeners) {
            self.inbound(&mut listener)?;
            config.listeners.insert(listener);
        }
        for p in config.rule_providers.values_mut() {
            match p {
                RuleProviderDef::Http(p) => self.asset(&mut p.path)?,
                RuleProviderDef::File(p) => self.asset(&mut p.path)?,
                RuleProviderDef::Inline(_) => (),
            }
        }
        for p in config.proxy_providers.values_mut() {
            match p {
                OutboundProxyProviderDef::Http(p) => self.asset(p.cache_path())?,
                OutboundProxyProviderDef::File(p) => self.asset(&mut p.path)?,
            }
        }
        for p in config.inbound_providers.values_mut() {
            match p {
                InboundProviderDef::Http(p) => self.asset(p.cache_path())?,
                InboundProviderDef::File(p) => self.asset(&mut p.path)?,
            }
        }
        if self.managed
            && url::Url::parse(&config.tun.device_id)
                .is_ok_and(|u| u.scheme() == "fd")
        {
            return Err(Error::InvalidConfig(
                "inherited TUN descriptors are unavailable in service mode".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compatibility_policy(directory: &Path) -> Result<SafePaths> {
        SafePaths::from_settings(directory, false, true, "".as_ref(), "")
    }

    #[test]
    fn path_list_and_skip_switch_apply_independently_of_compatibility() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let home = temp.path().join("home");
        std::fs::create_dir(&home)?;
        let shared = temp.path().join("shared files");
        let other = temp.path().join("second");
        std::fs::create_dir(&shared)?;
        let excluded = temp.path().join("shared files sibling");
        let list =
            std::env::join_paths([shared.as_path(), Path::new(""), &other]).unwrap();
        for compatibility in [false, true] {
            let policy = SafePaths::from_settings(
                &home,
                false,
                compatibility,
                &list,
                "invalid",
            )?;
            for root in [&shared, &shared.canonicalize()?] {
                assert_eq!(
                    policy.asset_path(&root.join("new.yaml"))?,
                    shared.canonicalize()?.join("new.yaml")
                );
            }
            assert_eq!(
                policy.asset_path(&other.join("new.yaml"))?,
                other.join("new.yaml")
            );
            assert!(policy.asset_path(Path::new("../second/new.yaml")).is_ok());
            assert!(policy.asset_path(&excluded.join("new.yaml")).is_err());
            for value in ["1", "t", "T", "true", "TRUE", "True"] {
                let policy = SafePaths::from_settings(
                    &home,
                    false,
                    compatibility,
                    &list,
                    value,
                )?;
                assert!(
                    policy.asset_path(&excluded.join("new.yaml")).is_ok(),
                    "{value}"
                );
            }
            for value in ["", "false", "0", "TrUe", " true ", "yes"] {
                let policy = SafePaths::from_settings(
                    &home,
                    false,
                    compatibility,
                    &list,
                    value,
                )?;
                assert!(
                    policy.asset_path(&excluded.join("new.yaml")).is_err(),
                    "{value}"
                );
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn explicitly_listed_link_roots_keep_checks_below_the_root() -> Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        let home = temp.path().join("home");
        let shared = temp.path().join("shared");
        let versions = temp.path().join("versions");
        for dir in [&home, &shared, &versions] {
            std::fs::create_dir(dir)?;
        }
        let alias = home.join("assets");
        symlink(&shared, &alias)?;
        symlink(&versions, shared.join("versions"))?;

        let policy =
            SafePaths::from_settings(&home, false, true, alias.as_os_str(), "")?;
        assert_eq!(
            policy.asset_path(Path::new("assets/nodes.yaml"))?,
            shared.canonicalize()?.join("nodes.yaml")
        );
        assert!(
            policy
                .asset_path(Path::new("assets/versions/nodes.yaml"))
                .is_err()
        );

        let nested = alias.join("versions");
        for roots in [[&alias, &nested], [&nested, &alias]] {
            let list = std::env::join_paths(roots).unwrap();
            let policy = SafePaths::from_settings(&home, false, true, &list, "")?;
            assert_eq!(
                policy.asset_path(&nested.join("nodes.yaml"))?,
                versions.canonicalize()?.join("nodes.yaml")
            );
        }

        Ok(())
    }

    #[test]
    fn paths_confine_existing_and_new_assets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = compatibility_policy(dir.path())?;
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "{}")?;
        assert_eq!(root.asset_path(&config)?, config.canonicalize()?);
        for path in ["../other.yaml", "."] {
            assert!(root.asset_path(Path::new(path)).is_err(), "{path}");
        }
        assert!(root.asset_path(Path::new("providers/config.yaml")).is_ok());
        assert!(root.asset_path(Path::new("vendors~main.js")).is_ok());
        assert!(
            root.asset_path(&dir.path().with_extension("other"))
                .is_err()
        );
        #[cfg(windows)]
        for path in [
            "NUL.txt",
            "CONFIG~1.YAM",
            "providers/COM1",
            "geo:stream",
            "name.",
            "C:relative",
        ] {
            assert!(root.asset_path(Path::new(path)).is_err(), "{path}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path(), dir.path().join("redirect"))?;
            assert!(root.asset_path(Path::new("redirect/file")).is_err());
        }
        Ok(())
    }

    #[test]
    fn dashboard_directory_is_optional_and_below_root() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = compatibility_policy(dir.path())?;
        for yaml in ["external-ui: ''", "external-ui: '   '"] {
            let mut config = crate::Config::Str(yaml.into()).try_parse()?;
            root.validate(&mut config)?;
            assert!(config.general.controller.external_ui.is_none());
        }
        assert!(root.asset_path(dir.path()).is_err());
        let mut config =
            crate::Config::Str("external-ui: site/ui".into()).try_parse()?;
        root.validate(&mut config)?;
        assert_eq!(
            Path::new(config.general.controller.external_ui.as_deref().unwrap()),
            root.home.canonical.join("site/ui")
        );
        Ok(())
    }

    #[test]
    fn provider_cache_paths_match_runtime_defaults() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = compatibility_policy(dir.path())?;
        for (override_path, filename) in [
            ("", "3a21b9726a70febf6cf8252c654f8b61.yaml"),
            (", path: custom.yaml", "custom.yaml"),
        ] {
            let http = format!(
                "{{type: http, url: 'https://example.org/provider'{override_path}}}"
            );
            let yaml = format!(
                "proxy-providers: {{p: {http}}}\ninbound-providers: {{p: {http}}}"
            );
            let mut config = crate::Config::Str(yaml).try_parse()?;
            root.validate(&mut config)?;
            let OutboundProxyProviderDef::Http(proxy) = &config.proxy_providers["p"]
            else {
                panic!("expected HTTP proxy provider")
            };
            let InboundProviderDef::Http(inbound) = &config.inbound_providers["p"]
            else {
                panic!("expected HTTP inbound provider")
            };
            for (directory, path) in [
                ("proxy_providers", &proxy.path),
                ("inbound_providers", &inbound.path),
            ] {
                let base = if override_path.is_empty() {
                    root.home.canonical.join(directory)
                } else {
                    root.home.canonical.clone()
                };
                assert_eq!(
                    path.as_deref().map(Path::new),
                    Some(base.join(filename).as_path())
                );
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn checks_only_selected_geodata_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = compatibility_policy(dir.path())?;
        let data = dir.path().join("custom.dat");
        std::fs::write(&data, [])?;
        for name in [
            StartupOverrides::COMPAT_MMDB,
            StartupOverrides::COMPAT_GEOSITE,
        ] {
            std::os::unix::fs::symlink(&data, dir.path().join(name))?;
        }

        let mut explicit =
            crate::Config::Str("mmdb: custom.mmdb\ngeosite: custom.dat".into())
                .try_parse()?;
        root.validate(&mut explicit)?;
        for yaml in ["mmdb: custom.mmdb", "geosite: custom.dat"] {
            let mut config = crate::Config::Str(yaml.into()).try_parse()?;
            assert!(root.validate(&mut config).is_err(), "{yaml}");
        }
        Ok(())
    }

    #[test]
    fn paths_validate_each_replacement_before_installation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = compatibility_policy(dir.path())?;
        let mut config =
            crate::Config::Str("mmdb: geo/data.mmdb".into()).try_parse()?;
        root.validate(&mut config)?;
        assert_eq!(
            Path::new(config.general.mmdb.as_deref().unwrap()),
            root.home.canonical.join("geo/data.mmdb")
        );
        for yaml in [
            "mmdb: ../other",
            "external-ui: ../ui",
            "proxy-providers: {p: {type: file, path: ../nodes}}",
        ] {
            let mut replacement = crate::Config::Str(yaml.into()).try_parse()?;
            assert!(root.validate(&mut replacement).is_err(), "{yaml}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod service_tests {
    use super::*;

    fn service_policy(directory: &Path) -> Result<SafePaths> {
        SafePaths::from_settings(
            directory,
            true,
            true,
            directory.parent().unwrap().as_os_str(),
            "true",
        )
    }

    #[test]
    fn service_paths_confine_existing_and_new_assets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = service_policy(dir.path())?;
        let config = dir.path().join("config.yaml");
        std::fs::write(&config, "{}")?;
        assert_eq!(root.config_file(&config)?, config.canonicalize()?);
        for path in [
            "../other.yaml",
            ".",
            ".runtime-manifest.json",
            ".config.yaml.staging-1",
        ] {
            assert!(root.config_file(Path::new(path)).is_err(), "{path}");
        }
        assert!(root.asset_path(Path::new("./config.yaml")).is_err());
        assert!(root.asset_path(Path::new("providers/config.yaml")).is_ok());
        assert!(root.asset_path(Path::new("vendors~main.js")).is_ok());
        assert!(
            root.config_file(&dir.path().with_extension("other"))
                .is_err()
        );
        #[cfg(windows)]
        for path in [
            "NUL.txt",
            "CONFIG~1.YAM",
            "providers/COM1",
            "geo:stream",
            "name.",
            "C:relative",
        ] {
            assert!(root.asset_path(Path::new(path)).is_err(), "{path}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path(), dir.path().join("redirect"))?;
            assert!(root.asset_path(Path::new("redirect/file")).is_err());
        }
        Ok(())
    }

    #[test]
    fn service_dashboard_directory_is_optional_and_below_root() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = service_policy(dir.path())?;
        for yaml in ["external-ui: ''", "external-ui: '   '"] {
            let mut config = crate::Config::Str(yaml.into()).try_parse()?;
            root.validate(&mut config)?;
            assert!(config.general.controller.external_ui.is_none());
        }
        assert!(root.asset_path(dir.path()).is_err());
        let mut config =
            crate::Config::Str("external-ui: site/ui".into()).try_parse()?;
        root.validate(&mut config)?;
        assert_eq!(
            Path::new(config.general.controller.external_ui.as_deref().unwrap()),
            root.home.canonical.join("site/ui")
        );
        Ok(())
    }

    #[test]
    fn service_provider_cache_paths_match_runtime_defaults() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = service_policy(dir.path())?;
        for (override_path, filename) in [
            ("", "3a21b9726a70febf6cf8252c654f8b61.yaml"),
            (", path: custom.yaml", "custom.yaml"),
        ] {
            let http = format!(
                "{{type: http, url: 'https://example.org/provider'{override_path}}}"
            );
            let yaml = format!(
                "proxy-providers: {{p: {http}}}\ninbound-providers: {{p: {http}}}"
            );
            let mut config = crate::Config::Str(yaml).try_parse()?;
            root.validate(&mut config)?;
            let OutboundProxyProviderDef::Http(proxy) = &config.proxy_providers["p"]
            else {
                panic!("expected HTTP proxy provider")
            };
            let InboundProviderDef::Http(inbound) = &config.inbound_providers["p"]
            else {
                panic!("expected HTTP inbound provider")
            };
            for (directory, path) in [
                ("proxy_providers", &proxy.path),
                ("inbound_providers", &inbound.path),
            ] {
                let base = if override_path.is_empty() {
                    root.home.canonical.join(directory)
                } else {
                    root.home.canonical.clone()
                };
                assert_eq!(
                    path.as_deref().map(Path::new),
                    Some(base.join(filename).as_path())
                );
            }
        }
        Ok(())
    }

    #[test]
    fn service_paths_validate_each_replacement_before_installation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = service_policy(dir.path())?;
        let mut config =
            crate::Config::Str("mmdb: geo/data.mmdb".into()).try_parse()?;
        root.validate(&mut config)?;
        assert_eq!(
            Path::new(config.general.mmdb.as_deref().unwrap()),
            root.home.canonical.join("geo/data.mmdb")
        );
        for yaml in [
            "mmdb: ../other",
            "external-ui: ../ui",
            "tun: {enable: false, device: FD://3}",
            "proxy-providers: {p: {type: file, path: ../nodes}}",
        ] {
            let mut replacement = crate::Config::Str(yaml.into()).try_parse()?;
            assert!(root.validate(&mut replacement).is_err(), "{yaml}");
        }
        Ok(())
    }
}
