use crate::{
    Error,
    common::{
        errors::new_io_error,
        http::{ClashHTTPClientExt, DEFAULT_USER_AGENT, HttpClient},
    },
};
use futures::StreamExt;
use http_body_util::{BodyDataStream, Empty};
use rand::distr::uniform::{SampleRange, SampleUniform};
use sha2::Digest;
use std::{
    collections::HashMap,
    fmt::Write,
    num::ParseIntError,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use tracing::debug;

pub fn rand_range<T, R>(range: R) -> T
where
    T: SampleUniform,
    R: SampleRange<T>,
{
    rand::random_range(range)
}

pub fn rand_fill(buf: &mut [u8]) {
    rand::fill(buf)
}

#[allow(dead_code)]
pub fn decode_hex(s: &str) -> Result<Vec<u8>, ParseIntError> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect()
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

pub fn md5(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = md5::Md5::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

pub fn md5_str(bytes: &[u8]) -> String {
    let mut hasher = md5::Md5::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn current_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Default value true for bool on serde
/// use this if you don't want do deal with Option<bool>
/// Use Default::default() for false
pub fn default_bool_true() -> bool {
    true
}

pub fn serialize_duration<S>(
    duration: &std::time::Duration,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_u128(duration.as_millis())
}

/// Replaces `path` through a synced temp file in the same directory.
/// Blocking.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // Replace a symlink's target, not the link.
    let path = &match std::fs::canonicalize(path) {
        Ok(p) => p,
        // A dangling link (chain): a plain write creates the final target.
        Err(_) if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) => {
            return std::fs::write(path, data);
        }
        Err(_) => path.to_owned(),
    };
    // A file the service can't write stays protected, as with a plain write.
    #[cfg(unix)]
    if path.exists() {
        std::fs::OpenOptions::new().write(true).open(path)?;
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let staged = (|| {
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut tmp, data)?;
        tmp.as_file().sync_all()?;
        tmp.into_temp_path().persist(path).map_err(|e| e.error)
    })();
    if staged.is_err() {
        // In place, as before: the directory may not be writable, or Windows
        // refuses to replace a file another process holds open.
        std::fs::write(path, data)?;
    }
    Ok(())
}

pub async fn download<P>(
    url: &str,
    path: P,
    http_client: &HttpClient,
) -> anyhow::Result<()>
where
    P: AsRef<Path> + std::marker::Send,
{
    let parent = path.as_ref().parent().unwrap_or(Path::new("."));
    let tmp = download_to_temp(url, parent, http_client).await?;
    if let Err(e) = tmp.persist(path.as_ref()) {
        std::fs::copy(e.file.path(), path.as_ref())?;
    }
    Ok(())
}

/// Keep the candidate in the destination directory until the caller validates
/// it.
pub async fn download_to_temp(
    url: &str,
    parent: &Path,
    http_client: &HttpClient,
) -> anyhow::Result<tempfile::NamedTempFile> {
    let ext = {
        let fragments = url.rsplit_once('#').map(|x| x.1).unwrap_or_default();
        let pairs = fragments.split('&').filter_map(|x| {
            let mut kv = x.splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                Some((k.to_owned(), v.to_owned()))
            } else {
                None
            }
        });

        let params: HashMap<String, String> = pairs.collect();
        ClashHTTPClientExt {
            outbound: params.get("_clash_outbound").cloned(),
        }
    };

    let mut max_redirects = 10;
    let mut url = url.to_string();
    let res = loop {
        debug!("downloading data from {url}");
        // Strip URI fragment before parsing: HTTP clients must not include
        // fragments in request-target URIs (RFC 7230 §5.3), and hyper::Uri
        // rejects them.
        let url_no_fragment = url.rsplit_once('#').map(|x| x.0).unwrap_or(&url);
        let parsed_url = url_no_fragment.parse::<hyper::Uri>()?;
        let mut req = http::Request::builder()
            .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
            .uri(&parsed_url)
            .method(http::Method::GET)
            .body(Empty::<bytes::Bytes>::new())?;
        req.extensions_mut().insert(ext.clone());

        let res = http_client.request(req).await?;

        if res.status().is_redirection() {
            let location = res
                .headers()
                .get(http::header::LOCATION)
                .ok_or_else(|| {
                    new_io_error(format!("failed to download from {url}").as_str())
                })?
                .to_str()?;
            debug!("redirected to {location}");
            if max_redirects == 0 {
                return Err(Error::InvalidConfig(
                    "too many redirects, max redirects reached".to_string(),
                )
                .into());
            }
            max_redirects -= 1;
            url = url::Url::parse(url_no_fragment)?.join(location)?.into();
            continue;
        }

        break res;
    };

    if !res.status().is_success() {
        return Err(Error::InvalidConfig(format!(
            "data download failed: {}",
            res.status()
        ))
        .into());
    }

    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let mut stream = BodyDataStream::new(res.into_body());
    while let Some(chunk) = stream.next().await {
        std::io::Write::write_all(&mut tmp, &chunk?)?;
    }
    Ok(tmp)
}

#[cfg(test)]
mod write_atomic_tests {
    use super::write_atomic;

    #[cfg(unix)]
    #[test]
    fn replaces_a_symlink_target_and_keeps_the_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("store").join("cache.yaml");
        std::fs::create_dir(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"old").unwrap();
        let link = dir.path().join("cache.yaml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        write_atomic(&link, b"new").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_chain_gets_its_target_created() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("cache.yaml");
        let alias = dir.path().join("alias.yaml");
        std::os::unix::fs::symlink("alias.yaml", &link).unwrap();
        std::os::unix::fs::symlink("cache.real.yaml", &alias).unwrap();

        write_atomic(&link, b"new").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
        assert_eq!(
            std::fs::read(dir.path().join("cache.real.yaml")).unwrap(),
            b"new"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_file_is_not_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.yaml");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .unwrap();
        // root can open anything for writing; the check is moot there
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }
        assert!(write_atomic(&path, b"new").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }
}
