use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::warn;

pub const SCOPE_READ: &str = "clash:read";
pub const SCOPE_WRITE: &str = "clash:write";
pub const SCOPE_ADMIN: &str = "clash:admin";
pub const ALL_SCOPES: &str = "clash:read clash:write clash:admin";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Grant {
    pub client_id: String,
    pub client_name: String,
    pub scope: String,
    /// Bumped on every refresh; an older refresh token means reuse.
    pub generation: u64,
    pub created_at: i64,
    #[serde(default)]
    pub last_used: Option<i64>,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct State {
    key: String,
    #[serde(default)]
    grants: HashMap<String, Grant>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum TokenKind {
    Access,
    Refresh,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Claims {
    pub kind: TokenKind,
    pub gid: String,
    pub generation: u64,
    pub scope: String,
    pub aud: String,
    pub exp: i64,
}

/// OAuth grants and the token signing key, persisted next to the config.
pub struct Store {
    path: PathBuf,
    key: Vec<u8>,
    state: Mutex<State>,
}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub fn random_token(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Result of a refresh-token rotation.
pub enum Rotation {
    Rotated(Grant),
    /// Unknown grant, wrong client, or a replayed token (grant revoked).
    Rejected,
}

impl Store {
    /// Creates the state file only when it is missing; never replaces an
    /// unreadable one.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let invalid =
            |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidData, msg);
        let (state, fresh) = match std::fs::read_to_string(path) {
            Ok(s) => {
                let state: State = serde_yaml::from_str(&s)
                    .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
                (state, false)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (
                State {
                    key: random_token(32),
                    grants: HashMap::new(),
                },
                true,
            ),
            Err(e) => return Err(e),
        };
        let key = URL_SAFE_NO_PAD
            .decode(&state.key)
            .ok()
            .filter(|k| k.len() >= 32)
            .ok_or_else(|| invalid(format!("{}: invalid key", path.display())))?;
        let store = Self {
            path: path.to_owned(),
            key,
            state: Mutex::new(state),
        };
        if fresh {
            store.save(&store.state.lock().unwrap())?;
        }
        Ok(store)
    }

    /// Writes through a fresh 0600 temp file, then renames it into place.
    fn save(&self, state: &State) -> std::io::Result<()> {
        use std::io::Write;
        let s = serde_yaml::to_string(state).map_err(std::io::Error::other)?;
        let dir = self.path.parent().unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(s.as_bytes())?;
        tmp.as_file().sync_all()?;
        tmp.persist(&self.path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Applies `f` to a copy and publishes it only once it is on disk.
    fn update<R>(&self, f: impl FnOnce(&mut State) -> R) -> std::io::Result<R> {
        let mut st = self.state.lock().unwrap();
        let mut next = st.clone();
        let r = f(&mut next);
        self.save(&next)?;
        *st = next;
        Ok(r)
    }

    pub fn grants(&self) -> HashMap<String, Grant> {
        self.state.lock().unwrap().grants.clone()
    }

    pub fn grant(&self, gid: &str) -> Option<Grant> {
        self.state.lock().unwrap().grants.get(gid).cloned()
    }

    pub fn insert_grant(&self, grant: Grant) -> std::io::Result<String> {
        let gid = random_token(12);
        self.update(|st| {
            st.grants.insert(gid.clone(), grant);
        })?;
        Ok(gid)
    }

    /// Revokes in memory even if the disk write fails, then reports it.
    pub fn revoke(&self, gid: &str) -> std::io::Result<bool> {
        let res = self.update(|st| st.grants.remove(gid).is_some());
        if res.is_err() {
            self.state.lock().unwrap().grants.remove(gid);
        }
        res
    }

    /// Rotates a refresh token. A stale generation revokes the whole grant.
    pub fn rotate(
        &self,
        gid: &str,
        generation: u64,
        client_id: Option<&str>,
    ) -> std::io::Result<Rotation> {
        {
            let st = self.state.lock().unwrap();
            match st.grants.get(gid) {
                None => return Ok(Rotation::Rejected),
                Some(g) if client_id.is_some_and(|c| c != g.client_id) => {
                    return Ok(Rotation::Rejected);
                }
                Some(g) if g.generation != generation => {
                    drop(st);
                    warn!("MCP refresh token reused, revoking grant {gid}");
                    self.revoke(gid)?;
                    return Ok(Rotation::Rejected);
                }
                Some(_) => {}
            }
        }
        self.update(|st| match st.grants.get_mut(gid) {
            Some(g) if g.generation == generation => {
                g.generation += 1;
                Rotation::Rotated(g.clone())
            }
            _ => Rotation::Rejected,
        })
    }

    pub fn touch(&self, gid: &str) {
        if let Some(g) = self.state.lock().unwrap().grants.get_mut(gid) {
            g.last_used = Some(now());
        }
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac takes any key")
    }

    pub fn sign(&self, claims: &Claims) -> String {
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims"));
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{payload}.{sig}")
    }

    pub fn verify(&self, token: &str, kind: TokenKind) -> Option<Claims> {
        let (payload, sig) = token.split_once('.')?;
        let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        mac.verify_slice(&sig).ok()?;
        let claims: Claims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        (claims.kind == kind && claims.exp > now()).then_some(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(kind: TokenKind, exp: i64) -> Claims {
        Claims {
            kind,
            gid: "g".into(),
            generation: 0,
            scope: SCOPE_READ.into(),
            aud: "http://127.0.0.1:9091/mcp".into(),
            exp,
        }
    }

    #[test]
    fn token_roundtrip_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::load(&dir.path().join("mcp.yaml")).unwrap();
        let tok = store.sign(&claims(TokenKind::Access, now() + 60));
        assert!(store.verify(&tok, TokenKind::Access).is_some());
        assert!(store.verify(&tok, TokenKind::Refresh).is_none());
        let expired = store.sign(&claims(TokenKind::Access, now() - 1));
        assert!(store.verify(&expired, TokenKind::Access).is_none());
        let mut forged = tok;
        forged.insert(0, 'x');
        assert!(store.verify(&forged, TokenKind::Access).is_none());
    }

    #[test]
    fn key_and_grants_persist_and_reuse_revokes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.yaml");
        let store = Store::load(&path).unwrap();
        let gid = store
            .insert_grant(Grant {
                client_id: "https://example.com/client.json".into(),
                client_name: "Example".into(),
                scope: SCOPE_READ.into(),
                generation: 0,
                created_at: now(),
                last_used: None,
            })
            .unwrap();
        let tok = store.sign(&claims(TokenKind::Access, now() + 60));

        let reloaded = Store::load(&path).unwrap();
        assert!(reloaded.verify(&tok, TokenKind::Access).is_some());
        let rotated = |r| matches!(r, Ok(Rotation::Rotated(_)));
        // A wrong client changes nothing.
        assert!(!rotated(reloaded.rotate(&gid, 0, Some("https://other/x"))));
        assert!(rotated(reloaded.rotate(&gid, 0, None)));
        // Replaying generation 0 revokes the grant.
        assert!(!rotated(reloaded.rotate(&gid, 0, None)));
        assert!(reloaded.grant(&gid).is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn invalid_state_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mcp.yaml");
        std::fs::write(&path, "port: 7890\nrules: []\n").unwrap();
        assert!(Store::load(&path).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "port: 7890\nrules: []\n"
        );
    }
}
