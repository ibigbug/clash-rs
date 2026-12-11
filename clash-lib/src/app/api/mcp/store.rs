use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::{error, warn};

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

#[derive(Serialize, Deserialize, Default)]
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

impl Store {
    pub fn load(path: &Path) -> Self {
        let mut state: State = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| {
                serde_yaml::from_str(&s)
                    .inspect_err(|e| warn!("invalid MCP state file: {e}"))
                    .ok()
            })
            .unwrap_or_default();
        let mut key = URL_SAFE_NO_PAD.decode(&state.key).unwrap_or_default();
        let fresh = key.len() < 32;
        if fresh {
            state.key = random_token(32);
            key = URL_SAFE_NO_PAD.decode(&state.key).expect("valid base64");
        }
        let store = Self {
            path: path.to_owned(),
            key,
            state: Mutex::new(state),
        };
        if fresh {
            store.save(&store.state.lock().unwrap());
        }
        store
    }

    fn save(&self, state: &State) {
        let s = match serde_yaml::to_string(state) {
            Ok(s) => s,
            Err(e) => return error!("failed to serialize MCP state: {e}"),
        };
        let tmp = self.path.with_extension("tmp");
        let res = std::fs::write(&tmp, s).and_then(|_| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    &tmp,
                    std::fs::Permissions::from_mode(0o600),
                )?;
            }
            std::fs::rename(&tmp, &self.path)
        });
        if let Err(e) = res {
            error!("failed to write MCP state {}: {e}", self.path.display());
        }
    }

    pub fn grants(&self) -> HashMap<String, Grant> {
        self.state.lock().unwrap().grants.clone()
    }

    pub fn grant(&self, gid: &str) -> Option<Grant> {
        self.state.lock().unwrap().grants.get(gid).cloned()
    }

    pub fn insert_grant(&self, grant: Grant) -> String {
        let gid = random_token(12);
        let mut st = self.state.lock().unwrap();
        st.grants.insert(gid.clone(), grant);
        self.save(&st);
        gid
    }

    pub fn revoke(&self, gid: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        let removed = st.grants.remove(gid).is_some();
        if removed {
            self.save(&st);
        }
        removed
    }

    /// Rotates a refresh token. A stale generation revokes the whole grant.
    pub fn rotate(&self, gid: &str, generation: u64) -> Option<Grant> {
        let mut st = self.state.lock().unwrap();
        let grant = st.grants.get_mut(gid)?;
        if grant.generation != generation {
            warn!("MCP refresh token reused, revoking grant {gid}");
            st.grants.remove(gid);
            self.save(&st);
            return None;
        }
        grant.generation += 1;
        let grant = grant.clone();
        self.save(&st);
        Some(grant)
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
        let store = Store::load(&dir.path().join("mcp.yaml"));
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
        let store = Store::load(&path);
        let gid = store.insert_grant(Grant {
            client_id: "https://example.com/client.json".into(),
            client_name: "Example".into(),
            scope: SCOPE_READ.into(),
            generation: 0,
            created_at: now(),
            last_used: None,
        });
        let tok = store.sign(&claims(TokenKind::Access, now() + 60));

        let reloaded = Store::load(&path);
        assert!(reloaded.verify(&tok, TokenKind::Access).is_some());
        assert!(reloaded.rotate(&gid, 0).is_some());
        // Replaying generation 0 revokes the grant.
        assert!(reloaded.rotate(&gid, 0).is_none());
        assert!(reloaded.grant(&gid).is_none());
    }
}
