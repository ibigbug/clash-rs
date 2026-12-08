use std::collections::BTreeMap;

use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Extra HTTP request headers configured on an HTTP provider.
///
/// Accepts the mihomo-compatible shape, where each header name maps to a
/// list of values, and also a single string for convenience:
///
/// ```yaml
/// header:
///   User-Agent:
///     - "clash.meta"
///   Authorization: "token 1234567890"
/// ```
///
/// Names and values are validated when the config is parsed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpHeaders(HeaderMap);

impl HttpHeaders {
    pub fn header_map(&self) -> &HeaderMap {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<HeaderMap> for HttpHeaders {
    fn from(map: HeaderMap) -> Self {
        Self(map)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl<'de> Deserialize<'de> for HttpHeaders {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let raw = BTreeMap::<String, OneOrMany>::deserialize(deserializer)?;
        let mut map = HeaderMap::new();
        for (name, values) in raw {
            let header_name =
                HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                    D::Error::custom(format!("invalid header name `{name}`: {e}"))
                })?;
            let values = match values {
                OneOrMany::One(v) => vec![v],
                OneOrMany::Many(v) => v,
            };
            for value in values {
                let header_value = HeaderValue::from_str(&value).map_err(|e| {
                    D::Error::custom(format!(
                        "invalid value for header `{name}`: {e}"
                    ))
                })?;
                map.append(header_name.clone(), header_value);
            }
        }
        Ok(Self(map))
    }
}

impl Serialize for HttpHeaders {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut out: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (name, value) in self.0.iter() {
            out.entry(name.as_str())
                .or_default()
                .push(String::from_utf8_lossy(value.as_bytes()).into_owned());
        }
        out.serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::HttpHeaders;

    #[test]
    fn parses_list_and_single_values() {
        let yaml = r#"
User-Agent:
  - clash.meta
Authorization: token abc
X-Multi:
  - a
  - b
"#;
        let h: HttpHeaders = serde_yaml::from_str(yaml).unwrap();
        let m = h.header_map();
        assert_eq!(m.get("user-agent").unwrap(), "clash.meta");
        assert_eq!(m.get("authorization").unwrap(), "token abc");
        let multi: Vec<_> = m.get_all("x-multi").iter().collect();
        assert_eq!(multi, vec!["a", "b"]);
    }

    #[test]
    fn rejects_invalid_name() {
        let err = serde_yaml::from_str::<HttpHeaders>("\"bad name\": x\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid header name"), "{err}");
    }

    #[test]
    fn rejects_invalid_value() {
        let err = serde_yaml::from_str::<HttpHeaders>("X-Foo: \"a\\nb\"\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid value for header"), "{err}");
    }

    #[test]
    fn round_trips() {
        let h: HttpHeaders =
            serde_yaml::from_str("User-Agent: [clash.meta]\n").unwrap();
        let s = serde_yaml::to_string(&h).unwrap();
        let back: HttpHeaders = serde_yaml::from_str(&s).unwrap();
        assert_eq!(h, back);
    }
}
