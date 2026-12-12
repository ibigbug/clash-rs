use serde::{Deserialize, Serialize};

use std::{fmt::Display, str::FromStr};

pub fn deserialize_download_urls<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Urls {
        Single(String),
        List(Vec<String>),
    }
    match Option::<Urls>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Urls::Single(url)) => Ok(Some(vec![url])),
        Some(Urls::List(urls)) if urls.is_empty() => Err(serde::de::Error::custom(
            "geosite-download-url must contain at least one URL",
        )),
        Some(Urls::List(urls)) => Ok(Some(urls)),
    }
}

pub fn deserialize_u64<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: FromStr + serde::Deserialize<'de>,
    <T as FromStr>::Err: Display,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum<T> {
        String(String),
        Num(T),
    }

    match StringOrNum::<T>::deserialize(deserializer)? {
        StringOrNum::String(s) => s.parse().map_err(serde::de::Error::custom),
        StringOrNum::Num(n) => Ok(n),
    }
}

/// A value that may be written as a single string or as a list.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged, expecting = "expected a string or a list of strings")]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn as_slice(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

/// Bytes per second. Accepts a number of Mbps, or a rate with a unit such as
/// `50 Mbps` (bits) or `5 MBps` (bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bandwidth(pub u64);

impl FromStr for Bandwidth {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || format!("invalid bandwidth `{s}`, expected e.g. `50 Mbps`");
        let value = s.trim();
        let digits = value
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(value.len());
        let (number, unit) = value.split_at(digits);
        let number: u64 = number.parse().map_err(|_| invalid())?;
        let unit = match unit.trim_start() {
            "" => "Mbps",
            unit => unit,
        };
        let (prefix, divisor) = if let Some(prefix) = unit.strip_suffix("bps") {
            (prefix, 8)
        } else if let Some(prefix) = unit.strip_suffix("Bps") {
            (prefix, 1)
        } else {
            return Err(invalid());
        };
        let scale: u64 = match prefix {
            "" => 1,
            "K" => 1_000,
            "M" => 1_000_000,
            "G" => 1_000_000_000,
            "T" => 1_000_000_000_000,
            _ => return Err(invalid()),
        };
        number
            .checked_mul(scale)
            .map(|n| Self(n / divisor))
            .ok_or_else(invalid)
    }
}

impl Serialize for Bandwidth {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&format_args!("{} Bps", self.0))
    }
}

impl<'de> Deserialize<'de> for Bandwidth {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged, expecting = "expected a bandwidth such as `50 Mbps`")]
        enum Raw {
            Mbps(u64),
            Text(String),
        }
        match Raw::deserialize(d)? {
            Raw::Mbps(n) => n.to_string().parse(),
            Raw::Text(s) => s.parse(),
        }
        .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::Bandwidth;

    #[test]
    fn bandwidth_units() {
        for (text, bytes) in [
            ("50", 6_250_000),
            ("'50'", 6_250_000),
            ("50 Mbps", 6_250_000),
            ("50Mbps", 6_250_000),
            ("5 MBps", 5_000_000),
            ("800 Kbps", 100_000),
            ("1 Gbps", 125_000_000),
            ("7 Bps", 7),
        ] {
            let parsed: Bandwidth = serde_yaml::from_str(text).unwrap();
            assert_eq!(parsed, Bandwidth(bytes), "{text}");
            let written = serde_yaml::to_string(&parsed).unwrap();
            assert_eq!(serde_yaml::from_str::<Bandwidth>(&written).unwrap(), parsed);
        }
        for text in ["fast", "50 mbps", "50 M", "-1", "99999999999 Tbps"] {
            assert!(serde_yaml::from_str::<Bandwidth>(text).is_err(), "{text}");
        }
    }
}
