use serde::Deserialize;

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
