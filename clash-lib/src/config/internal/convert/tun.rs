use crate::{
    Error,
    config::{config, def},
};

pub fn convert(
    before: Option<def::TunConfig>,
) -> Result<config::TunConfig, crate::Error> {
    match before {
        Some(t) if cfg!(target_os = "linux") && t.enable && t.auto_redirect => {
            Err(Error::InvalidConfig(
                "tun.auto-redirect requires a Linux redirect backend, which \
                 ClashRS does not provide"
                    .into(),
            ))
        }
        Some(t) => Ok(config::TunConfig {
            enable: t.enable,
            device_id: t.device_id,
            route_all: t.route_all,
            routes: t
                .routes
                .map(|r| {
                    r.into_iter()
                        .map(|x| x.parse())
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
                .map_err(|x| Error::InvalidConfig(format!("parse tun routes: {x}")))?
                .unwrap_or_default(),
            gateway: t.gateway.parse().map_err(|x| {
                Error::InvalidConfig(format!("parse tun gateway: {x}"))
            })?,
            gateway_v6: t
                .gateway_v6
                .map(|x| {
                    x.parse().map_err(|x| {
                        Error::InvalidConfig(format!("parse tun gateway_v6: {x}"))
                    })
                })
                .transpose()?,
            mtu: t.mtu,
            so_mark: t.so_mark,
            route_table: t.route_table,
            dns_hijack: match t.dns_hijack {
                def::DnsHijack::Switch(b) => b,
                def::DnsHijack::List(_) => true,
            },
        }),
        None => Ok(config::TunConfig::default()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tun_auto_redirect_validation() {
        use crate::{Config, Error};

        for parse in [Config::try_parse, Config::try_parse_strict] {
            for yaml in [
                "tun: {enable: true}",
                "tun: {enable: true, auto-redirect: false}",
                "tun: {enable: false, auto-redirect: true}",
            ] {
                assert!(parse(Config::Str(yaml.into())).is_ok(), "{yaml}");
            }
            let result = parse(Config::Str(
                "tun: {enable: true, auto-redirect: true}".into(),
            ));
            if cfg!(target_os = "linux") {
                assert!(matches!(result, Err(Error::InvalidConfig(message))
                    if message.contains("tun.auto-redirect")));
            } else {
                assert!(result.is_ok());
            }
        }
    }
}
