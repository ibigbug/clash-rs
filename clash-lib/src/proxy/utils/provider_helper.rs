use crate::{
    app::remote_content_manager::providers::proxy_provider::ArcProxyProvider,
    proxy::AnyOutboundHandler,
};
use std::collections::HashSet;

pub async fn get_proxies_from_providers(
    providers: &Vec<ArcProxyProvider>,
    touch: bool,
) -> Vec<AnyOutboundHandler> {
    let mut proxies = vec![];
    for provider in providers {
        if touch {
            provider.touch().await;
        }

        proxies.append(&mut provider.proxies().await);
    }
    // Keep the first proxy of each name.
    let mut proxy_names = HashSet::with_capacity(proxies.len());
    let keep: Vec<bool> = proxies
        .iter()
        .map(|p| proxy_names.insert(p.name()))
        .collect();
    let mut keep = keep.into_iter();
    proxies.retain(|_| keep.next().unwrap_or(false));
    proxies
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::get_proxies_from_providers;
    use crate::{
        app::remote_content_manager::{
            ProxyManager,
            healthcheck::HealthCheck,
            providers::proxy_provider::{ArcProxyProvider, PlainProvider},
        },
        proxy::{
            AnyOutboundHandler,
            utils::test_utils::noop::{NoopOutboundHandler, NoopResolver},
        },
    };

    #[tokio::test]
    async fn first_proxy_of_each_name_wins_in_order() {
        let proxy = |name: &str| -> AnyOutboundHandler {
            Arc::new(NoopOutboundHandler { name: name.into() })
        };
        let provider = |name: &str, proxies| -> ArcProxyProvider {
            let hc = HealthCheck::new(
                vec![],
                "http://example.com".into(),
                0,
                false,
                ProxyManager::new(Arc::new(NoopResolver), None),
            );
            Arc::new(PlainProvider::new(name.into(), proxies, hc).unwrap())
        };
        let a = proxy("a");
        let providers = vec![
            provider("p1", vec![a.clone(), proxy("b"), proxy("a")]),
            provider("p2", vec![proxy("b"), proxy("c")]),
        ];
        let names: Vec<_> = get_proxies_from_providers(&providers, false)
            .await
            .iter()
            .map(|p| p.name().to_owned())
            .collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert!(Arc::ptr_eq(
            &get_proxies_from_providers(&providers, false).await[0],
            &a
        ));
    }
}
