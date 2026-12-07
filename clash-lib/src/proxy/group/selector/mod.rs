use std::{
    io,
    sync::{Arc, PoisonError, RwLock},
};

use async_trait::async_trait;
use tracing::warn;

use crate::{
    Error,
    app::{
        dispatcher::{BoxedInstrumentedDatagram, BoxedInstrumentedStream},
        dns::ThreadSafeDNSResolver,
        remote_content_manager::providers::proxy_provider::ArcProxyProvider,
    },
    proxy::{
        AnyOutboundHandler, ConnectorType, DialWithConnector, HandlerCommonOptions,
        OutboundHandler, OutboundType,
        group::GroupProxyAPIResponse,
        utils::{RemoteConnector, provider_helper::get_proxies_from_providers},
    },
    session::Session,
};

#[async_trait]
pub trait SelectorControl {
    async fn select(&self, name: &str) -> Result<(), Error>;
    #[cfg(test)]
    async fn current(&self) -> String;
}

pub type ThreadSafeSelectorControl = Arc<dyn SelectorControl + Send + Sync>;

#[derive(Default, Clone)]
pub struct HandlerOptions {
    pub common_opts: HandlerCommonOptions,
    pub name: String,
    pub udp: bool,
}

#[derive(Clone)]
pub struct Handler {
    opts: HandlerOptions,
    providers: Vec<ArcProxyProvider>,
    /// Name of the selected proxy; `None` means the first one. Stored by name
    /// so a provider refresh that reorders its proxies keeps the selection.
    selected: Arc<RwLock<Option<String>>>,
}

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Selector")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub async fn new(
        opts: HandlerOptions,
        providers: Vec<ArcProxyProvider>,
        selected: Option<String>,
    ) -> Self {
        let proxies = get_proxies_from_providers(&providers, false).await;
        // A stored selection that no longer exists falls back to the first
        // proxy.
        let selected = selected.filter(|s| proxies.iter().any(|p| p.name() == s));

        Self {
            opts,
            providers,
            selected: Arc::new(RwLock::new(selected)),
        }
    }

    fn selected_name(&self) -> Option<String> {
        self.selected
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn selected_proxy(&self, touch: bool) -> Option<AnyOutboundHandler> {
        let proxies = get_proxies_from_providers(&self.providers, touch).await;
        let Some(name) = self.selected_name() else {
            return proxies.first().cloned();
        };
        if let Some(proxy) = proxies.iter().find(|p| p.name() == name) {
            return Some(proxy.clone());
        }
        warn!("selected proxy `{}` not found", name);
        // The selected proxy is gone (e.g. removed by a provider refresh):
        // use the first one.
        proxies.first().cloned()
    }
}

#[async_trait]
impl SelectorControl for Handler {
    async fn select(&self, name: &str) -> Result<(), Error> {
        let proxies = get_proxies_from_providers(&self.providers, false).await;
        if proxies.iter().any(|x| x.name() == name) {
            *self
                .selected
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Some(name.to_owned());
            Ok(())
        } else {
            Err(Error::Operation(format!("proxy {name} not found")))
        }
    }

    #[cfg(test)]
    async fn current(&self) -> String {
        self.selected_proxy(false)
            .await
            .map(|p| p.name().to_owned())
            .unwrap_or_else(|| "<none>".to_owned())
    }
}

impl DialWithConnector for Handler {}

#[async_trait]
impl OutboundHandler for Handler {
    fn name(&self) -> &str {
        &self.opts.name
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Selector
    }

    async fn support_udp(&self) -> bool {
        if !self.opts.udp {
            return false;
        }
        match self.selected_proxy(false).await {
            Some(selected) => selected.support_udp().await,
            None => false,
        }
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedStream> {
        let selected = self.selected_proxy(true).await.ok_or_else(|| {
            io::Error::other(format!("no proxy found for {}", self.name()))
        })?;
        let s = selected.connect_stream(sess, resolver).await?;

        s.append_to_chain(self.name()).await;

        Ok(s)
    }

    async fn connect_datagram(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        let selected = self.selected_proxy(true).await.ok_or_else(|| {
            io::Error::other(format!("no proxy found for {}", self.name()))
        })?;
        let s = selected.connect_datagram(sess, resolver).await?;

        s.append_to_chain(self.name()).await;

        Ok(s)
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedStream> {
        let s = self
            .selected_proxy(true)
            .await
            .ok_or_else(|| {
                io::Error::other(format!("no proxy found for {}", self.name()))
            })?
            .connect_stream_with_connector(sess, resolver, connector)
            .await?;

        s.append_to_chain(self.name()).await;
        Ok(s)
    }

    async fn connect_datagram_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<BoxedInstrumentedDatagram> {
        self.selected_proxy(true)
            .await
            .ok_or_else(|| {
                io::Error::other(format!("no proxy found for {}", self.name()))
            })?
            .connect_datagram_with_connector(sess, resolver, connector)
            .await
    }

    fn try_as_group_handler(&self) -> Option<&dyn GroupProxyAPIResponse> {
        Some(self as _)
    }
}

#[async_trait]
impl GroupProxyAPIResponse for Handler {
    async fn get_proxies(&self) -> Vec<AnyOutboundHandler> {
        get_proxies_from_providers(&self.providers, false).await
    }

    async fn get_active_proxy(&self) -> Option<AnyOutboundHandler> {
        Handler::selected_proxy(self, false).await
    }

    fn get_latency_test_url(&self) -> Option<String> {
        self.opts.common_opts.url.clone()
    }

    fn icon(&self) -> Option<String> {
        self.opts.common_opts.icon.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::proxy::{
        group::selector::ThreadSafeSelectorControl,
        mocks::{MockDummyOutboundHandler, MockDummyProxyProvider},
    };

    #[tokio::test]
    async fn test_selector_control() {
        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("provider1".to_owned());

        mock_provider.expect_proxies().returning(|| {
            let mut proxy1 = MockDummyOutboundHandler::new();
            proxy1.expect_name().return_const("provider1".to_owned());
            let mut proxy2 = MockDummyOutboundHandler::new();
            proxy2.expect_name().return_const("provider2".to_owned());
            vec![Arc::new(proxy1), Arc::new(proxy2)]
        });

        let handler = super::Handler::new(
            super::HandlerOptions {
                name: "test".to_owned(),
                udp: false,
                ..Default::default()
            },
            vec![Arc::new(mock_provider)],
            None,
        )
        .await;

        let selector_control =
            Arc::new(handler.clone()) as ThreadSafeSelectorControl;
        let outbound_handler = Arc::new(handler);

        assert_eq!(selector_control.current().await, "provider1".to_owned());
        assert_eq!(
            outbound_handler.selected_proxy(false).await.unwrap().name(),
            "provider1".to_owned()
        );

        selector_control.select("provider2").await.unwrap();

        assert_eq!(selector_control.current().await, "provider2".to_owned());
        assert_eq!(
            outbound_handler.selected_proxy(false).await.unwrap().name(),
            "provider2".to_owned()
        );

        let fail = selector_control.select("provider3").await;
        assert!(fail.is_err());
    }

    /// A provider refresh that reorders proxies must not change the selection.
    #[tokio::test]
    async fn test_selection_survives_reorder() {
        use super::SelectorControl;
        use std::sync::atomic::{AtomicBool, Ordering};

        let reversed = Arc::new(AtomicBool::new(false));
        let reversed_in_provider = reversed.clone();
        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("provider1".to_owned());
        mock_provider.expect_proxies().returning(move || {
            let mut names = vec!["a", "b", "c"];
            if reversed_in_provider.load(Ordering::Relaxed) {
                names.reverse();
            }
            names
                .into_iter()
                .map(|n| {
                    let mut p = MockDummyOutboundHandler::new();
                    p.expect_name().return_const(n.to_owned());
                    Arc::new(p) as _
                })
                .collect()
        });

        let handler = super::Handler::new(
            super::HandlerOptions {
                name: "test".to_owned(),
                ..Default::default()
            },
            vec![Arc::new(mock_provider)],
            Some("b".to_owned()),
        )
        .await;
        assert_eq!(handler.current().await, "b");

        handler.select("a").await.unwrap();
        assert_eq!(handler.current().await, "a");

        // The refresh moves "a" from first to last place.
        reversed.store(true, Ordering::Relaxed);
        assert_eq!(handler.current().await, "a");
        assert_eq!(handler.selected_proxy(false).await.unwrap().name(), "a");
    }

    #[tokio::test]
    async fn test_selector_empty_provider() {
        let mut mock_provider = MockDummyProxyProvider::new();
        mock_provider
            .expect_name()
            .return_const("provider1".to_owned());
        mock_provider.expect_proxies().returning(Vec::new);

        let handler = super::Handler::new(
            super::HandlerOptions {
                name: "test-empty".to_owned(),
                udp: true,
                ..Default::default()
            },
            vec![Arc::new(mock_provider)],
            None,
        )
        .await;

        let selector_control =
            Arc::new(handler.clone()) as ThreadSafeSelectorControl;

        assert_eq!(selector_control.current().await, "<none>".to_owned());
        assert!(handler.selected_proxy(false).await.is_none());
        assert!(selector_control.select("provider1").await.is_err());
    }
}
