use crate::{
    app::{
        dispatcher::{BoxedInstrumentedStream, Dispatcher},
        dns::ThreadSafeDNSResolver,
        outbound::manager::ThreadSafeOutboundManager,
    },
    common::tls::GLOBAL_ROOT_STORE,
    config::internal::proxy::PROXY_DIRECT,
    proxy::{
        direct,
        utils::{DirectConnector, OutboundHandlerRegistry},
    },
    session::{Session, SocksAddr},
};
use futures::FutureExt;
use hyper_util::rt::TokioIo;
use std::{io, sync::Arc};
use tracing::{trace, warn};

#[derive(Clone, Debug)]
pub(crate) struct ClashHTTPClientExt {
    pub(crate) outbound: Option<String>,
}

#[derive(Clone)]
enum HttpRouting {
    Bootstrap(Option<OutboundHandlerRegistry>),
    GeoData {
        outbounds: ThreadSafeOutboundManager,
        dispatcher: Option<Arc<Dispatcher>>,
    },
}

/// A simple HTTP client that can be used to make HTTP requests.
/// Not performant for lack of connection pooling, but useful for simple tasks.
#[derive(Clone)]
pub struct HttpClient {
    dns_resolver: ThreadSafeDNSResolver,
    routing: HttpRouting,
    direct: DirectConnector,
    tls_config: Arc<rustls::ClientConfig>,
    timeout: tokio::time::Duration,
}

impl HttpClient {
    pub fn new(
        dns_resolver: ThreadSafeDNSResolver,
        bootstrap_outbounds: Option<OutboundHandlerRegistry>,
        timeout: Option<tokio::time::Duration>,
    ) -> std::io::Result<HttpClient> {
        let mut tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(GLOBAL_ROOT_STORE.clone())
            .with_no_client_auth();
        if std::env::var("SSLKEYLOGFILE").is_ok() {
            tls_config.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        Ok(HttpClient {
            dns_resolver,
            routing: HttpRouting::Bootstrap(bootstrap_outbounds),
            direct: DirectConnector::default(),
            tls_config: Arc::new(tls_config),
            timeout: timeout.unwrap_or(tokio::time::Duration::from_secs(10)),
        })
    }

    pub(crate) fn with_direct_connector(mut self, direct: DirectConnector) -> Self {
        self.direct = direct;
        self
    }

    pub(crate) fn timeout(&self) -> tokio::time::Duration {
        self.timeout
    }

    pub(crate) fn for_geodata(
        &self,
        outbounds: ThreadSafeOutboundManager,
        dispatcher: Option<Arc<Dispatcher>>,
    ) -> Self {
        Self {
            routing: HttpRouting::GeoData {
                outbounds,
                dispatcher,
            },
            ..self.clone()
        }
    }

    async fn connect(
        &self,
        sess: Session,
        outbound_name: Option<&str>,
    ) -> io::Result<BoxedInstrumentedStream> {
        let outbound = match &self.routing {
            HttpRouting::GeoData {
                outbounds,
                dispatcher,
            } => {
                if outbound_name.is_none()
                    && let Some(dispatcher) = dispatcher
                {
                    return dispatcher.connect_internal(sess).await;
                }
                let name = outbound_name.unwrap_or(PROXY_DIRECT);
                outbounds.get_outbound(name).await.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("outbound '{name}' not found"),
                    )
                })?
            }
            HttpRouting::Bootstrap(registry) => {
                let handler = match (registry, outbound_name) {
                    (Some(registry), Some(name)) => {
                        registry.read().await.get(name).cloned()
                    }
                    _ => None,
                };
                handler.unwrap_or_else(|| {
                    Arc::new(direct::Handler::with_connector(
                        PROXY_DIRECT,
                        self.direct,
                    ))
                })
            }
        };
        trace!(outbound = %outbound.name(), "using outbound");
        outbound
            .connect_stream(&sess, self.dns_resolver.clone())
            .await
            .inspect_err(|e| {
                warn!(outbound = outbound.name(), err = ?e, "download via proxy");
            })
    }

    pub async fn request<T>(
        &self,
        mut req: http::Request<T>,
    ) -> Result<http::Response<hyper::body::Incoming>, std::io::Error>
    where
        T: hyper::body::Body + Send + 'static,
        <T as hyper::body::Body>::Data: Send,
        <T as hyper::body::Body>::Error: std::error::Error + Send + Sync,
    {
        let uri = req.uri().clone();

        let host = uri.host().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("uri must have a host: {uri}"),
            )
        })?;
        let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
            None => 80,
            Some(s) => match s {
                "http" => 80,
                "https" => 443,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unsupported scheme: {s}"),
                    ));
                }
            },
        });

        if req.headers_mut().get(http::header::HOST).is_none() {
            req.headers_mut().insert(
                http::header::HOST,
                host.parse()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            );
        }

        let outbound_name = req
            .extensions()
            .get::<ClashHTTPClientExt>()
            .and_then(|ext| ext.outbound.as_deref());
        // URI hosts keep the square brackets around IPv6 literals.
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        let sess = Session {
            network: crate::session::Network::Tcp,
            typ: crate::session::Type::Ignore,
            destination: SocksAddr::try_from((host.to_owned(), port))?,
            ..Default::default()
        };
        let stream =
            tokio::time::timeout(self.timeout, self.connect(sess, outbound_name))
                .await??;

        let resp = match uri.scheme() {
            Some(scheme) if scheme == &http::uri::Scheme::HTTP => {
                let io = TokioIo::new(stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(std::io::Error::other)?;

                tokio::task::spawn(async move {
                    if let Err(err) = conn.await {
                        warn!("HTTP connection error: {}", err);
                    }
                });

                sender.send_request(req).boxed()
            }
            Some(scheme) if scheme == &http::uri::Scheme::HTTPS => {
                let connector =
                    tokio_rustls::TlsConnector::from(self.tls_config.clone());

                let stream = tokio::time::timeout(
                    self.timeout,
                    connector.connect(
                        host.to_owned().try_into().map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidInput, e)
                        })?,
                        stream,
                    ),
                )
                .await??;

                let io = TokioIo::new(stream);

                let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(std::io::Error::other)?;

                tokio::task::spawn(async move {
                    if let Err(err) = conn.await {
                        warn!("HTTP connection error: {}", err);
                    }
                });

                sender.send_request(req).boxed()
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid url: {uri}: unsupported scheme"),
                ));
            }
        };

        resp.await
            .map_err(|e| std::io::Error::other(format!("HTTP request failed: {e}")))
    }
}

/// Creates a new HTTP client with the given DNS resolver and optional bootstrap
/// outbounds, that is used by clash to send outgoing HTTP requests.
pub fn new_http_client(
    dns_resolver: ThreadSafeDNSResolver,
    bootstrap_outbounds: Option<OutboundHandlerRegistry>,
) -> std::io::Result<HttpClient> {
    HttpClient::new(dns_resolver, bootstrap_outbounds, None)
}
