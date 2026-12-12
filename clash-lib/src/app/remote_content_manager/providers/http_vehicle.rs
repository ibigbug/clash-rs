use super::{ProviderVehicle, ProviderVehicleType};
use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::{
        errors::map_io_error,
        http::{DEFAULT_USER_AGENT, HttpClient, HttpHeaders, new_http_client},
    },
};

use async_trait::async_trait;

use http_body_util::BodyExt;
use hyper::Uri;

use std::io;

use http::{HeaderValue, Request};
use std::path::{Path, PathBuf};

pub struct Vehicle {
    pub url: Uri,
    pub path: PathBuf,
    headers: HttpHeaders,
    http_client: HttpClient,
}

impl Vehicle {
    pub(crate) fn with_direct_connector(
        mut self,
        direct: crate::proxy::utils::DirectConnector,
    ) -> Self {
        self.http_client = self.http_client.with_direct_connector(direct);
        self
    }

    pub fn new<T: Into<Uri>, P: AsRef<Path>>(
        url: T,
        path: P,
        cwd: Option<P>,
        headers: HttpHeaders,
        dns_resolver: ThreadSafeDNSResolver,
    ) -> Self {
        // TODO(dev0): support remote content manager via proxy
        let client = new_http_client(dns_resolver, None)
            .expect("failed to create http client");
        Self {
            url: url.into(),
            path: match cwd {
                Some(cwd) => cwd.as_ref().join(path),
                None => path.as_ref().to_path_buf(),
            },
            headers,
            http_client: client,
        }
    }
}

#[async_trait]
impl ProviderVehicle for Vehicle {
    async fn read(&self) -> std::io::Result<Vec<u8>> {
        let mut req = Request::default();
        // User-configured headers first, so a configured `User-Agent`
        // replaces the default one instead of being sent alongside it.
        *req.headers_mut() = self.headers.header_map().clone();
        req.headers_mut()
            .entry(http::header::USER_AGENT)
            .or_insert(HeaderValue::from_static(DEFAULT_USER_AGENT));
        *req.body_mut() = http_body_util::Empty::<bytes::Bytes>::new();
        *req.uri_mut() = self.url.clone();
        let mut body = self
            .http_client
            .request(req)
            .await
            .map_err(|x| io::Error::other(x.to_string()))?
            .into_body();
        let mut data = Vec::new();
        // Fail a stalled body after the client's request timeout of silence.
        while let Some(frame) =
            tokio::time::timeout(self.http_client.timeout(), body.frame())
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "response body timed out",
                    )
                })?
        {
            if let Ok(chunk) = frame.map_err(map_io_error)?.into_data() {
                data.extend_from_slice(&chunk);
            }
        }
        Ok(data)
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }

    fn typ(&self) -> ProviderVehicleType {
        ProviderVehicleType::Http
    }
}

#[cfg(test)]
mod tests {
    use super::ProviderVehicle;
    use crate::{
        app::dns::{EnhancedResolver, ThreadSafeDNSResolver},
        tests::initialize,
    };
    use httpmock::{Method::GET, MockServer};
    use hyper::Uri;
    use std::{str, sync::Arc};

    #[tokio::test]
    async fn test_http_vehicle() {
        initialize();
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET).path("/test_http_vehicle");
            then.status(200)
                .header("content-type", "text/html; charset=UTF-8")
                .body("HTTPBIN is awesome");
        });
        let u = server.url("/test_http_vehicle").parse::<Uri>().unwrap();
        let p = std::env::temp_dir().join("test_http_vehicle");
        let r = Arc::new(EnhancedResolver::new_default().await);
        let v = super::Vehicle::new(
            u,
            p,
            None,
            Default::default(),
            r.clone() as ThreadSafeDNSResolver,
        );

        let data = v.read().await.unwrap();
        mock.assert();
        assert_eq!(str::from_utf8(&data).unwrap(), "HTTPBIN is awesome");
    }

    #[tokio::test]
    async fn stalled_body_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        initialize();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let r: ThreadSafeDNSResolver =
            Arc::new(EnhancedResolver::new_default().await);
        let mut v = super::Vehicle::new(
            format!("http://{addr}/").parse::<Uri>().unwrap(),
            std::env::temp_dir().join("test_http_vehicle_stalled"),
            None,
            Default::default(),
            r.clone(),
        );
        v.http_client = crate::common::http::HttpClient::new(
            r,
            None,
            Some(std::time::Duration::from_millis(200)),
        )
        .unwrap();
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), v.read())
            .await
            .expect("body read must not hang")
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn test_http_vehicle_default_user_agent() {
        initialize();
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path("/ua")
                .header("user-agent", crate::common::http::DEFAULT_USER_AGENT);
            then.status(200).body("ok");
        });
        let u = server.url("/ua").parse::<Uri>().unwrap();
        let p = std::env::temp_dir().join("test_http_vehicle_default_ua");
        let r = Arc::new(EnhancedResolver::new_default().await);
        let v = super::Vehicle::new(
            u,
            p,
            None,
            Default::default(),
            r as ThreadSafeDNSResolver,
        );

        assert_eq!(v.read().await.unwrap(), b"ok");
        mock.assert();
    }

    #[tokio::test]
    async fn test_http_vehicle_custom_headers() {
        initialize();
        let server = MockServer::start();
        let mock = server.mock(|when, then| {
            when.method(GET)
                .path("/headers")
                .header("user-agent", "clash.meta")
                .header("authorization", "token abc");
            then.status(200).body("ok");
        });
        let headers: crate::common::http::HttpHeaders = serde_yaml::from_str(
            "User-Agent: [clash.meta]\nAuthorization: token abc\n",
        )
        .unwrap();
        let u = server.url("/headers").parse::<Uri>().unwrap();
        let p = std::env::temp_dir().join("test_http_vehicle_custom_headers");
        let r = Arc::new(EnhancedResolver::new_default().await);
        let v = super::Vehicle::new(u, p, None, headers, r as ThreadSafeDNSResolver);

        assert_eq!(v.read().await.unwrap(), b"ok");
        mock.assert();
    }
}
