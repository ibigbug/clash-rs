// DataStream is already Send + Sync + Unpin, so it needs no wrapper.
impl crate::proxy::ProxyStream for arti_client::DataStream {}
