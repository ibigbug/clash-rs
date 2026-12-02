use crate::app::dns::{ThreadSafeDNSResolver, exchange_with_resolver};
use hickory_proto::op::Message;
use std::io;

pub(super) async fn exchange(
    resolver: &ThreadSafeDNSResolver,
    wire: &[u8],
) -> io::Result<Vec<u8>> {
    let query = Message::from_vec(wire).map_err(io::Error::other)?;
    tracing::trace!("hijack dns request: {query:?}");
    let mut response = exchange_with_resolver(resolver, &query, true)
        .await
        .map_err(io::Error::other)?;
    response.metadata.id = query.metadata.id;
    tracing::trace!("hijack dns response: {response:?}");
    response.to_vec().map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use hickory_proto::{
        op::{OpCode, Query},
        rr::{Name, RecordType},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn fake_ip_preserves_txt_queries() {
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver.expect_exchange().once().returning(|req| {
            let mut reply =
                Message::response(req.metadata.id.wrapping_add(1), OpCode::Query);
            reply.add_answer(hickory_proto::rr::Record::from_rdata(
                req.queries[0].name().clone(),
                60,
                hickory_proto::rr::RData::TXT(
                    hickory_proto::rr::rdata::TXT::try_new(std::iter::once(
                        b"example".as_slice(),
                    ))
                    .unwrap(),
                ),
            ));
            Ok(reply)
        });
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let mut req = Message::query();
        req.add_query(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            RecordType::TXT,
        ));
        let wire = exchange(&resolver, &req.to_vec().unwrap()).await.unwrap();
        let reply = Message::from_vec(&wire).unwrap();
        assert_eq!(reply.metadata.id, req.metadata.id);
        assert_eq!(reply.answers[0].record_type(), RecordType::TXT);
    }
}
