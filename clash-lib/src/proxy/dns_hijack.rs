//! DNS hijacking shared by the TUN and TPROXY inbounds.

use crate::app::dns::{ThreadSafeDNSResolver, exchange_with_resolver};
use hickory_proto::op::{Message, ResponseCode};
use std::{future::Future, io};
use tokio::task::JoinSet;
use tracing::{trace, warn};

/// Most hijacked queries one inbound resolves at the same time.
const MAX_IN_FLIGHT: usize = 256;

/// Decodes a DNS query, resolves it with Clash DNS and encodes the reply
/// under the client's transaction ID. When resolution fails the client gets a
/// SERVFAIL right away instead of waiting for its own timeout; only a query
/// that cannot be decoded gets no reply.
pub(crate) async fn exchange(
    resolver: &ThreadSafeDNSResolver,
    wire: &[u8],
) -> io::Result<Vec<u8>> {
    let query = Message::from_vec(wire).map_err(io::Error::other)?;
    trace!("hijack dns request: {query:?}");
    let encoded = match exchange_with_resolver(resolver, &query, true).await {
        Ok(mut response) => {
            response.metadata.id = query.metadata.id;
            trace!("hijack dns response: {response:?}");
            response.to_vec().map_err(io::Error::other)
        }
        Err(e) => Err(io::Error::other(e)),
    };
    encoded.or_else(|e| {
        warn!("hijacked dns exchange failed, answering SERVFAIL: {e}");
        server_failure(&query).to_vec().map_err(io::Error::other)
    })
}

/// A SERVFAIL reply that echoes the query's ID and question.
fn server_failure(query: &Message) -> Message {
    let mut reply = Message::error_msg(
        query.metadata.id,
        query.metadata.op_code,
        ResponseCode::ServFail,
    );
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.add_queries(query.queries.iter().cloned());
    reply
}

/// Resolves hijacked queries in the background so a slow upstream does not
/// stall the inbound's packet loop. Dropping it aborts pending queries.
pub(crate) struct DnsHijacker {
    resolver: ThreadSafeDNSResolver,
    tasks: JoinSet<()>,
}

impl DnsHijacker {
    pub(crate) fn new(resolver: ThreadSafeDNSResolver) -> Self {
        Self {
            resolver,
            tasks: JoinSet::new(),
        }
    }

    /// Resolves `query` and hands the encoded reply to `reply`. Drops the
    /// query and returns false when too many queries are in flight.
    pub(crate) fn spawn<F, Fut>(&mut self, query: Vec<u8>, reply: F) -> bool
    where
        F: FnOnce(Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        while self.tasks.try_join_next().is_some() {}
        if self.tasks.len() >= MAX_IN_FLIGHT {
            warn!("too many in-flight hijacked dns queries, dropping query");
            return false;
        }
        let resolver = self.resolver.clone();
        self.tasks.spawn(async move {
            match exchange(&resolver, &query).await {
                Ok(data) => reply(data).await,
                Err(e) => warn!("dropping hijacked dns query: {e}"),
            }
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use hickory_proto::{
        op::{OpCode, Query},
        rr::{Name, RData, Record, RecordType, rdata::TXT},
    };
    use std::sync::Arc;

    fn txt_query() -> Message {
        let mut req = Message::query();
        req.add_query(Query::query(
            Name::from_ascii("example.test.").unwrap(),
            RecordType::TXT,
        ));
        req
    }

    fn txt_resolver() -> ThreadSafeDNSResolver {
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver.expect_exchange().returning(|req| {
            let mut reply =
                Message::response(req.metadata.id.wrapping_add(1), OpCode::Query);
            reply.add_answer(Record::from_rdata(
                req.queries[0].name().clone(),
                60,
                RData::TXT(
                    TXT::try_new(std::iter::once(b"example".as_slice())).unwrap(),
                ),
            ));
            Ok(reply)
        });
        Arc::new(resolver)
    }

    #[tokio::test]
    async fn fake_ip_preserves_txt_queries() {
        let req = txt_query();
        let wire = exchange(&txt_resolver(), &req.to_vec().unwrap())
            .await
            .unwrap();
        let reply = Message::from_vec(&wire).unwrap();
        assert_eq!(reply.metadata.id, req.metadata.id);
        assert_eq!(reply.answers[0].record_type(), RecordType::TXT);
    }

    #[tokio::test]
    async fn resolver_failure_answers_servfail() {
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver
            .expect_exchange()
            .once()
            .returning(|_| Err(anyhow::anyhow!("upstream timed out")));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let req = txt_query();
        let wire = exchange(&resolver, &req.to_vec().unwrap()).await.unwrap();
        let reply = Message::from_vec(&wire).unwrap();
        assert_eq!(reply.metadata.id, req.metadata.id);
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.queries, req.queries);
        assert!(reply.answers.is_empty());
    }

    #[tokio::test]
    async fn undecodable_query_gets_no_reply() {
        assert!(exchange(&txt_resolver(), b"\x00").await.is_err());
    }

    #[tokio::test]
    async fn spawn_delivers_reply() {
        let mut hijacker = DnsHijacker::new(txt_resolver());
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(
            hijacker.spawn(txt_query().to_vec().unwrap(), |data| async move {
                let _ = tx.send(data);
            })
        );
        let reply = Message::from_vec(&rx.await.unwrap()).unwrap();
        assert_eq!(reply.answers[0].record_type(), RecordType::TXT);
    }

    #[tokio::test]
    async fn spawn_drops_queries_past_the_limit() {
        let mut hijacker = DnsHijacker::new(txt_resolver());
        let query = txt_query().to_vec().unwrap();
        // Replies that never finish keep every query in flight.
        for _ in 0..MAX_IN_FLIGHT {
            assert!(hijacker.spawn(query.clone(), |_| std::future::pending()));
        }
        assert!(!hijacker.spawn(query, |_| std::future::pending()));
    }
}
