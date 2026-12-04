use super::DEFAULT_DNS_SERVER_TTL;
use crate::app::dns::{ThreadSafeDNSResolver, helper::build_dns_response_message};
use hickory_proto::{
    op::{Message, ResponseCode},
    rr::{RData, Record, RecordType, rdata::A},
};
use tracing::debug;

pub async fn exchange_with_resolver<'a>(
    resolver: &'a ThreadSafeDNSResolver,
    req: &'a Message,
    enhanced: bool,
) -> Result<Message, watfaq_dns::DNSError> {
    let query = req.queries.first().ok_or_else(|| {
        watfaq_dns::DNSError::InvalidOpQuery("malformed query message".into())
    })?;
    if query.query_type() != RecordType::A || !resolver.fake_ip_enabled() {
        return match resolver.exchange(req).await {
            Ok(m) => Ok(m),
            Err(e) => {
                debug!("dns resolve error: {}", e);
                Err(watfaq_dns::DNSError::QueryFailed(e.to_string()))
            }
        };
    }

    let name = query.name().clone();
    let host = name.to_ascii();

    let mut res = build_dns_response_message(req, false, false);

    match resolver
        .resolve_v4(host.trim_end_matches('.'), enhanced)
        .await
    {
        Ok(resp) => match resp {
            Some(ip) => {
                let rdata = RData::A(A(ip));

                let records =
                    vec![Record::from_rdata(name, DEFAULT_DNS_SERVER_TTL, rdata)];

                res.metadata.response_code = ResponseCode::NoError;
                res.add_answers(records);

                Ok(res)
            }
            // The host exists but has no IPv4 address. NXDOMAIN would make
            // clients give up on its IPv6 address too.
            None => Ok(res),
        },
        Err(e) => {
            debug!("dns resolve error: {}", e);
            Err(watfaq_dns::DNSError::QueryFailed(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use hickory_proto::{
        op::Query,
        rr::{Name, RecordType, rdata::TXT},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn host_without_ipv4_address_gets_an_empty_answer() {
        let mut request = Message::query();
        let name = Name::from_ascii("v6.test.").unwrap();
        request.add_query(Query::query(name, RecordType::A));
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver.expect_resolve_v4().returning(|_, _| Ok(None));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let response = exchange_with_resolver(&resolver, &request, true)
            .await
            .unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
    }

    #[tokio::test]
    async fn missing_question_is_rejected_before_resolution() {
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let result =
            exchange_with_resolver(&resolver, &Message::query(), true).await;
        assert!(matches!(
            result,
            Err(watfaq_dns::DNSError::InvalidOpQuery(_))
        ));
    }

    #[tokio::test]
    async fn fake_ip_preserves_upstream_txt_answer() {
        let mut request = Message::query();
        let name = Name::from_ascii("example.test.").unwrap();
        request.add_query(Query::query(name.clone(), RecordType::TXT));
        let answer = Record::from_rdata(
            name,
            60,
            RData::TXT(
                TXT::try_new(std::iter::once(b"example".as_slice())).unwrap(),
            ),
        );
        let mut upstream = build_dns_response_message(&request, true, false);
        upstream.add_answer(answer);
        let expected = upstream.clone();
        let mut resolver = MockClashResolver::new();
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver
            .expect_exchange()
            .withf(|req| req.queries[0].query_type() == RecordType::TXT)
            .once()
            .return_once(move |_| Ok(upstream));
        let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
        let response = exchange_with_resolver(&resolver, &request, true)
            .await
            .unwrap();
        assert_eq!(response, expected);
    }
}
