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
    // HTTPS and SVCB records can carry real addresses (ipv4hint, ipv6hint). A
    // client that connects to one bypasses the fake IP and the domain rules.
    if enhanced && matches!(query.query_type(), RecordType::HTTPS | RecordType::SVCB)
    {
        let name = query.name().to_ascii();
        let mut host = name.trim_end_matches('.');
        // Service labels come before the host: _8443._https.example.com.
        while host.starts_with('_')
            && let Some((_, parent)) = host.split_once('.')
        {
            host = parent;
        }
        if resolver.answers_with_fake_ip(host).await {
            return Ok(build_dns_response_message(req, true, false));
        }
    }
    let fake = enhanced && resolver.fake_ip_enabled();
    if fake
        && query.query_type() == RecordType::AAAA
        && let Some(response) = resolver.fake_ip_ipv6_response(req).await
    {
        return Ok(response);
    }
    if !fake || query.query_type() != RecordType::A {
        return match resolver.exchange(req).await {
            Ok(m) => Ok(m),
            Err(e) => {
                debug!("dns resolve error: {}", e);
                Err(watfaq_dns::DNSError::QueryFailed(e.to_string()))
            }
        };
    }

    let name = query.name().clone();
    let fqdn = name.to_ascii();
    let host = fqdn.trim_end_matches('.');

    let mut res = build_dns_response_message(req, false, false);

    match resolver.resolve_v4(host, enhanced).await {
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
    async fn fake_ip_listener_passes_excluded_aaaa_to_exchange() {
        use watfaq_dns::DnsMessageExchanger as _;

        let mut request = Message::query();
        let name = Name::from_ascii("router.lan.").unwrap();
        request.add_query(Query::query(name.clone(), RecordType::AAAA));
        let mut upstream = build_dns_response_message(&request, false, false);
        upstream.add_answer(Record::from_rdata(
            name,
            60,
            RData::AAAA(hickory_proto::rr::rdata::AAAA("fd00::1".parse().unwrap())),
        ));
        let mut resolver = MockClashResolver::new();
        resolver.expect_ipv6().return_const(false);
        resolver.expect_fake_ip_enabled().return_const(true);
        resolver.expect_fake_ip_ipv6_response().return_const(None);
        let response = upstream.clone();
        resolver
            .expect_exchange()
            .once()
            .returning(move |_| Ok(response.clone()));
        let exchanger = crate::app::dns::server::DnsMessageExchanger {
            resolver: Arc::new(resolver),
        };
        assert!(exchanger.ipv6());
        assert_eq!(exchanger.exchange(&request).await.unwrap(), upstream);
    }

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
    async fn service_records_are_hidden_only_for_fake_ip_names() {
        for (kind, name) in [
            (RecordType::HTTPS, "example.test."),
            (RecordType::HTTPS, "_8443._https.example.test."),
            (RecordType::SVCB, "_853._dns.example.test."),
        ] {
            for (enhanced, fake) in [(true, true), (true, false), (false, true)] {
                let hidden = enhanced && fake;
                let mut request = Message::query();
                let name = Name::from_ascii(name).unwrap();
                request.add_query(Query::query(name.clone(), kind));
                // The record type doesn't matter for passing it through.
                let mut upstream = build_dns_response_message(&request, true, false);
                upstream.add_answer(Record::from_rdata(
                    name,
                    60,
                    RData::TXT(
                        TXT::try_new(std::iter::once(b"answer".as_slice())).unwrap(),
                    ),
                ));
                let expected = if hidden {
                    build_dns_response_message(&request, true, false)
                } else {
                    upstream.clone()
                };
                let mut resolver = MockClashResolver::new();
                resolver.expect_fake_ip_enabled().return_const(true);
                resolver
                    .expect_answers_with_fake_ip()
                    .withf(|host| host == "example.test")
                    .return_const(fake);
                resolver
                    .expect_exchange()
                    .times(usize::from(!hidden))
                    .returning(move |_| Ok(upstream.clone()));
                let resolver: ThreadSafeDNSResolver = Arc::new(resolver);
                let response = exchange_with_resolver(&resolver, &request, enhanced)
                    .await
                    .unwrap();
                assert_eq!(response, expected);
            }
        }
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
