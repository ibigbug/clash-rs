use super::RuleMatcher;
use crate::session::Session;

#[derive(Clone)]
pub struct IpAsn {
    pub asn: u32,
    pub target: String,
    pub no_resolve: bool,
}

impl std::fmt::Display for IpAsn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ip-asn {}", self.target, self.asn)
    }
}

impl RuleMatcher for IpAsn {
    fn apply(&self, sess: &Session) -> bool {
        sess.asn_number == Some(self.asn)
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.asn.to_string()
    }

    fn type_name(&self) -> &str {
        "IPASN"
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }
}
