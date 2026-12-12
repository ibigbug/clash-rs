use crate::{
    config::internal::proxy::OutboundTor,
    proxy::tor::{Handler, HandlerOptions},
};

impl TryFrom<OutboundTor> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundTor) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundTor> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundTor) -> Result<Self, Self::Error> {
        Self::from_config(s, crate::config::def::DEFAULT_DISABLE_KEEP_ALIVE)
    }
}

impl Handler {
    pub(crate) fn from_config(
        s: &OutboundTor,
        disable_keep_alive: bool,
    ) -> Result<Self, crate::Error> {
        Handler::new(
            HandlerOptions {
                name: s.name.to_owned(),
                interface: s.interface.clone(),
                routing_mark: s.routing_mark,
            },
            disable_keep_alive,
        )
    }
}
