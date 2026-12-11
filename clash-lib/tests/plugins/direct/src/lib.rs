//! Test plugin: connects to the target directly through the host dialer.
//!
//! `mode: passthrough` hands the client streams straight to the host;
//! `mode: copy` pumps every byte through the plugin.

use serde::Deserialize;
use wit_bindgen::{StreamReader, StreamResult};

wit_bindgen::generate!({
    path: "../../../src/proxy/plugin/wit",
    world: "plugin",
    generate_all,
});

use exports::oxi_proxy::plugin::outbound::{Address, Guest, GuestProxy, Packet, Proxy};
use oxi_proxy::plugin::host::{Dialer, LogLevel, log};

#[derive(Deserialize, Default, Clone, Copy, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    #[default]
    Passthrough,
    Copy,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Options {
    #[serde(default)]
    mode: Mode,
    #[serde(default = "default_true")]
    udp: bool,
    /// Panics (traps) when asked to connect to this port.
    panic_port: Option<u16>,
}

fn default_true() -> bool {
    true
}

struct Component;

impl Guest for Component {
    type Proxy = DirectProxy;
}

struct DirectProxy {
    opts: Options,
}

// Moves every byte from `from` to a new stream, returning its read end.
fn pump(mut from: StreamReader<u8>) -> StreamReader<u8> {
    let (mut tx, rx) = wit_stream::new::<u8>();
    wit_bindgen::spawn_local(async move {
        loop {
            let (res, buf) = from.read(Vec::with_capacity(16 * 1024)).await;
            if !buf.is_empty() && !tx.write_all(buf).await.is_empty() {
                break;
            }
            if !matches!(res, StreamResult::Complete(_)) {
                break;
            }
        }
    });
    rx
}

// Moves every packet from `from` to a new stream, returning its read end.
fn pump_packets(mut from: StreamReader<Packet>) -> StreamReader<Packet> {
    let (mut tx, rx) = wit_stream::new::<Packet>();
    wit_bindgen::spawn_local(async move {
        while let Some(p) = from.next().await {
            if tx.write_one(p).await.is_some() {
                break;
            }
        }
    });
    rx
}

impl GuestProxy for DirectProxy {
    fn create(options: String) -> Result<Proxy, String> {
        let opts: Options = serde_json::from_str(&options).map_err(|e| e.to_string())?;
        log(LogLevel::Debug, "direct plugin created");
        Ok(Proxy::new(DirectProxy { opts }))
    }

    fn supports_udp(&self) -> bool {
        self.opts.udp
    }

    async fn connect_stream(
        &self,
        dialer: Dialer,
        target: Address,
        tx: StreamReader<u8>,
    ) -> Result<StreamReader<u8>, String> {
        if self.opts.panic_port == Some(target.port) {
            panic!("asked to panic");
        }
        match self.opts.mode {
            Mode::Passthrough => dialer.connect_tcp(target, tx).await,
            Mode::Copy => {
                let rx = dialer.connect_tcp(target, pump(tx)).await?;
                Ok(pump(rx))
            }
        }
    }

    async fn connect_datagram(
        &self,
        dialer: Dialer,
        tx: StreamReader<Packet>,
    ) -> Result<StreamReader<Packet>, String> {
        let remote = Address {
            host: "0.0.0.0".into(),
            port: 0,
        };
        match self.opts.mode {
            Mode::Passthrough => dialer.bind_udp(remote, tx).await,
            Mode::Copy => {
                let rx = dialer.bind_udp(remote, pump_packets(tx)).await?;
                Ok(pump_packets(rx))
            }
        }
    }
}

export!(Component);
