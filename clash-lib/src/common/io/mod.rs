/// copy of https://github.com/eycorsican/leaf/blob/a77a1e497ae034f3a2a89c8628d5e7ebb2af47f0/leaf/src/common/io.rs
use std::time::Duration;

pub mod chunked;
mod copy;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
mod splice;
#[cfg(all(target_os = "linux", feature = "zero_copy"))]
pub use splice::zero_copy_bidirectional;

pub use copy::copy_buf_bidirectional_with_timeout;

use crate::{app::dispatcher::BoxedInstrumentedStream, proxy::ProxyStream};

#[derive(Debug)]
pub enum CopyBidirectionalError {
    LeftClosed(std::io::Error),
    RightClosed(std::io::Error),
    Other(std::io::Error),
}

impl std::fmt::Display for CopyBidirectionalError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            CopyBidirectionalError::LeftClosed(e) => {
                write!(f, "left side closed with error: {e}")
            }
            CopyBidirectionalError::RightClosed(e) => {
                write!(f, "right side closed with error: {e}")
            }
            CopyBidirectionalError::Other(e) => {
                write!(f, "error: {e}")
            }
        }
    }
}

impl std::error::Error for CopyBidirectionalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CopyBidirectionalError::LeftClosed(e) => Some(e),
            CopyBidirectionalError::RightClosed(e) => Some(e),
            CopyBidirectionalError::Other(e) => Some(e),
        }
    }
}

impl From<std::io::Error> for CopyBidirectionalError {
    fn from(e: std::io::Error) -> Self {
        CopyBidirectionalError::Other(e)
    }
}

pub async fn copy_bidirectional(
    mut a: Box<dyn ProxyStream>,
    mut b: BoxedInstrumentedStream,
    size: usize,
    a_to_b_timeout_duration: Duration,
    b_to_a_timeout_duration: Duration,
) -> Result<(u64, u64), CopyBidirectionalError> {
    // zero copy is only available on linux
    #[cfg(all(target_os = "linux", feature = "zero_copy"))]
    {
        // for zero copy, we need to track the download and upload amount with
        // the assistance of the tracker it's somehow ugly, but i could
        // not figure out a better way
        let trackers = b.trackers();
        // for socks5 & http listener, a is a raw TcpStream
        let a_raw = a.underlying_socket();
        // for direct outbound handler **without further chains**, b is a
        // chained stream wrapper over tcpstream
        let b_raw = b.underlying_socket();
        match (a_raw, b_raw, trackers) {
            // zero copy is only available when both streams are raw TcpStream
            // and tracking is installed
            (Some(a), Some(b), Some((r_tracker, w_tracker))) => {
                tracing::trace!("using zero copy for bidirectional copy");
                zero_copy_bidirectional(
                    a,
                    b,
                    r_tracker,
                    w_tracker,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                )
                .await
            }
            _ => {
                copy_buf_bidirectional_with_timeout(
                    &mut a,
                    &mut b,
                    size,
                    a_to_b_timeout_duration,
                    b_to_a_timeout_duration,
                )
                .await
            }
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "zero_copy")))]
    {
        copy_buf_bidirectional_with_timeout(
            &mut a,
            &mut b,
            size,
            a_to_b_timeout_duration,
            b_to_a_timeout_duration,
        )
        .await
    }
}
