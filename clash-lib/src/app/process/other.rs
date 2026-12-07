use std::{io, path::Path, process::Command};

pub(super) fn exec(_: Command, _: Option<&Path>) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "restart is not supported on this platform",
    )
}
