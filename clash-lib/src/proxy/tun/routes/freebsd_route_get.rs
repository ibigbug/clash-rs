//! Reading FreeBSD's `route -n get` output; built everywhere for its tests.

/// The `gateway:` and `interface:` fields of `route -n get` output.
pub(super) fn parse_route_get(text: &str) -> (Option<&str>, Option<&str>) {
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.trim().strip_prefix(name))
            .map(str::trim)
            .filter(|value| !value.is_empty())
    };
    (field("gateway:"), field("interface:"))
}

/// Whether a failed `route get` said the route does not exist, rather than
/// failing to look it up. FreeBSD's `route` reports either on stdout or
/// stderr, by version.
pub(super) fn route_absent(output: &str) -> bool {
    let output = output.to_ascii_lowercase();
    ["not in table", "has not been found", "no such process"]
        .iter()
        .any(|message| output.contains(message))
}

/// Whether `route add` failed only because the route is already there.
pub(super) fn route_exists(output: &str) -> bool {
    let output = output.to_ascii_lowercase();
    ["file exists", "already exists", "already in table"]
        .iter()
        .any(|message| output.contains(message))
}

/// Whether a default route, as `route -n get default` shows it, is missing or
/// goes through `tun`: one setup installed, not the system.
pub(super) fn default_is_ours(route_get: Option<&str>, tun: Option<&str>) -> bool {
    match route_get.map(parse_route_get) {
        None => true,
        Some((_, iface)) => iface.is_none() || iface == tun,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIA_GATEWAY: &str = "   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
        fib: 0
  interface: em0
      flags: <UP,GATEWAY,DONE,STATIC>
";
    const VIA_TUN: &str = "   route to: default
destination: default
       mask: default
        fib: 0
  interface: tun0
      flags: <UP,DONE,STATIC>
";

    #[test]
    fn tells_errors_apart() {
        assert!(route_absent("route: route has not been found\n"));
        assert!(route_absent(
            "route: writing to routing socket: No such process\nget net default: \
             not in table\n"
        ));
        assert!(!route_absent(
            "route: writing to routing socket: Operation timed out"
        ));
        assert!(route_exists(
            "add net default: gateway 192.168.1.1 fib 2: route already in table"
        ));
        assert!(!route_exists(
            "add net default: gateway fe80::1: Invalid argument"
        ));
    }

    #[test]
    fn reads_gateway_and_interface() {
        assert_eq!(
            parse_route_get(VIA_GATEWAY),
            (Some("192.168.1.1"), Some("em0"))
        );
        assert_eq!(parse_route_get(VIA_TUN), (None, Some("tun0")));
    }

    #[test]
    fn restores_only_a_default_route_that_is_still_ours() {
        assert!(default_is_ours(None, Some("tun0")));
        assert!(default_is_ours(Some(VIA_TUN), Some("tun0")));
        // DHCP or another network installed a current one since.
        assert!(!default_is_ours(Some(VIA_GATEWAY), Some("tun0")));
        assert!(!default_is_ours(Some(VIA_TUN), Some("tun1")));
    }
}
