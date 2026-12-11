# Mihomo compatibility

Enable compatibility mode to use ClashRS as a drop-in replacement for Mihomo.
Launchers such as Clash Verge can reuse the same data directory and GeoData
files. ClashRS keeps its saved proxy selections in a separate cache.

## Enable the mode

Pass the directory that contains your profile and GeoData files with `-d`.

```sh
clash-rs --compatibility -d ./profiles -f config.yaml
```

This loads `./profiles/config.yaml` and makes `./profiles` the process working
directory. If you omit `-d`, ClashRS uses the current directory.

For a launcher with a fixed command line, set `CLASH_RS_COMPATIBILITY_MODE=1`
in the core process environment. The value `true` also enables the mode,
regardless of case. To turn it off, restart the core with the variable unset
and omit `--compatibility`.

## GeoData paths

| YAML setting | Default file in compatibility mode |
| --- | --- |
| `mmdb` | `Country.mmdb` |
| `geosite` | `geosite.dat` |

Each default applies when its setting is omitted. For example,
`mmdb: geo/custom.mmdb` in the command above loads
`./profiles/geo/custom.mmdb` and leaves the GeoSite default at
`./profiles/geosite.dat`. Reloading a profile applies these rules to the new
configuration.

## TUN stack

Shared profiles can set `tun.stack` to `system`, `gvisor`, `mixed`, or `mips`.
ClashRS uses its native smoltcp stack for all four values. An unrecognized
value fails configuration parsing.

When TUN is enabled and the profile sets `tun.stack`, ClashRS uses the
reserved first host of `dns.fake-ip-range` with a `/30` prefix as the IPv4
gateway. An explicit `tun.gateway` takes precedence. If the IPv4 pool is empty
or the profile omits `tun.stack`, the default gateway is `198.18.0.1/24`.

## TUN routes

Use `tun.route-address` to select destination prefixes and
`tun.route-exclude-address` to remove subnets from that selection. For example,
this sends `192.0.2.128/25` through the TUN:

```yaml
tun:
  enable: true
  route-address: [192.0.2.0/24]
  route-exclude-address: [192.0.2.0/25]
```

Both normal and compatibility modes default `tun.auto-route` to `true`, as in
Mihomo. The TUN device itself still requires `tun.enable: true`.

With exclusions alone, the selection starts with all IPv4 addresses and
includes all IPv6 addresses when `gateway-v6` is set. ClashRS adds any native
`routes` to the selection before applying exclusions.

With empty lists, `auto-route: true` uses full routing. On Linux, the bypass
mark comes from `tun.so-mark`, then `routing-mark`, and finally the
`tun.route-table` number (default `2468`). On Windows, when the selected routes cover all IPv4 addresses,
ClashRS sets the TUN adapter DNS to a matching UDP port 53 server only if
Windows routes that address through the TUN. A more specific LAN route can
bypass interception for an on-link DNS server.

With `auto-route: false`, the native `route-all` and `routes` settings apply.

### Windows strict routing

Set `tun.strict-route: true` to enable Windows Filtering Platform rules while
the TUN is forwarding with automatic routing. This setting defaults to
`false`. It leaves the profile's DNS and IPv6 gateway defaults unchanged.
Other platforms ignore it.

When TUN DNS interception is enabled, Windows blocks other applications'
off-TUN TCP and UDP connections to port 53, including in `native` and
`hijack` DNS modes. Local DNS servers on IPv4 and IPv6 loopback remain
reachable. The port 53 rule also applies to LAN and route-excluded destinations.
Other IPv4 ports are unaffected.

Without a TUN IPv6 gateway, the policy also blocks off-TUN IPv6 connections
except for link-local and unique-local destinations, explicit IPv6
`route-exclude-address` prefixes, and local network protocols such as neighbor
discovery, DHCPv6, multicast listener discovery and multicast DNS. With a TUN
IPv6 gateway, the configured routes determine where other IPv6 traffic goes.
ClashRS can establish its own outbound connections in both cases.

Stopping or replacing the TUN releases its rules. If forwarding exits with
an error, filtering ends even if the ClashRS process is still running.
Windows also removes the rules when the process exits.

## TUN outbound interface

Set `tun.auto-detect-interface: false` to skip fallback outbound interface
detection when ClashRS loads a TUN profile. If omitted or set to `true`,
ClashRS detects the interface during setup. An explicit `interface` or
`interface-name` takes precedence.

On iOS and tvOS, the TUN never detects an outbound interface, whatever this
setting says: traffic of the Network Extension itself does not enter its own
tunnel, so outbound sockets stay unbound unless `interface-name` or a rule's
interface option names one. A nameserver with `#interface=auto` still looks
one up for its own connections.

On macOS, Windows and Linux, ClashRS also follows network changes while the TUN runs,
such as waking from sleep, joining another Wi-Fi network, or a default route
appearing after an offline start. It selects the outbound interface again by
the same rules and reconnects DNS upstreams. On these platforms, a detected
outbound interface is the one the system's default route uses. On Linux,
that is the main table's IPv4 default route with the lowest metric, or the
IPv6 one when there is no IPv4 default route, whatever their metrics. Without
a default route, ClashRS falls back to an interface that has an address.
ClashRS adds no default route of its own for it: sockets bound to that
interface use the system's. When the outbound interface changes, ClashRS rebuilds
the TUN stack so new connections use the new interface, and TCP connections
accepted before the change are closed. With `auto-detect-interface: false` and
no explicit interface, it does not follow network changes.

## TUN DNS

When TUN and DNS are enabled in a shared TUN profile, ClashRS uses
`dns.default-nameserver` as the upstream list if `dns.nameserver` is omitted or
empty. This applies to profiles that set `tun.stack`, `tun.auto-route`, or
`tun.auto-detect-interface`, or supply a nonempty `tun.route-address` or
`tun.route-exclude-address` list. Explicit `dns.nameserver` entries take
precedence.

## Saved proxy selections

With `profile.store-selected` enabled, ClashRS reads and writes selections in
`clash-rs-cache.db` in compatibility mode. Normal mode uses `cache.db` in the
same directory. A profile reload keeps the cache file chosen at startup.

If you previously ran ClashRS in compatibility mode with `cache.db`, reselect
your proxies on the first run after upgrading. ClashRS saves those selections
in `clash-rs-cache.db` and leaves the old file available to Mihomo.

## Safe paths

The CLI checks configuration-supplied paths by default, including GeoData,
provider files and caches, certificates, dashboard files, and explicit profile
paths sent to the reload API. Relative paths resolve from `-d` (the current
directory when omitted). Safe paths apply in both normal and compatibility
modes. You can explicitly select a startup profile outside this
directory with `-f`. Reloading that same profile with an empty API request
keeps the startup selection.

Set `SAFE_PATHS` in the core process environment to allow additional absolute
directories. Separate entries with `;` on Windows or `:` on Unix. For example,
on Linux, `SAFE_PATHS=/srv/providers:/srv/geodata` allows configuration files
to reference assets under either directory. An explicitly listed directory can
be a symbolic link or Windows junction. ClashRS resolves it at startup. When
listed link roots overlap, the most specific match applies. ClashRS checks
each path below that root and rejects further symlinks or Windows reparse points.

Set `SKIP_SAFE_PATH_CHECK=true` to allow paths outside the configured roots.
The values `1`, `t`, `T`, `true`, `TRUE`, and `True` enable this switch.
The core reads both environment variables at startup.
