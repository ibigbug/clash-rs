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
regardless of case. For a standalone core, turn it off by restarting with the
variable unset and omitting `--compatibility`.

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
modes. A standalone caller can explicitly select a startup profile outside this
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

## Clash Verge Service

A core installed under `clash-verge-service/cores` automatically enables
Mihomo compatibility and service-managed startup. Verge supplies its prepared
runtime directory with `-d`, its profile with `-f`, and the controller endpoint
with `-ext-ctl-pipe` or `-ext-ctl-unix`. On Windows the service supplies the
named pipe security descriptor through `LISTEN_NAMEDPIPE_SDDL`. The service
owns process restarts. Other launchers can opt into the same behavior with
`--service-mode`.

To validate a prepared profile without opening the controller, run:

```sh
clash-rs -d ./runtime -f config.yaml -t
```
