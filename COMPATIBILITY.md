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

## Saved proxy selections

With `profile.store-selected` enabled, ClashRS reads and writes selections in
`clash-rs-cache.db` in compatibility mode. Normal mode uses `cache.db` in the
same directory. A profile reload keeps the cache file chosen at startup.

If you previously ran ClashRS in compatibility mode with `cache.db`, reselect
your proxies on the first run after upgrading. ClashRS saves those selections
in `clash-rs-cache.db` and leaves the old file available to Mihomo.
