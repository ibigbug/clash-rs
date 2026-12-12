<p align="center">
  <a href="https://github.com/oxi-proxy/clash-rs">
    <img width="200" src="https://github.com/oxi-proxy/clash-rs/assets/543405/76122ef1-eac8-478a-8ba4-ca5e54f8e272" alt="ClashRS">
  </a>
</p>

<h1 align="center">ClashRS</h1>

<div align="center">

A high-performance, rule-based network proxy core written in Rust.

[![CI](https://github.com/oxi-proxy/clash-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/oxi-proxy/clash-rs/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/oxi-proxy/clash-rs/graph/badge.svg)](https://codecov.io/gh/oxi-proxy/clash-rs)

English | [简体中文](README.zh_CN.md)

</div>

## 📚 Documentation

Full user documentation — including features, supported platforms, installation, CLI flags, protocol support, and configuration reference — is hosted at **[docs.oxi-proxy.dev/clash](https://docs.oxi-proxy.dev/clash/)**:

- [User Manual](https://docs.oxi-proxy.dev/clash/en/) — Overview, key features, and supported platforms
- [Quick Start](https://docs.oxi-proxy.dev/clash/en/quick-start/) — Prebuilt binaries, Docker, building from source, Cargo features, and minimal config
- [CLI & Environment](https://docs.oxi-proxy.dev/clash/en/quick-start/cli/) — Command-line flags, runtime environment variables, and systemd service setup
- [GUI Clients & Web Dashboard](https://docs.oxi-proxy.dev/clash/en/quick-start/gui/) — Desktop/mobile clients and built-in or external dashboards
- [Configuration Reference](https://docs.oxi-proxy.dev/clash/en/config/) — [Inbounds](https://docs.oxi-proxy.dev/clash/en/config/inbounds/), [Outbounds](https://docs.oxi-proxy.dev/clash/en/config/outbounds/), [DNS](https://docs.oxi-proxy.dev/clash/en/config/dns/), [TUN](https://docs.oxi-proxy.dev/clash/en/config/tun/), [Proxy Groups](https://docs.oxi-proxy.dev/clash/en/config/proxy-groups/), [Rules](https://docs.oxi-proxy.dev/clash/en/config/rules/), and [Providers](https://docs.oxi-proxy.dev/clash/en/config/providers/)
- [Mihomo Compatibility & Safe Paths](https://docs.oxi-proxy.dev/clash/en/guides/compatibility/) — Migration guide and path confinement rules
- [REST API & Controller](https://docs.oxi-proxy.dev/clash/en/guides/api/) — HTTP/WebSocket controller API
- [Developer Guide](https://docs.oxi-proxy.dev/clash/en/development/) — Workspace layout, concurrency, graceful shutdown, and error handling

## 🤖 MCP & AI Assistant

ClashRS serves a [Model Context Protocol](https://modelcontextprotocol.io/) endpoint at `/mcp` on the external controller, so AI agents can explain routes, inspect failed connections, suggest rules and switch nodes. It is on whenever `external-controller` is set; turn it off with:

```yaml
mcp:
  enable: false
```

- **AI agents**: `claude mcp add --transport http clash-rs http://127.0.0.1:9090/mcp`. Agents sign in with OAuth from this machine; you approve each one and choose read, write or admin access in the browser.
- **Dashboard**: the **AI Assistant** page chats with Claude or any OpenAI-compatible model (OpenAI, DeepSeek, OpenRouter, Ollama, ...) and asks before any change. Authorized agents are listed under Settings → MCP.

## 📦 Downloads & Clients

- **Prebuilt Binaries**: [GitHub Releases](https://github.com/oxi-proxy/clash-rs/releases)
- **Container Images**: [ghcr.io/oxi-proxy/clash-rs](https://github.com/oxi-proxy/clash-rs/pkgs/container/clash-rs)
  - Published `amd64` and `arm64` images run the glibc build on distroless Debian 13. Mount your configuration at `/root/.config/clash/`. To inspect YAML, run the bundled `yq` directly with `--entrypoint /usr/bin/yq`.
- **Android**: [clash-android](https://github.com/rust-proxy/clash-android)
- **iOS / iPadOS**: [ChocLite](https://apps.apple.com/app/id6467517938) (official iOS client built on ClashRS; beta builds on [TestFlight](https://testflight.apple.com/join/cLy4Ub5C))

  [![Download ChocLite on the App Store](https://developer.apple.com/app-store/marketing/guidelines/images/badge-example-preferred_2x.png)](https://apps.apple.com/app/id6467517938)

  For desktop clients and Web dashboards, see [GUI Clients & Web Dashboard](https://docs.oxi-proxy.dev/clash/en/quick-start/gui/).

## 🍎 FFI (Apple Platforms)

To build an XCFramework for iOS and macOS:

```shell
git clone https://github.com/oxi-proxy/clash-rs.git
cd clash-rs
chmod +x scripts/build_apple.sh
./scripts/build_apple.sh
```

This generates `build/clashrs.xcframework`.

## 💰 Sponsors

- [Fast Access Cloud](https://fast-access.cloud/)

## 🤝 Contributing & Community

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [Roadmap](https://github.com/oxi-proxy/clash-rs/issues/59)
- [Telegram User Group](https://t.me/thisisnotclash)

Install Git hooks with [pre-commit](https://pre-commit.com/) before submitting changes:

```shell
pipx install pre-commit
pre-commit install
```

## ❤️ Inspired By

- [Dreamacro/clash](https://github.com/Dreamacro/clash)
- [eycorsican/leaf](https://github.com/eycorsican/leaf)

[QEMU guest tests for the TUN lifecycle and TCP/UDP echo](.github/docs/qemu/README.md)
