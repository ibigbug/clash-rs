<p align="center">
  <a href="https://github.com/oxi-proxy/clash-rs">
    <img width="200" src="https://github.com/oxi-proxy/clash-rs/assets/543405/76122ef1-eac8-478a-8ba4-ca5e54f8e272" alt="ClashRS">
  </a>
</p>

<h1 align="center">ClashRS</h1>

<div align="center">

使用 Rust 编写的高性能、基于规则的网络代理核心。

[![CI](https://github.com/oxi-proxy/clash-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/oxi-proxy/clash-rs/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/oxi-proxy/clash-rs/graph/badge.svg)](https://codecov.io/gh/oxi-proxy/clash-rs)

[English](README.md) | 简体中文

</div>

## 📚 文档

完整的用户文档——包括核心特性、平台支持、安装方式、命令行参数、协议支持及配置参考——均托管在 **[docs.oxi-proxy.dev/clash](https://docs.oxi-proxy.dev/clash/zh/)**：

- [用户文档首页](https://docs.oxi-proxy.dev/clash/zh/) — 项目概览、核心特性与平台支持
- [快速开始](https://docs.oxi-proxy.dev/clash/zh/quick-start/) — 预编译二进制、Docker、从源码编译、Cargo 特性组合与最小配置
- [命令行与环境变量](https://docs.oxi-proxy.dev/clash/zh/quick-start/cli/) — 命令行参数、运行时环境变量与 systemd 服务配置
- [图形客户端与 Web 面板](https://docs.oxi-proxy.dev/clash/zh/quick-start/gui/) — 桌面/移动端客户端及内置或外置面板
- [配置参考](https://docs.oxi-proxy.dev/clash/zh/config/) — [入站代理](https://docs.oxi-proxy.dev/clash/zh/config/inbounds/)、[出站代理](https://docs.oxi-proxy.dev/clash/zh/config/outbounds/)、[DNS](https://docs.oxi-proxy.dev/clash/zh/config/dns/)、[TUN](https://docs.oxi-proxy.dev/clash/zh/config/tun/)、[代理组](https://docs.oxi-proxy.dev/clash/zh/config/proxy-groups/)、[路由规则](https://docs.oxi-proxy.dev/clash/zh/config/rules/)与[提供者](https://docs.oxi-proxy.dev/clash/zh/config/providers/)
- [Mihomo 兼容与安全路径](https://docs.oxi-proxy.dev/clash/zh/guides/compatibility/) — 迁移对照与路径隔离规则
- [REST API 与外部控制](https://docs.oxi-proxy.dev/clash/zh/guides/api/) — HTTP/WebSocket 控制接口
- [开发指南](https://docs.oxi-proxy.dev/clash/zh/development/) — Workspace 结构、并发规范、优雅关闭与错误处理

## 🤖 MCP 与 AI 助手

ClashRS 在外部控制器的 `/mcp` 提供 [Model Context Protocol](https://modelcontextprotocol.io/) 端点，让 AI 智能体解释路由、查看失败连接、推荐规则和切换节点。只要设置了 `external-controller` 就会开启，如需关闭：

```yaml
mcp:
  enable: false
```

- **AI 智能体**：`claude mcp add --transport http clash-rs http://127.0.0.1:9090/mcp`。智能体只能从本机通过 OAuth 登录，每个都需要你在浏览器中批准，并选择读取、写入或管理权限。
- **面板**：**AI 助手**页面可接入 Claude 或任意 OpenAI 兼容模型（OpenAI、DeepSeek、OpenRouter、Ollama 等），执行修改前会征求确认。已授权的智能体在「设置 → MCP」中管理。

## 📦 下载与客户端

- **预编译二进制**：[GitHub Releases](https://github.com/oxi-proxy/clash-rs/releases)
- **容器镜像**：[ghcr.io/oxi-proxy/clash-rs](https://github.com/oxi-proxy/clash-rs/pkgs/container/clash-rs)
  - 发布的 `amd64` 与 `arm64` 镜像基于 distroless Debian 13 运行 glibc 构建版本。请将配置文件挂载到 `/root/.config/clash/`。如需在容器内检查 YAML，可通过 `--entrypoint /usr/bin/yq` 直接调用内置的 `yq`。
- **Android**：[clash-android](https://github.com/rust-proxy/clash-android)
- **iOS / iPadOS**：[ChocLite](https://apps.apple.com/app/id6467517938)（基于 ClashRS 构建的官方 iOS 客户端；测试版见 [TestFlight](https://testflight.apple.com/join/cLy4Ub5C)）

  [![在 App Store 下载 ChocLite](https://developer.apple.com/app-store/marketing/guidelines/images/badge-example-preferred_2x.png)](https://apps.apple.com/app/id6467517938)

  桌面端客户端与 Web 面板请参阅[图形客户端与 Web 面板](https://docs.oxi-proxy.dev/clash/zh/quick-start/gui/)。

## 🍎 FFI（Apple 平台）

为 iOS 与 macOS 构建 XCFramework：

```shell
git clone https://github.com/oxi-proxy/clash-rs.git
cd clash-rs
chmod +x scripts/build_apple.sh
./scripts/build_apple.sh
```

执行后将在 `build` 目录下生成 `build/clashrs.xcframework`。

## 💰 赞助商

- [Fast Access Cloud](https://fast-access.cloud/)

## 🤝 参与贡献与社区

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [Roadmap（路线图）](https://github.com/oxi-proxy/clash-rs/issues/59)
- [Telegram 用户群](https://t.me/thisisnotclash)

提交改动前，请使用 [pre-commit](https://pre-commit.com/) 安装 Git 钩子：

```shell
pipx install pre-commit
pre-commit install
```

## ❤️ 灵感来源

- [Dreamacro/clash](https://github.com/Dreamacro/clash)
- [eycorsican/leaf](https://github.com/eycorsican/leaf)

[使用 QEMU 测试 TUN 生命周期和 TCP/UDP 回显](.github/docs/qemu/README.md)
