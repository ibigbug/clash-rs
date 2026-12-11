# TUN 模块“主系统 + Hook + 插件化”架构设计评估

本文评估将 TUN 模块拆分为 **主系统（Core）+ 钩子（Hook）+ 插件系统（Plugin）** 的设计方案（例如将 `dns_hijack` 等能力抽象为独立插件向主系统注册），从**编程原则与架构模式**、**业界成熟实践**、**结合现状的利弊权衡**以及**推荐的演进设计**四个维度展开。

---

## 1. 对应的编程原则与架构模式

这一构想并非拍脑袋的抽象，而是软件工程中多个经典架构模式与设计原则的综合落地：

| 类别 | 名称 | 在 TUN 模块中的体现 |
| --- | --- | --- |
| **架构模式** | **微内核架构（Microkernel / Plugin Architecture）** | TUN 主系统作为极简内核，只负责设备生命周期、协议栈桥接与基础调度；`dns_hijack`、平台路由/过滤策略等易变能力作为插件挂载。 |
| **系统哲学** | **机制与策略分离（Separation of Mechanism and Policy）** | Unix/OS 内核的经典哲学：主系统提供**机制**（Hook 点、转发管线、生命周期管理），插件提供**策略**（何时拦截、丢弃、改写或放行）。 |
| **设计原则** | **开闭原则（OCP）** | 对扩展开放、对修改关闭。新增拦截或改写能力时，无需持续修改核心转发循环中的 `if/else` 分支。 |
| **设计原则** | **控制反转（IoC）与依赖倒置（DIP）** | 主系统定义稳定的 Hook Trait 契约，具体插件实现契约并注册到主系统，由主系统在适当时机反向回调。 |
| **设计原则** | **单一职责原则（SRP）与关注点分离（SoC）** | 隔离“数据帧进出 TUN 与协议栈”和“业务协议处理（如拦截 53 端口 DNS 请求）”两类完全不同的变化轴。 |
| **设计模式** | **责任链 / 拦截器模式（Chain of Responsibility / Interceptor）** | 多个插件按阶段或优先级串联在 Hook 点上，依次做出 `Pass` / `Handled` / `Drop` 决策。 |

---

## 2. 业界成熟先例

在网络数据平面、代理内核与基础设施软件中，“固定挂载点 + 插件/拦截器链”是非常成熟的主流范式：

- **Linux Netfilter（iptables / nftables 底座）**
  最教科书级别的网络层 Hook 系统。内核在数据包路径上暴露 5 个固定挂载点（`PREROUTING`、`INPUT`、`FORWARD`、`OUTPUT`、`POSTROUTING`），防火墙、NAT、连接跟踪（conntrack）、透明代理（TPROXY）均以带优先级的回调注册其中，并通过返回值 `NF_ACCEPT`（放行）、`NF_DROP`（丢弃）、`NF_STOLEN`（接管消费，类似 DNS Hijack）控制流向。
- **CoreDNS / Caddy**
  几乎整个系统由插件链（Middleware Chain）构成。CoreDNS 的缓存、转发、重写、hosts 解析、日志等全部是实现同一接口的 Plugin，按配置顺序串联处理。
- **Nginx / Envoy Proxy**
  Nginx 将请求处理划分为 11 个固定 Phase，所有模块向指定 Phase 注册 Handler；Envoy 则通过 Listener / Network / HTTP 多层 Filter Chain 组织协议解析与流量治理能力。
- **Rust `tower` / Java `Netty`**
  分别以 `Service + Layer` 和 `ChannelPipeline` 抽象可组合的网络处理管线。
- **sing-box（代理内核领域）**
  将过去散落在 TUN 与各类 inbound 中的 `hijack-dns`、`sniff`、`resolve`、`reject` 统一抽离为规则动作（Rule Actions）与管线机制，避免各入口重复硬编码。
- **eBPF / XDP / TC & VPP (FD.io)**
  分别以内核固定 Hook 点返回 `XDP_PASS` / `XDP_DROP` / `XDP_TX` 或有向图节点（Graph Node）的方式实现高吞吐可插拔包处理。

---

## 3. 这种设计优秀吗？（结合当前 TUN 实现的利弊分析）

> [!IMPORTANT]
> **核心结论**：架构思想本身非常优秀，但是否真的“好用且高效”，取决于 **Hook 所处的层次（L3 vs L4 vs 控制面）** 以及**是否克制，避免过度设计（YAGNI）**。

### 3.1 当前代码现状参考

以当前 [clash-lib 的 TUN 模块](../../../clash-lib/src/proxy/tun/runner.rs) 为例，现有实现实际已经隐含了三类不同频率和职责的扩展点：

1. **控制面 / 生命周期点**（[runner.rs](../../../clash-lib/src/proxy/tun/runner.rs#L154-L206)）：设备打开与关闭时的 `ReceivingTun` 注册、`routes` 清理、Windows 适配器移除等待、`NetworkWatcher` 网络切换触发的协议栈重建，以及未来可能接入的平台级策略（如 Windows WFP `strict_route` 等）。
2. **L3 原始包热路径**（[runner.rs](../../../clash-lib/src/proxy/tun/runner.rs#L369-L455)）：`stack_to_tun` 与 `tun_to_stack`，包含 `BATCH = 128` 批处理与 offload 合并优化。
3. **L4 连接与数据报分发点**：
   - TCP：[accept_tcp](../../../clash-lib/src/proxy/tun/runner.rs#L458-L507) 中硬编码 `dns_hijack.matches(...)` 分流到 [dns.rs](../../../clash-lib/src/proxy/tun/dns.rs)，其余交给 [stream.rs](../../../clash-lib/src/proxy/tun/stream.rs)。
   - UDP：[handle_inbound_datagram](../../../clash-lib/src/proxy/tun/datagram.rs#L62-L101) 中硬编码 multicast 丢弃与 `dns_hijack.matches(...)` 分流，其余进入 `Dispatcher`。

### 3.2 核心优势

1. **彻底解耦跨层依赖**：主系统不再需要直接持有 `ThreadSafeDNSResolver`、`TunDnsHijack` 等上层业务对象；未来若将 TUN 抽离为独立 crate 复用到其他项目，核心层几乎零业务污染。
2. **隔离平台差异**：如不同 OS 的路由配置与清理、Windows Wintun 回收等待或 WFP 策略，均可封装为按平台条件注册的生命周期插件，减少主循环中的 `#[cfg(...)]` 分支。
3. **提升单元测试友好度**：每个插件（如 `DnsHijackPlugin`、`MulticastDropPlugin`）可脱离真实 TUN 设备与管理员权限独立测试。
4. **控制未来复杂度膨胀**：当后续需要接入 ICMP 代理、DoT/DoQ 劫持、抓包导出（pcap）、自定义流量过滤或镜像时，不会把主循环拖成大泥球。

### 3.3 潜在陷阱与代价（尤其在 Rust 高吞吐场景下）

> [!WARNING]
> **切忌把所有 Hook 一视同仁地做成异步动态分发。** L3 原始包路径与 L4/控制面的性能特征相差数个数量级。

1. **热路径性能退化风险（L3 路径）**
   - `tun_to_stack` / `stack_to_tun` 处于每秒数十万包（PPS）的极热路径。
   - 若在此处引入 `Vec<Box<dyn AsyncPacketHook>>`，每包都会带来虚表分发和 `Box::pin(Future)` 堆分配，并可能破坏现有的 `ready_chunks` 批量 flush 与 GSO/GRO offload 收益。
2. **Rust 所有权语义冲突（消费 vs 借用 vs 改写）**
   - 不同插件对数据的操作方式完全不同：`dns_hijack` 会**拿走（move）** `TcpStream` 自行应答；日志/指标插件只需**只读借用（`&`）**；目标地址改写/Sniff 插件需要**可变借用（`&mut`）**。
   - 若强行统一成一个宽泛的 Hook 签名，借用检查与生命周期设计会非常别扭。
3. **执行顺序隐式耦合（“插件地狱”）**
   - 插件增多后，顺序直接影响正确性（例如：`FakeIP 还原`、`Multicast 过滤`、`DNS Hijack`、`Sniff`、`流量统计` 谁先谁后）。如果没有显式的阶段划分，排查问题时很难一眼看清一个包究竟经过了哪些逻辑。
4. **过度设计（YAGNI 风险）**
   - 如果项目长期只有 2~3 个内部固定功能，且不存在外部第三方动态加载（如 `.so` / WASM）的诉求，设计复杂的动态注册表、`TypeMap` 上下文容器和事件总线会显著增加阅读和调试成本。
5. **归属层次重叠（TUN 专属 vs 全局 Inbound 管线）**
   - OS 路由、平台防火墙策略、L3 过滤天然属于 TUN；但 `dns_hijack`、协议嗅探（Sniff）在 TPROXY、REDIRECT、SOCKS5 等其他 inbound 中同样可能用到。现有代码已将公共 DNS 劫持逻辑抽至 [dns_hijack.rs](../../../clash-lib/src/proxy/dns_hijack.rs) 供 TUN 与 TPROXY 共享，后续设计应延续这一边界，防止在 TUN 内部重复造轮子。
6. **术语边界（避免与 Outbound WASM Plugin 混淆）**
   - 仓库正在推进 WebAssembly 出站协议插件（`feat(proxy): outbound protocol plugins`）。为避免概念歧义，TUN 内部重构建议统一使用 **Hook / Interceptor** 命名，而非泛化的 `Plugin`。

---

## 4. 推荐的分层演进设计

如果决定演进，建议采用 **“固定阶段（Phase）+ 强类型小 Trait + 静态装配优先”** 的务实微内核方案（参考 Nginx / Netfilter 的固定 Hook 点思路，而非无限自由的动态事件总线）。

### 4.1 架构流向示意图

```mermaid
flowchart LR
    subgraph Control["控制面 Lifecycle Hooks (低频)"]
        L1["on_device_open"]
        L2["on_stack_rebuild"]
        L3["on_stop"]
        P_Route["Routes / ReceivingTun / Platform Policy 插件"]
        P_Route -.注册.-> L1
        P_Route -.注册.-> L3
    end

    subgraph DataPlane["数据面管道"]
        TUN["TUN Device"] -->|"L3 原始包 (同步/可选零开销 Hook)"| Stack["Userspace Netstack"]
        Stack -->|"TCP Accept"| TcpHook["L4 TCP Interceptor Chain"]
        Stack -->|"UDP Datagram"| UdpHook["L4 UDP Interceptor Chain"]

        TcpHook -->|"Handled (DNS 53)"| DnsTcp["DnsHijackPlugin"]
        TcpHook -->|"Pass"| Disp["Default Dispatcher"]

        UdpHook -->|"Drop"| Drop["MulticastDropPlugin"]
        UdpHook -->|"Handled (DNS 53)"| DnsUdp["DnsHijackPlugin"]
        UdpHook -->|"Pass"| Disp
    end
```

### 4.2 三类互不干扰的 Hook 契约

1. **Lifecycle Hook（控制面，低频异步）**
   - 触发点：`on_device_open`、`on_network_rebound`、`on_stop`。
   - 返回 RAII Guard 或提供对称清理方法，用来管理 `routes`、`ReceivingTun` 以及平台级策略（如 Windows WFP 规则）。
2. **L4 Inbound Interceptor（连接与数据报层，核心插件区）**
   - 用显式返回值表达所有权转移与控制流（仿照 Netfilter 语义）：
     ```rust
     pub enum Verdict<T> {
         /// 未消费，交还所有权继续流向后续插件或默认 Dispatcher
         Pass(T),
         /// 已被当前插件接管/消费（如 DNS Hijack）
         Handled,
         /// 明确丢弃（如 Multicast 过滤、黑名单）
         Drop,
     }
     ```
   - 分别定义清晰的 `TcpInterceptor` 与 `UdpInterceptor` Trait，而非大一统的万能 `Plugin` 接口。
3. **L3 Packet Hook（极热路径，按需预留）**
   - **目前若无明确 L3 扩展需求，建议暂不引入**，避免为不存在的需求支付性能与复杂度成本。
   - 未来确有需求（如 ICMP 处理、pcap 抓包、L3 过滤）时，约束为**同步函数、零分配、批处理友好**，并在空注册列表时通过 fast-path 零开销跳过。

### 4.3 落地原则检查清单

- **开箱即用**：通过 `TunBuilder` 提供默认组合，`TunRunner::new` 对外保持零破坏性变更，普通调用方零心智负担。
- **阶段优于自由排序**：先用明确的 Phase 区分职责（`Filter -> Hijack -> Mutate -> Dispatch`），同 Phase 内按注册顺序执行，避免隐式优先级冲突。
- **组件可复用**：继续复用 [clash-lib/src/proxy/dns_hijack.rs](../../../clash-lib/src/proxy/dns_hijack.rs) 的核心解析与并发控制逻辑，TUN 拦截器仅做协议栈适配层。

---

## 5. 详细实现设计

本节结合当前 [clash-lib/src/proxy/tun](../../../clash-lib/src/proxy/tun/mod.rs) 的真实类型、并发模型与状态机，给出可直接落地的模块划分、Trait 签名、状态流转与不变量约束。

### 5.1 目标模块布局

```text
clash-lib/src/proxy/tun/
├── mod.rs                  # 模块导出（对外仍只暴露 TunRunner / TunReload / validate_device_id）
├── runner.rs               # TunRunner、TunBuilder、TunState 状态机、L3 转发循环与代际调度
├── device.rs               # TUN 设备打开/关闭/fd 复用/Wintun 移除等待
├── network_watch.rs        # 网络变化监听与 rebound 触发
├── stream.rs               # 默认 TCP Dispatcher 适配
├── datagram.rs             # UDP 双向循环与 UdpReplySink 适配（移除硬编码的 multicast/DNS 分支）
├── dns.rs                  # TUN TCP DNS 帧读写（serve_tcp）
├── routes/                 # 各平台路由与策略路由实现
├── hooks/                  # [新增] Hook / Interceptor 契约与执行链
│   ├── mod.rs              # Verdict<T>、InterceptPhase、Pipeline 组合器
│   ├── tcp.rs              # TcpInterceptor、TcpInterceptContext、TcpInterceptorFactory
│   ├── udp.rs              # UdpInterceptor、UdpInterceptContext、UdpReplySink、TunUdpPacket
│   └── lifecycle.rs        # [Phase 2] TunLifecycleHook、ForwardingGuard、CleanupAction
└── interceptors/           # [新增] 内置 L4 拦截器实现（脱离真实 TUN 可独立单测）
    ├── mod.rs              # 默认拦截器装配辅助
    ├── multicast.rs        # MulticastDropInterceptor（UDP Filter）
    └── dns_hijack.rs       # DnsHijackTcpInterceptor / DnsHijackUdpInterceptor（TCP/UDP Hijack）
```

> [!NOTE]
> Phase 1 仅需引入 `hooks/{mod,tcp,udp}.rs` 与 `interceptors/`，不改动 `routes/`、`device.rs` 与 `TunState`，可与正在进行的 Windows `strict_route`（#1732）和 Linux `rtnetlink`（#1746）重构完全解耦。

### 5.2 核心返回值与静态阶段链

使用显式阶段枚举配合固定分桶，避免运行时排序与难以追踪的依赖顺序：

```rust
/// 拦截器对单个连接或数据报的处置结果。
pub(crate) enum Verdict<T> {
    /// 未消费，交还所有权继续流向后续拦截器或默认 Dispatcher。
    Pass(T),
    /// 已被当前拦截器接管/消费（如 DNS Hijack）。
    Handled,
    /// 明确丢弃（如 Multicast 过滤）。
    Drop,
}

/// 固定执行阶段：按声明顺序依次执行，同阶段内按注册顺序执行。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum InterceptPhase {
    /// 前置丢弃/过滤（如 Multicast、黑名单），尽早短路。
    Filter,
    /// 接管消费（如 DNS Hijack）。
    Hijack,
    /// 放行前的元数据改写或包装（预留，如未来 Sniff / 目标地址改写）。
    Mutate,
}
```

链式执行器按 `Filter -> Hijack -> Mutate` 依次驱动，一旦任一拦截器返回 `Handled` 或 `Drop` 立即短路退出：

```rust
pub(crate) struct InterceptorChain<I: ?Sized> {
    filter: Vec<Box<I>>,
    hijack: Vec<Box<I>>,
    mutate: Vec<Box<I>>,
}

impl<I: ?Sized> InterceptorChain<I> {
    pub(crate) fn is_empty(&self) -> bool {
        self.filter.is_empty() && self.hijack.is_empty() && self.mutate.is_empty()
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Box<I>> {
        self.filter
            .iter_mut()
            .chain(self.hijack.iter_mut())
            .chain(self.mutate.iter_mut())
    }
}
```

### 5.3 L4 Interceptor 契约（Phase 1 核心）

#### 关键设计决策

1. **为什么 `on_stream` 与 `on_datagram` 必须设计为同步方法（非 `async fn`）？**
   - **UDP 热路径**：[datagram.rs](../../../clash-lib/src/proxy/tun/datagram.rs#L62-L101) 的 `from_tun` 循环承担所有入站 UDP 包读取。若拦截器内部 `await` 上游 DNS 查询，会直接堵死整条 UDP 管线——这正是现有 [DnsHijacker::spawn](../../../clash-lib/src/proxy/dns_hijack.rs#L54-L99) 将解析放到后台 `JoinSet` 的原因。
   - **TCP 接受循环**：[accept_tcp](../../../clash-lib/src/proxy/tun/runner.rs#L458-L507) 是串行 accept 循环。若拦截器在循环内做异步 I/O（例如读取首包嗅探），一个慢客户端就会对所有新 TCP 连接造成队头阻塞（HoL）。需要异步读写流的能力，应要么像 DNS Hijack 一样直接 `Handled` 并派生到自己的 `JoinSet`，要么在 `Mutate` 阶段将流包装后再交给单连接异步任务。
   - 同步签名既消除了热路径上的 `Box::pin(Future)` 堆分配，也在类型层面强制拦截器保持非阻塞。
2. **为什么采用“每代（per-generation）工厂实例化”而非全局 `Arc<dyn Interceptor>`？**
   - 当 `NetworkWatcher` 触发 `network.rebound()` 时，[run](../../../clash-lib/src/proxy/tun/runner.rs#L288-L332) 会重建 `watfaq_netstack::NetStack`，销毁旧一代的 `accept_tcp` 与 `handle_inbound_datagram`。
   - 若每个拦截器实例与当前协议栈**代际（generation）同生共死**，其内部持有的后台任务集合（`JoinSet<()>`）在任务被 drop 时会自动 abort 所有在途任务并释放 `ThreadSafeDNSResolver` 引用。
   - 这可以无缝保留现有单元测试 [dropping_udp_handler_releases_dns_worker_with_netstack_still_open](../../../clash-lib/src/proxy/tun/datagram.rs#L118-L140) 的强约束，且无需在 `accept_tcp` 中为 `dns_sessions: FuturesUnordered` 维护特例分支。

#### TCP Interceptor 签名

```rust
pub(crate) struct TcpInterceptContext<'a> {
    pub generation: &'a CancellationToken,
    pub default_interface: Option<&'a OutboundInterface>,
    pub so_mark: Option<SocketMark>,
}

pub(crate) trait TcpInterceptor: Send {
    fn name(&self) -> &'static str;
    fn phase(&self) -> InterceptPhase;

    /// 同步判定连接归属。
    /// 若返回 `Handled`，拦截器自行接管 `stream` 并在内部派生异步任务；
    /// 拦截器被 drop 时应保证其在途任务被取消（如使用 `JoinSet` 或监听 `ctx.generation`）。
    fn on_stream(
        &mut self,
        stream: watfaq_netstack::TcpStream,
        ctx: &TcpInterceptContext<'_>,
    ) -> Verdict<watfaq_netstack::TcpStream>;
}

pub(crate) trait TcpInterceptorFactory: Send + Sync {
    fn create(&self) -> Box<dyn TcpInterceptor>;
}
```

#### UDP Interceptor 与可测试回复抽象

为了让 UDP 拦截器不直接强绑定 `watfaq_netstack::UdpSocketWriter`（方便单元测试用内存 channel 替换），抽象薄层 `UdpReplySink` 与 `TunUdpPacket`：

```rust
/// 从 TUN NetStack 收到的一条入站 UDP 数据报。
pub(crate) struct TunUdpPacket {
    pub data: Vec<u8>,
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
}

/// 供拦截器（如 DNS Hijack）向 TUN 侧回写 UDP 响应的轻量通道。
#[async_trait::async_trait]
pub(crate) trait UdpReplySink: Send + Sync {
    async fn send_reply(
        &self,
        payload: Vec<u8>,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> std::io::Result<()>;
}

pub(crate) struct UdpInterceptContext {
    pub reply_sink: Arc<dyn UdpReplySink>,
    pub default_interface: Option<OutboundInterface>,
    pub so_mark: Option<SocketMark>,
}

pub(crate) trait UdpInterceptor: Send {
    fn name(&self) -> &'static str;
    fn phase(&self) -> InterceptPhase;

    fn on_datagram(
        &mut self,
        pkt: TunUdpPacket,
        ctx: &UdpInterceptContext,
    ) -> Verdict<TunUdpPacket>;
}

pub(crate) trait UdpInterceptorFactory: Send + Sync {
    fn create(&self) -> Box<dyn UdpInterceptor>;
}
```

> [!TIP]
> 在实际实现 `TunUdpPacket` 时，为避免非劫持 UDP 包多一次拷贝，可以先持有 `watfaq_netstack::UdpPacket`（或 `bytes::Bytes` / `Vec<u8>`），仅在需要交给 `DnsHijacker::spawn` 或构造 `proxy::datagram::UdpPacket` 时做转换；或者在 `datagram.rs` 中将 `watfaq_netstack::UdpPacket` 作为泛型负载，单元测试用轻量 `MockUdpPacket` 即可，做到热路径零额外分配。

#### 现有功能迁移对照

| 现有硬编码位置 | 目标拦截器 | Phase | 内部状态与生命周期行为 |
| --- | --- | --- | --- |
| [datagram.rs:70-72](../../../clash-lib/src/proxy/tun/datagram.rs#L70-L72) `remote_addr.ip().is_multicast()` | `MulticastDropInterceptor` | `Filter` | 无状态；命中 IPv4/IPv6 multicast 返回 `Verdict::Drop`，其余 `Pass`。 |
| [datagram.rs:74-86](../../../clash-lib/src/proxy/tun/datagram.rs#L74-L86) `dns_hijack.matches(..., Udp)` | `DnsHijackUdpInterceptor` | `Hijack` | 持有 `TunDnsHijack` + `crate::proxy::dns_hijack::DnsHijacker`（内含 `JoinSet<()>` 与 `MAX_IN_FLIGHT = 256`）。`on_datagram` 命中后调用 `dns.spawn(...)` 并通过 `ctx.reply_sink` 回写响应，返回 `Verdict::Handled`。 |
| [runner.rs:481-490](../../../clash-lib/src/proxy/tun/runner.rs#L481-L490) `dns_hijack.matches(..., Tcp)` | `DnsHijackTcpInterceptor` | `Hijack` | 持有 `TunDnsHijack` + `ThreadSafeDNSResolver` + `JoinSet<()>`（上限 `MAX_TCP_SESSIONS = 256`，每次接入前 `while self.tasks.try_join_next().is_some() {}` 回收已结束会话）。命中后派生 `super::dns::serve_tcp(stream, &resolver)` 并返回 `Verdict::Handled`。 |

迁移完成后，[accept_tcp](../../../clash-lib/src/proxy/tun/runner.rs#L458-L507) 主循环不再依赖 `ThreadSafeDNSResolver`、`TunDnsHijack` 和 `FuturesUnordered`，收敛为纯粹的 `listener.next() -> chain.run(...) -> tokio::spawn(handle_inbound_stream)`；[handle_inbound_datagram](../../../clash-lib/src/proxy/tun/datagram.rs#L17-L110) 也不再感知 DNS 细节。

### 5.4 控制面 Lifecycle Hook 契约（Phase 2 核心）

结合现有 [runner.rs](../../../clash-lib/src/proxy/tun/runner.rs#L51-L211) 与 Windows `strict_route`（PR #1732）的实践，TUN 控制面资源存在**两类截然不同的释放时机**与**严格的 Cancel-Safety 要求**，不能简化为单一的 `on_start / on_stop` 回调：

1. **Forwarding-scoped 资源（转发期护栏）**
   - 代表：Windows WFP `strict_route::Policy`（动态 WFP 会话）。
   - 约束：设备打开后安装，所有权交给转发任务；一旦转发任务退出（无论是正常 stop 还是 I/O 异常退出），**必须立刻释放**，避免在转发已停止时继续阻断宿主机流量。
2. **Device / Route-scoped 资源（设备与路由清理）**
   - 代表：`routes::maybe_routes_clean_up`、Windows Wintun `wait_until_removed` / `PENDING_REMOVALS`、`ReceivingTun` 注销。
   - 约束：必须等待转发任务 join 完成且设备关闭后，在 `tokio::task::spawn_blocking` 中按**逆序（LIFO）**执行，其中 `ReceivingTun` 必须最后 drop（确保路由消失前不会将出站流量误判回 TUN）。
3. **Cancel-Safety（可中断重启/停止）**
   - `TunRunner::start()` 与 `TunRunner::stop()` 的 Future 可能在中途被调用方取消（已有回归测试 [interrupted_tun_stop_is_completed_before_reopening](../../../clash-lib/src/proxy/tun/runner.rs#L578-L608)）。
   - 因此，安装与清理任务必须作为 `'static` 的 `JoinHandle` 托管在 `TunState` 内部，而不是挂在调用方的局部栈帧上。

#### 状态机演进

```mermaid
stateDiagram-v2
    [*] --> Disabled: !cfg.enable
    [*] --> Stopped: cfg.enable
    Stopped --> SettingUp: start()：open_device + spawn lifecycle setup
    SettingUp --> Forwarding: 所有 Hook 安装成功
    SettingUp --> CleaningUp: 安装失败 / 中途 stop()：回滚已安装 Guards
    Forwarding --> Stopping: stop() / 任务异常退出：cancel + await task
    Stopping --> CleaningUp: ForwardingGuard 立即 drop，进入 spawn_blocking 逆序清理
    CleaningUp --> Stopped: 清理任务完成
```

#### Lifecycle Hook Trait 草案

```rust
pub(crate) struct LifecycleContext {
    pub cfg: TunConfig,
    pub device_name: Option<String>,
    pub if_index: Option<u32>,
    /// 本进程新建的设备为 true；复用已有设备或外部 fd 为 false。
    pub created: bool,
}

/// 绑定在转发任务生命周期内的 RAII Guard（如 Windows WFP Policy）。
/// 转发任务退出时自动 drop。
pub(crate) trait ForwardingGuard: Send + 'static {}

/// 在设备关闭后于 `spawn_blocking` 中执行的阻塞清理动作（如路由清理、等待 Wintun 移除）。
pub(crate) trait CleanupAction: Send + 'static {
    fn name(&self) -> &'static str;
    fn cleanup(self: Box<Self>);
}

pub(crate) struct InstalledHook {
    pub forwarding_guard: Option<Box<dyn ForwardingGuard>>,
    pub cleanup: Option<Box<dyn CleanupAction>>,
}

/// 控制面生命周期钩子。
/// 注意：setup 在独立任务中运行，需保证返回结果不借用 `&self`，以支持 TunState 的 Cancel-Safety。
pub(crate) trait TunLifecycleHook: Send + Sync {
    fn name(&self) -> &'static str;

    fn setup(
        &self,
        ctx: LifecycleContext,
    ) -> futures::future::BoxFuture<'static, Result<InstalledHook, Error>>;

    /// 可选：当 NetworkWatcher 触发出站网卡切换（rebound）时回调。
    fn on_network_rebound(&self, _iface: Option<&OutboundInterface>) {}
}
```

#### 失败回滚与清理顺序（LIFO）

假设默认注册顺序为：`[ReceivingTunHook, RoutesHook, WindowsStrictRouteHook, WindowsRemovalWaitHook]`：
- **正常启动**：依次执行 `setup`，按顺序收集 `forwarding_guards` 与 `cleanup_actions`。
- **部分失败**：若第 `k` 个 Hook 安装失败，先立即 drop 前 `k - 1` 个已安装的 `forwarding_guard`，再将前 `k - 1` 个 `cleanup_action` 逆序提交到 `TunState::CleaningUp` 执行，最后释放设备。
- **正常/异常停止**：
  1. 转发任务退出时，其持有的 `Vec<Box<dyn ForwardingGuard>>` 按逆序立刻 drop（如先撤掉 Windows WFP 规则）。
  2. `TunState` 进入 `CleaningUp`，在 `spawn_blocking` 中按**逆序**执行 `cleanup_actions`（清理路由 → Windows 等待 Wintun 移除 → 最后释放 `ReceivingTun`）。

### 5.5 装配方式：`TunBuilder` 与向后兼容

对外仍保持 [TunRunner::new](../../../clash-lib/src/proxy/tun/runner.rs#L126-L148) 签名不变，内部委托 `TunBuilder` 装配默认管线：

```rust
pub struct TunBuilder {
    cfg: TunConfig,
    default_interface: SharedOutboundInterface,
    selection: InterfaceSelection,
    dispatcher: Arc<Dispatcher>,
    resolver: ThreadSafeDNSResolver,
    tcp_interceptors: Vec<Arc<dyn TcpInterceptorFactory>>,
    udp_interceptors: Vec<Arc<dyn UdpInterceptorFactory>>,
    // Phase 2:
    // lifecycle_hooks: Vec<Arc<dyn TunLifecycleHook>>,
}

impl TunBuilder {
    /// 构建带有默认内置拦截器（MulticastDrop + DnsHijack）的 Builder。
    pub fn with_defaults(
        cfg: TunConfig,
        default_interface: SharedOutboundInterface,
        selection: InterfaceSelection,
        dispatcher: Arc<Dispatcher>,
        resolver: ThreadSafeDNSResolver,
    ) -> Self {
        let mut builder = Self::bare(
            cfg.clone(),
            default_interface,
            selection,
            dispatcher,
            resolver.clone(),
        );
        builder = builder.add_udp_interceptor(MulticastDropFactory);
        if cfg.dns_interception.is_enabled() {
            builder = builder.add_udp_interceptor(DnsHijackUdpFactory::new(
                cfg.dns_interception.clone(),
                resolver.clone(),
            ));
            // `TunDnsHijack::Udp53` 仅匹配 UDP；仅在 `Destinations` 模式下需要注册 TCP 劫持。
            if matches!(cfg.dns_interception, TunDnsHijack::Destinations(_)) {
                builder = builder.add_tcp_interceptor(DnsHijackTcpFactory::new(
                    cfg.dns_interception,
                    resolver,
                ));
            }
        }
        builder
    }

    pub fn add_tcp_interceptor(
        mut self,
        factory: impl TcpInterceptorFactory + 'static,
    ) -> Self { /* ... */ }

    pub fn add_udp_interceptor(
        mut self,
        factory: impl UdpInterceptorFactory + 'static,
    ) -> Self { /* ... */ }

    pub fn build(self) -> TunRunner { /* ... */ }
}
```

> 当 `cfg.dns_interception` 未启用时，直接不注册 `DnsHijack*Factory`，避免每包/每连接做无意义的匹配检查。

### 5.6 L3 Packet Hook 预留约束（当前不实现）

当前不引入 L3 Hook。若未来因 ICMP 代理、pcap 导出或 L3 过滤确需引入，必须满足以下硬约束，避免回退 [stack_to_tun](../../../clash-lib/src/proxy/tun/runner.rs#L369-L420) 与 [tun_to_stack](../../../clash-lib/src/proxy/tun/runner.rs#L423-L455) 的性能：

- **纯同步、零堆分配**：签名限定为 `fn on_packet(&self, pkt: &mut [u8]) -> PacketVerdict`（`Pass` / `Drop`），禁止 `async` 与 per-packet `Box`。
- **空链零开销**：当注册表为空时，直接走现有 `stack_to_tun` / `tun_to_stack` 快速路径，不产生任何分支或虚调用。
- **批处理友好**：保持 `BATCH = 128` 与 Linux `IFF_VNET_HDR` offload 的批量 flush 语义，不在单包回调中触发 flush。

---

## 6. 必须守住的运行时不变量

重构过程中以下既有行为不得退化：

1. **有界并发与背压**：
   - TCP DNS 劫持上限维持 `MAX_TCP_SESSIONS = 256`（[dns.rs:5](../../../clash-lib/src/proxy/tun/dns.rs#L5)）；
   - UDP DNS 劫持上限维持 `MAX_IN_FLIGHT = 256`（[dns_hijack.rs:10](../../../clash-lib/src/proxy/dns_hijack.rs#L10)）；
   - 普通 UDP 转发仍通过 `ChannelDatagram::channel(32)` 传递背压。
2. **代际切换不泄漏**：`network.rebound()` 重建协议栈时，上一代的所有普通 TCP 会话（通过 `generation.cancel()`）、在途 TCP DNS 会话与在途 UDP DNS 查询（通过 drop 当代拦截器实例）必须立即中止并释放 `Arc<dyn ClashResolver>`。
3. **热重载语义不变**：[TunReload](../../../clash-lib/src/proxy/tun/runner.rs#L216-L271) 的“Windows 关闭 TUN 时先释放 Wintun 再 bootstrap”、“Unix `fd://` 跨 reload 复用 `retained_fd`”、“激活失败回滚旧 runner”三条路径行为保持一致。
4. **阻塞操作不占异步执行器**：路由增删、WFP 会话安装、Wintun 移除轮询全部留在 `spawn_blocking`，不得在 tokio worker 线程同步阻塞。
5. **Windows 背压与 Linux offload**：[retry_on_backpressure](../../../clash-lib/src/proxy/tun/runner.rs#L516-L528) 与 `MAX_CONSECUTIVE_READ_ERRORS = 64` 逻辑原样保留。

---

## 7. 分阶段实施路线与验证计划

### 前置依赖与合并顺序

- 仓库当前已有两个直接修改 `clash-lib/src/proxy/tun` 的并行 PR：`#1732`（Windows `strict_route`）与 `#1746`（Linux `rtnetlink` 路由）。
- **Phase 1 不触碰 `routes/`、`device.rs` 和 `TunState`**，可独立于 `#1732` / `#1746` 先行验证。
- **Phase 2 应在 `#1732` 与 `#1746` 合入 `master` 后再开展**，以两者的真实平台资源作为 Lifecycle Hook 设计的验收基准，避免大规模 rebase 冲突。

### Phase 1（PR 1）：L4 Interceptor 管线落地

- **改动范围**：新增 `hooks/{mod,tcp,udp}.rs`、`interceptors/{mod,multicast,dns_hijack}.rs`；精简 `runner.rs::accept_tcp` 与 `datagram.rs::handle_inbound_datagram`；提供 `TunBuilder`。
- **单元测试（全部可在无 TUN 权限的 CI 环境直接运行）**：
  1. `PhasedChain` 顺序与短路：验证 `Filter -> Hijack -> Mutate` 执行顺序，且 `Drop` / `Handled` 能阻断后续拦截器。
  2. `MulticastDropInterceptor`：验证 IPv4（`224.0.0.0/4`）与 IPv6（`ff00::/8`）组播包返回 `Drop`，单播包返回 `Pass`。
  3. `DnsHijackUdpInterceptor`：使用内存 `MockReplySink` + `MockClashResolver`，验证命中 `TunDnsHijack` 时回写合法 DNS 响应、未命中时返回 `Pass`、超出 `MAX_IN_FLIGHT` 时不阻塞、drop 拦截器时立即释放 `Arc<dyn ClashResolver>`。
  4. `DnsHijackTcpInterceptor`：验证命中端口时接管流并完成多帧 DNS 交换、达到 `MAX_TCP_SESSIONS` 后安全丢弃、drop 时 abort 在途任务。
  5. 既有回归：`datagram::tests::dropping_udp_handler_releases_dns_worker_with_netstack_still_open`、`dns::tests::tcp_dns_exchanges_multiple_frames_on_one_stream`、`runner::tests::*` 全部保持通过。

### Phase 2（PR 2）：Control-Plane Lifecycle Hook 落地

- **改动范围**：新增 `hooks/lifecycle.rs`；将 `TunState` 的设备外围安装与清理收敛为通用 Lifecycle Hook 驱动；将 `ReceivingTun`、`routes`、Windows `strict_route::Policy`、Windows `wait_until_removed` 封装为对应 Hook。
- **单元测试与集成验证**：
  1. 多 Hook 安装顺序与 LIFO 逆序清理测试。
  2. 第 `k` 个 Hook 安装失败时，前 `k - 1` 个已安装 Hook 自动回滚且不泄漏 Guard 测试。
  3. `start()` / `stop()` 中途 drop Future 的 cancel-safety 测试（继承并扩展 `interrupted_tun_stop_is_completed_before_reopening`）。
  4. Forwarding-scoped guard 在转发任务返回 `Err` 时立即 drop 测试。
  5. 跑通 QEMU guest 测试矩阵（Windows x64/ARM64 reload & strict-route、macOS echo/reload/DNS）。

### Phase 3（按需，暂不排期）

- 评估将 `DnsHijack*` 与未来的 Sniff 进一步提升到跨 Inbound（TUN / TPROXY / REDIRECT）共享层。
- 仅在明确提出 ICMP 代理、pcap 导出或 L3 过滤需求时，按 5.6 节约束引入 L3 同步包 Hook。

---

## 8. 待确认的开放问题

在进入 Phase 1 编码前，希望与维护者确认以下 3 点：

1. **文档语言与归档位置**：仓库 `.github/docs/` 下既有文档均为英文；本计划文档是否需要改写为英文版本，或保持在 `.github/docs/plans/` 下作为中文设计说明？
2. **Phase 1 切分粒度**：是否同意先独立提一个仅包含 L4 Interceptor（`MulticastDrop` + `DnsHijack`）的小 PR，等 `#1732` / `#1746` 合入后再推进 Phase 2 的 Lifecycle Hook？
3. **跨 Inbound 范围**：`TcpInterceptor` / `UdpInterceptor` 目前先限定为 `proxy::tun` 内部 `pub(crate)` 抽象（同时继续复用 `proxy::dns_hijack`），待真实出现第二个 Inbound 消费者时再外提，是否符合预期？
