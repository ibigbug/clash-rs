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
   - OS 路由、平台防火墙策略、L3 过滤天然属于 TUN；但 `dns_hijack`、协议嗅探（Sniff）在 TPROXY、REDIRECT、SOCKS5 等其他 inbound 中同样可能用到。如果只做在 TUN 插件体系内，需防止未来在其他入口重复造轮子。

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

- **开箱即用**：通过 `TunBuilder` 提供默认插件组合，保持普通调用方零心智负担。
- **阶段优于自由排序**：先用明确的 Phase 区分职责（如 `Filter -> Hijack -> Dispatch`），必要时再在同 Phase 内引入显式优先级。
- **组件可复用**：将 `DnsHijack` 的核心处理与 TUN 适配器解耦，使其既能作为 TUN 插件注册，也能被其他 Inbound 或上层 `Dispatcher` 复用。
