"""Docker server fixtures for the Linux iperf3 benchmark."""

from dataclasses import dataclass, field, replace
from pathlib import Path


CERTS = Path(__file__).resolve().parents[1] / "clash-bin/tests/data/config/certs"
NETSHOOT = "docker.io/nicolaka/netshoot@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
V2FLY = "docker.io/v2fly/v2fly-core:v4.45.2"
SS = "docker.io/teddysun/shadowsocks-rust:alpine-1.22.0"
OBFS = "docker.io/gists/simple-obfs@sha256:d0f6c467294cea2a3538bfe2d440b19e34e58650507dbcbf928955cfa10762af"
TROJAN = "docker.io/p4gefau1t/trojan-go@sha256:05d55cda063b218aa968086ff91b68c425fa59db1a890391136c56af06374e66"
HY2 = "docker.io/tobyxdd/hysteria@sha256:92b06917b2abb940e90ea6dc9215c1b1ceea69fa7edc1374daf3cde36e422740"
TUIC = "ghcr.io/itsusinn/tuic-server@sha256:5b6e23be4b1ae2aee0e7e6b30ef477656d0bd257a024c9b176cd2d293ae9c07d"
SQ = "ghcr.io/spongebob888/shadowquic@sha256:753e3993fc9b8d7b33ccf82be1ac889e9f63b77fb0b15af668ab4f5a5b6252ff"


@dataclass
class Server:
    image: str
    # Configuration objects are serialized as JSON (also valid YAML).
    configs: dict = field(default_factory=dict)
    mounts: dict = field(default_factory=dict)
    command: tuple = ()
    env: dict = field(default_factory=dict)
    entrypoint: str = ""
    netem: bool = False
    # Chained SS plugins dial iperf3 through a separate ssserver container.
    egress: str = ""


def make_servers(user_id, password, public_key):
    servers = {}
    cert = "/certs/example.org.pem"
    key = "/certs/example.org-key.pem"
    mounts = {"/certs": CERTS}
    port = 10002
    host = "example.org"

    # Group compatible listeners in the original v2fly and Xray server images.
    v2ray, xray = [], []
    for proto in ("vmess", "vless", "trojan"):
        variants = {"vmess": ("tcp", "tcp-tls", "ws", "grpc", "h2"),
                    "vless": ("tcp", "ws", "grpc", "h2"),
                    "trojan": ("tcp", "ws", "grpc")}[proto]
        for variant in variants:
            label = f"{proto}-{variant}"
            client = {"password": password} if proto == "trojan" else {"id": user_id}
            stream = {"network": "tcp"}
            if label != "vmess-tcp":
                stream.update(security="tls", tlsSettings={"certificates": [
                    {"certificateFile": cert, "keyFile": key}]})
            if variant == "ws":
                path = "/websocket" if proto == "vless" else "/"
                stream.update(network="ws", wsSettings={"path": path})
            elif variant == "grpc":
                service = {"vmess": "example!", "trojan": "example", "vless": "grpc"}[proto]
                stream.update(network="grpc", grpcSettings={"serviceName": service})
            elif variant == "h2":
                http = {"host": [host], "path": "/test" if proto == "vmess" else "/"}
                stream.update(network="http", httpSettings=http)
            if proto == "trojan" and variant != "grpc":
                config = {"run_type": "server", "local_addr": "0.0.0.0", "local_port": port,
                          "disable_http_check": True, "password": [password],
                          "ssl": {"cert": cert, "key": key, "sni": host}}
                if variant == "ws":
                    config["websocket"] = {"enabled": True, "path": "/", "host": host}
                servers[label] = Server(TROJAN, {"/etc/trojan-go/config.json": config}, mounts)
            else:
                backend = "xray" if proto != "vmess" and variant == "grpc" else "v2fly"
                listeners = xray if backend == "xray" else v2ray
                server_port = port + len(listeners)
                settings = {"clients": [client]}
                if proto == "vless":
                    settings["decryption"] = "none"
                listeners.append({"listen": "0.0.0.0", "port": server_port, "protocol": proto,
                                  "settings": settings, "streamSettings": stream})

    for auth in ("noauth", "auth"):
        settings = {"auth": "noauth"}
        if auth == "auth":
            settings = {"auth": "password", "accounts": [{"user": "bench", "pass": password}]}
        server_port = port + len(v2ray)
        v2ray.append({"port": server_port, "listen": "0.0.0.0", "protocol": "socks",
                      "settings": settings})

    for name, image, path, inbounds in [
        ("v2fly", V2FLY, "/etc/v2ray/config.json", v2ray),
        ("xray", "docker.io/teddysun/xray:26.3.27", "/etc/xray/config.json", xray),
    ]:
        servers[name] = Server(image, {path: {"inbounds": inbounds,
                              "outbounds": [{"protocol": "freedom"}]}}, mounts)

    ss_args = ("-s", f"0.0.0.0:{port}", "-m", "aes-256-gcm", "-k", password)
    servers["ss"] = Server(SS, command=ss_args, entrypoint="ssserver")
    for mode in ("http", "tls"):
        name = "ss-obfs-" + mode
        servers[name] = Server(OBFS, command=("obfs-server", "-p", str(port), "--obfs", mode,
                                              "-r", f"ss:{port}"), egress="ss")
    servers["ss-v2ray"] = Server(SS, entrypoint="ssserver",
        command=ss_args + ("--plugin", "v2ray-plugin", "--plugin-opts", "server;tls;host=example.org;mux=0"),
        mounts={"/root/.acme.sh/example.org/fullchain.cer": CERTS / "example.org.pem",
                "/root/.acme.sh/example.org/example.org.key": CERTS / "example.org-key.pem"})
    shadow_host = "www.feishu.cn"
    servers["shadow-tls"] = Server("ghcr.io/ihciah/shadow-tls@sha256:0fdc04e9da8a173da3ee7496fc337e5639ba73ad3a8d218367acfdc70b1eae87",
        env={"MODE": "server", "LISTEN": f"0.0.0.0:{port}", "SERVER": f"ss:{port}",
             "TLS": f"{shadow_host}:443", "PASSWORD": password, "V3": "1"}, egress="ss")

    config = {"inbounds": [{"type": "anytls", "listen": "0.0.0.0", "listen_port": port,
              "users": [{"name": "bench", "password": password}], "padding_scheme": ["stop=0"],
              "tls": {"enabled": True, "certificate_path": cert, "key_path": key}}],
              "outbounds": [{"type": "direct"}]}
    servers["anytls"] = Server("ghcr.io/sagernet/sing-box:v1.13.8", {"/config.json": config},
                               mounts, ("run", "-c", "/config.json"))

    for variant in ("plain", "salamander"):
        name = "hysteria2-" + variant
        config = {"listen": f":{port}", "tls": {"cert": cert, "key": key},
                  "auth": {"type": "password", "password": password}, "up_mbps": 100, "down_mbps": 100}
        if variant == "salamander":
            config["obfs"] = {"type": variant, variant: {"password": password}}
        servers[name] = Server(HY2, {"/config.json": config}, mounts, ("server", "-c", "/config.json"))

    config = {"server": f"0.0.0.0:{port}", "data_dir": "", "zero_rtt_handshake": False,
              "dual_stack": False, "acl": "direct 0.0.0.0/0\ndirect ::/0\n",
              "users": {user_id: password}, "tls": {"certificate": cert, "private_key": key,
              "alpn": ["h3"]}, "outbound": {"default": {"type": "direct", "ip_mode": "auto"}},
              "experimental": {"drop_private": False}}
    servers["tuic"] = Server(TUIC, {"/etc/tuic/config.json": config}, mounts)

    sni = "echo.free.beeceptor.com"
    user = {"username": "bench", "password": password}
    config = {"inbound": {"type": "shadowquic", "bind-addr": f"0.0.0.0:{port}", "users": [user],
              "jls-upstream": {"addr": f"{sni}:443"}, "alpn": ["h3"], "congestion-control": "bbr",
              "zero-rtt": True}, "outbound": {"type": "direct"}}
    servers["shadowquic"] = Server(SQ, {"/etc/shadowquic/config.yaml": config})

    sshd_config = (CERTS.parent / "ssh/ssh_host_keys/sshd_config").read_text()
    # iperf3 leaves its SSH control connection idle during each data sample.
    sshd_config = sshd_config.replace("PasswordAuthentication no", "PasswordAuthentication yes")
    servers["ssh"] = Server("docker.io/linuxserver/openssh-server@sha256:b07414bb329b86a00525c9256711a7855fc3a369e9f62c36f1de8d1923197580",
        configs={"/tmp/bench-sshd.conf": sshd_config + "\nClientAliveInterval 2\n"},
        # The image edits and chowns its config on startup. Give it a private copy.
        entrypoint="/bin/sh", command=("-c", "mkdir -p /config/sshd && "
                                      "cp /tmp/bench-sshd.conf /config/sshd/sshd_config && exec /init"),
        env={"USER_NAME": "bench", "PASSWORD_ACCESS": "true", "USER_PASSWORD": password,
             "PUBLIC_KEY": public_key})

    # Give impaired cases their own server namespace and connection pool.
    # TUIC BBR under loss is excluded as before (BBRv3 zero pacing rate).
    for label, backend in (("ss-plain", "ss"), ("trojan-tcp", "trojan-tcp"),
                           ("hysteria2-plain", "hysteria2-plain"), ("shadowquic-plain", "shadowquic")):
        servers[label + "-netem"] = replace(servers[backend], netem=True)
    return servers
