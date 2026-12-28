<div align="center">

# qiz

**Query in Zig.** 读音同 ***quiz***。

一个基于 Zig 构建的高性能、跨平台、多协议 DNS 工具集，支持本地 DNSSEC 验证、链路诊断与基准压测。

<p>
  <code>Query</code> · <code>Diff</code> · <code>Check</code> · <code>Verify</code> · <code>Trace</code> · <code>Whois</code> · <code>Bench</code>
  <br />
  <code>UDP</code> · <code>TCP</code> · <code>DoT</code> · <code>DoH/1–3</code> · <code>DoQ</code>
</p>

<p>
  <a href="https://github.com/opswill/qiz/actions/workflows/ci.yml"><img src="https://github.com/opswill/qiz/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/opswill/qiz/releases"><img src="https://img.shields.io/github/v/release/opswill/qiz?include_prereleases&amp;label=release" alt="Release" /></a>
  <a href="https://ziglang.org/download/"><img src="https://img.shields.io/badge/Zig-0.17.1%2B-F7A41D?logo=zig&amp;logoColor=white" alt="Zig 0.17.1+" /></a>
</p>

<p>
  <strong>中文</strong> · <a href="README.en.md">English</a>
</p>

<p>
  <a href="#快速开始">快速开始</a> ·
  <a href="#dns-查询">DNS 查询</a> ·
  <a href="#子命令">子命令</a> ·
  <a href="#预编译发布包">预编译发布包</a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#测试">测试</a>
</p>

</div>

---

## 快速开始

### 命令总览

```sh
qiz [@server] <name> [type] [class] [options]        # 默认 DNS 查询
qiz [@server] -r <ip> [options]                      # PTR 反向查询
qiz [@server] --file <path> [options]                # 批量查询
qiz diff @s1 @s2 <name> [type] [class] [options]     # 多 Server 响应差异对比
qiz check <zone> [options]                           # 域委派与权威 NS 健康检查
qiz verify [@server] <name> [type] [class] [options] # 本地 DNSSEC 验证
qiz trace <name> [type] [class] [options]            # 迭代追踪
qiz whois <ip|cidr|asn|domain> [options]             # RDAP 注册信息查询
qiz bench [@server] <name> [type] [class] [options]  # DNS 压测
```

### 常用示例

```sh
# 基础、批量与加密传输查询
qiz example.com
qiz @1.1.1.1 example.com A
qiz @8.8.8.8 example.com AAAA --short
qiz -r 1.1.1.1 @8.8.8.8
qiz @1.1.1.1 -f domains.txt -t A,AAAA
qiz @https://dns.google/dns-query example.com A --http2
qiz @https://dns.adguard-dns.com/dns-query example.com A --http3
qiz @quic://dns.adguard-dns.com example.com A --tls-server-name dns.adguard-dns.com

# 差异对比、委派体检、DNSSEC 验证、迭代追踪、RDAP 与压测
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz check example.com
qiz verify @1.1.1.1 example.com A
qiz verify --iterative example.com A -v
qiz trace example.com A
qiz whois 8.8.8.8
qiz bench @1.1.1.1 example.com A --count 10000 --concurrency 100
```

> [!NOTE]
> - 未指定 server 时，UDP/TCP 自动使用系统 resolver；DoT、DoH、DoQ 必须显式指定 server。
> - `qiz -h` 显示 query 帮助；`diff`、`check`、`verify`、`trace`、`whois`、`bench` 各自通过 `-h` 查看专属参数；`-V`/`--version` 仅顶层 `qiz` 支持。
> - `diff`、`check`、`verify`、`trace`、`whois`、`bench` 作为首参数时视为子命令；查询这些字面域名时加尾点（如 `qiz trace. A`）。

---

## DNS 查询

### 查询目标

`type` 默认 `A (1)`，`class` 默认 `IN (1)`。名称不区分大小写；类型可用 `TYPE<n>` 或十进制数字指定，类别可用 `CLASS<n>` 或十进制数字指定，`n` 的范围均为 `0–65535`。例如，`-t HTTPS`、`-t TYPE65` 与 `-t 65` 等价，`--class IN`、`--class CLASS1` 与 `--class 1` 等价。

<details>
<summary>查看全部内置类型名称及编号（36 种）</summary>

按 TYPE 编号升序排列；此表列出 qiz 可直接解析的全部类型名称，并非全部已注册的 DNS 类型。

| 类型名称 | TYPE 编号 |
|---|---:|
| `A` | 1 |
| `NS` | 2 |
| `CNAME` | 5 |
| `SOA` | 6 |
| `PTR` | 12 |
| `HINFO` | 13 |
| `MX` | 15 |
| `TXT` | 16 |
| `RP` | 17 |
| `AAAA` | 28 |
| `LOC` | 29 |
| `SRV` | 33 |
| `NAPTR` | 35 |
| `CERT` | 37 |
| `DNAME` | 39 |
| `OPT` | 41 |
| `DS` | 43 |
| `SSHFP` | 44 |
| `RRSIG` | 46 |
| `NSEC` | 47 |
| `DNSKEY` | 48 |
| `NSEC3` | 50 |
| `NSEC3PARAM` | 51 |
| `TLSA` | 52 |
| `SMIMEA` | 53 |
| `CDS` | 59 |
| `CDNSKEY` | 60 |
| `OPENPGPKEY` | 61 |
| `CSYNC` | 62 |
| `ZONEMD` | 63 |
| `SVCB` | 64 |
| `HTTPS` | 65 |
| `SPF` | 99 |
| `ANY` | 255 |
| `URI` | 256 |
| `CAA` | 257 |

`OPT (41)` 是 EDNS 伪记录，不是普通资源记录；配置 EDNS 请使用下文的 EDNS 参数，而不是 `-t OPT`。`ANY (255)` 是查询元类型，不保证服务器返回所有记录。

</details>

<details>
<summary>查看全部内置类别名称及编号（5 种）</summary>

| 类别名称 | CLASS 编号 | 说明 |
|---|---:|---|
| `IN` | 1 | Internet，默认类别 |
| `CS` | 2 | CSNET，已废弃 |
| `CH` | 3 | CHAOS |
| `HS` | 4 | Hesiod |
| `ANY` | 255 | 任意类别（查询元类别） |

未内置的类别名称需使用 `CLASS<n>` 或数字，例如 `NONE (254)` 应写为 `--class CLASS254` 或 `--class 254`，不能直接写 `--class NONE`。

</details>

| 参数 | 说明 |
|---|---|
| `@server`, `--server <server>` | 指定单个 DNS server（`@host`、`@host:port`、`@[::1]:53` 或 `<scheme>://host[:port][/path][#opts]`；省略时使用系统 resolver） |
| `-p, --port <port>` | 覆盖 server 端口 |
| `-t, --type <type>` | 查询类型，默认 `A`（普通 `query` 与 `bench` 下可重复或逗号分隔，如 `-t A,AAAA`） |
| `--class <class>` | 查询 class，默认 `IN` |
| `-r, --reverse <ip>` | IPv4 / IPv6 PTR 反向查询 |
| `-f, --file <path>` | 批量查询文件（传 `-` 从 stdin 读取），每行 `name [type] [class]`（支持 `#` 注释，文件上限 1 MiB） |
| `--search` | 按 `ndots` 决定先查原名还是先查带搜索域的名称。收到 `NXDOMAIN` 时尝试下一候选项。默认关闭，FQDN 和反向查询不展开 |
| `--ndots <n>` | 搜索域展开的点号阈值（`0..15`，默认取系统配置或 `1`；隐式启用 `--search`） |
| `--no-idn` | 禁用 Unicode label 的 Punycode 转换（默认开启，不执行完整 IDNA2008 校验） |
| `-h, --help` | 显示帮助 |
| `-V, --version` | 显示版本号（仅顶层 `qiz`） |
| `-v, --verbose` | 输出完整 header、section、EDNS、transport/TLS/HTTP 诊断与 wire hex |

普通查询和 bench 在发出请求前检查文件。行语法错误会报告行号并退出 `2`。批量查询的 JSON 按输入顺序逐项写入 `responses` 数组，单次查询失败会记录错误并继续。

> [!NOTE]
> - 普通 query 中 `--file` 不能与位置 `name` 或显式 `--class` 同时使用；可搭配单个、重复或逗号分隔的 `-t/--type` 为未写类型的文件行指定查询类型（若文件行已自带类型，则与 `--type` 冲突报错）。
> - 批量查询建议用 `-j` 关联域名、类型和结果，`-s` 只输出记录值。单次查询的域名无效或填充后报文超限时退出 2。批量查询保留逐项失败结果并继续，任一失败时退出 1。
> - CLI 采用严格无 last-wins 规则：除明确可累积参数外，重复传入同一选项（含短/长别名）报 `DuplicateOption`，互斥选项或单 server URI 与全局同名选项冲突报 `OptionConflict`（退出码 `2`）。

### 协议与网络

| 参数 | 说明 |
|---|---|
| `-P, --protocol <p>` | 选择协议：`udp`、`tcp`、`dot`、`doh`、`doq` |
| `--udp`, `--tcp`, `--dot`, `--doh`, `--doq` | 协议快捷参数 |
| `-4, --ipv4`, `-6, --ipv6` | 强制 IPv4 或 IPv6 |
| `--bind <addr>` | 绑定本地源地址和可选端口（支持 `addr[#port]`、`ipv4:port`、`[ipv6]:port`） |
| `--proxy <socks5://[user:pass@]host:port>` | 使用 SOCKS5 代理（端口必填；UDP/DoH3/DoQ 需代理支持 UDP ASSOCIATE） |

**Server URI、默认端口与 `#fragment` 逐 Server 覆盖：**

| URI | 协议 | 默认端口 |
|---|---|---:|
| `udp://host` | UDP | `53` |
| `tcp://host` | TCP | `53` |
| `tls://host` | DoT | `853` |
| `https://host/path` | DoH | `443` |
| `quic://host` | DoQ | `853` |

- URI scheme 会自动选择传输协议与默认端口，无需再额外指定 `--dot`/`--doh`/`--doq`。
- 显式 scheme 的 `@server` URI 末尾支持 `#<opt>[=<val>][&...]`（`&` 分隔，纯 RFC 3986 `%XX` 解码，不将 `+` 视为空格），直接复用现有参数名：
  - **TLS（DoT / DoH / DoQ）**：`tls-server-name=<name>`、`tls-ca-file=<path>`、`insecure`
  - **DoH**：`http-version=<1.1|2|3>`、`http1` / `http2` / `http3`、`doh-method=<post|get>`、`doh-header=<name:value>`（可重复；单 server 下异名头与全局 `--doh-header` 合并，同名头冲突报错）
- 单 server 模式下，URI 中显式指定的端口、路径或 `#<opt>` 与同名全局 CLI 选项同时出现会报 `OptionConflict`（禁止静默覆盖）；错误诊断会自动剥离 `#fragment`。

```sh
# 对比同一 DoH 节点的 HTTP/2 与 HTTP/3
qiz diff @https://1.1.1.1/dns-query#http2 @https://1.1.1.1/dns-query#http3 example.com A

# 私有 DoH/DoT 按 server 指定自定义 CA、SNI 与鉴权头（含 & 时编码为 %26）
qiz diff \
  '@https://10.0.0.1/dns-query#http2&tls-ca-file=/etc/pki/ca.pem&doh-header=Authorization: Bearer tok_a' \
  '@tls://10.0.0.2#tls-server-name=dns.internal&insecure' \
  example.com A
```

### DoH、DoT、DoQ 与 TLS

| 参数 | 说明 |
|---|---|
| `--doh-path <path>` | DoH 路径，必须以 `/` 开头，默认 `/dns-query` |
| `--doh-method <post\|get>` | DoH 请求方法，默认 `post` |
| `--doh-header <name:value>` | 自定义 DoH HTTP 请求头（可重复，支持 DoH1/DoH2/DoH3，适用于 `query`、`diff`、`verify` 与 `bench`）；拒绝 `Host`、`Content-Length`、`Content-Type`、`Accept` 及 hop-by-hop 保留头 |
| `--http-version <1.1\|2\|3>` | 显式指定 DoH HTTP 版本（`1` 等价于 `1.1`） |
| `--http1`, `--http2`, `--http3` | DoH HTTP/1.1、HTTP/2、HTTP/3 快捷参数 |
| `--tls-server-name <name>` | 指定 TLS SNI 与证书校验名 |
| `--tls-ca-file <path>` | 指定自定义 CA 证书文件 |
| `--insecure` | 跳过 TLS 证书校验（仅用于调试）。同时指定的 CA 文件不参与验证，`-v` 会在 stderr 提示。 |

- **DoH 隐式协议**：未显式指定协议时，使用任意 `--doh-*` 或 `--http*` 参数均会自动启用 `--doh`。

- **DoH 版本协商**：普通 query 未指定 HTTP 版本时，单次 TLS 握手通过 ALPN 提供 `h2,http/1.1`，按服务端选择自动执行 DoH2 或 DoH1；HTTP/3 不会自动探测，必须显式指定 `--http3`，QUIC 失败不回退 HTTP/2。
- **TLS 身份校验**：TLS 参数仅限 DoT/DoH/DoQ（UDP/TCP 使用报协议冲突）。未指定 `--tls-server-name` 时，IP 目标按证书 IP SAN 校验且不发 SNI，域名目标按 DNS SAN 校验并发送 SNI；TCP TLS 与 QUIC 行为一致。

### DNS 标志与 EDNS

EDNS 默认开启，默认 UDP payload size 为 `1232`；遇 `BADVERS`/`FORMERR` 不会静默降级。

| 参数 | 说明 |
|---|---|
| `--no-rd` | 清除 RD（默认开启） |
| `--cd` | 设置 CD |
| `--ad` | 设置 AD |
| `--dnssec` | 设置 EDNS DO bit |
| `--no-edns` | 禁用 EDNS（默认开启） |
| `--bufsize <n>` | EDNS UDP payload size，默认 `1232` |
| `--edns-option <code[:hex]>` | 添加原始 EDNS option，可重复 |
| `--ecs <cidr\|ip\|0>` | 发送 EDNS Client Subnet（裸 IP 默认 `/24` 或 `/56`，`0` 为 opt-out） |
| `--cookie[=hex]` | 发送 DNS Cookie（省略值时自动生成；传值须使用 `--cookie=<hex>`） |
| `--nsid` | 请求 NSID |
| `--padding <n>` | 添加固定长度 EDNS padding |

> [!NOTE]
> `--no-edns` 不能与 DNSSEC、ECS、Cookie、NSID、padding、bufsize 或 raw EDNS option 同时使用。

### 输出、超时与重试

| 参数 | 说明 |
|---|---|
| `-s, --short` | 仅输出 answer RDATA（与 `--json`、`--verbose` 互斥；永不着色） |
| `-j, --json` | 输出 JSON 文档（含 `resolved_ip`；配合 `-v/--verbose` 输出 `diagnostics`；多类型/`--file` 下返回 `responses` 数组；永不着色） |
| `--color <auto\|always\|never>` | 控制所有子命令的终端着色（默认 `auto`：`stdout`/`stderr` 独立检测 TTY，遵循非空 `NO_COLOR` 与 `TERM=dumb`） |
| `-v, --verbose` | 在 human 输出后追加 header、完整 section、EDNS、TLS/DoH 诊断与 wire hex |
| `-T, --timeout <n><ms\|s\|m\|h>` | 单次网络超时（必须带单位，如 `2s`、`500ms`），默认 `5s`（不含系统 hostname lookup） |
| `--retries <n>` | 重试次数（query 默认 `2`，bench 默认 `0`） |
| `--no-tcp-fallback` | 禁用 UDP 响应 `TC=1` 时的自动 TCP 重试（默认开启，仅 UDP 有效） |

`--timeout` 限制单次网络尝试。重试、TCP 回退和切换解析器可能延长总耗时，`check` 和 `verify` 还受整体截止时间限制。原始 EDNS 选项允许重复。`verify` 的信任链 DS、DNSKEY 请求会排除 ECS，包括原始选项 8。

---

## 子命令

### `qiz diff` — 多 Server 响应差异对比

并发向 2 台及以上 DNS 服务器发起查询并比对响应结果，默认比对 RCODE 与规范化排序后的 Answer RRset（自动忽略动态 TTL 与记录顺序）。支持两种严格隔离模式：**无 scheme 同构模式**（全部 server 共享全局协议/端口/TLS/DoH 参数）与 **URI scheme 自描述模式**（全部 server 显式带 `scheme://` 并在各自 URI 中配置端口、路径与 `#opts`，禁止半混写或叠加全局传输类参数）。

```sh
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz diff @udp://192.168.1.1 @https://dns.google/dns-query#http2 example.com A
qiz diff @https://1.1.1.1/dns-query#http2 @https://1.1.1.1/dns-query#http3 example.com A
qiz diff @1.1.1.1 @8.8.8.8 example.com A --compare answer,flags --ttl-tolerance 10s --json
```

| 参数 | 说明 |
|---|---|
| `@server`, `--server <server>` | 待对比的 DNS server（至少 2 个，支持 `udp://`/`tcp://`/`tls://`/`https://`/`quic://` 及 `#fragment` 逐 server 覆盖） |
| `--compare <section>` | 比对维度：`answer`、`authority`、`additional`、`flags`、`ttl`、`all`（`all` 等价于前四项，不含 `ttl`；可重复或逗号分隔，默认 `answer`） |
| `--ttl-tolerance <sec\|duration>` | 允许的 TTL 最大偏差，支持纯秒数或 `<n>[s\|m\|h\|d]`（隐式开启 `ttl` 比对） |

- 支持 `-r/--reverse`、`-v/--verbose`、`--json` 及 DNS/EDNS/网络参数；无 scheme 模式下可使用全局传输/TLS/DoH 参数（DoH 参数隐式启用 `--doh`，`-p` 与 `@host:port` 冲突）；拒绝 `--file`、多 `-t/--type`、`--short`、`--search`/`--ndots` 与 `-V`。
- 固定 `--bind` 源端口时，并行目标最多分别使用一个 UDP 和一个 TCP 套接字。DoQ 和 HTTP/3 使用 UDP，SOCKS5 转发 UDP 仍需 TCP 控制连接。建议省略源端口，避免并发或 TCP 回退时争用。
- 退出码：`0` = 所有 server 均响应且在选定维度下完全一致；`1` = 存在差异或任一 server 查询失败；`2` = 参数错误。

### `qiz check` — 域委派与权威 NS 健康检查

从根服务器（或 `--parent`）定位目标域的父区委派（NS + Glue），并对全部权威 NS 的每个 IP（IPv4/IPv6）执行连通性、权威性（`AA=1`）、冗余度、Parent/Child NS 一致性、in-bailiwick Glue 一致性、SOA Serial 一致性、TCP 与 EDNS0 探测。

```sh
qiz check example.com
qiz check example.com --json
qiz check example.com --parent 192.5.6.30 --no-tcp-check -v
qiz check internal.example --root 10.0.0.53:5353
```

| 参数 | 说明 |
|---|---|
| `-R, --root <server>` | 自定义起始根服务器（`<ip\|host>[:port]`），可重复 |
| `--parent <server>` | 直接指定父区权威服务器（`<ip\|host>[:port]`），可重复 |
| `--max-queries <n>` | 最大 DNS 请求数（含重试和 TCP 回退），默认 `128` |
| `--no-tcp-check` | 跳过对各权威 NS 的 TCP SOA 探测 |
| `--no-edns-check` | 跳过 EDNS0 兼容性探测 |
- 查询预算或截止时间耗尽会导致检查未完成并退出 `1`。未执行的探测不计为服务器不可达。Glue 按端点和所选地址族核对，缺少验证结果时报告 `WARN`。TCP SOA 通过要求收到目标区域的权威 SOA 记录。
- 并发探测不支持固定源端口。直连时若未指定 `-4/-6`，按 `--bind` 的 IP 地址族筛选委派、Glue 和权威探测。
- 退出码：`0` = `PASS` 或仅含 `WARN`（无 `FAIL`）；`1` = 存在至少一项 `FAIL` 或运行时错误；`2` = 参数错误。

### `qiz verify` — 本地 DNSSEC 链验证

在本地执行完整 DNSSEC 信任链与密码学验签（内置 IANA 根信任锚，仅支持 `IN` class）。默认使用递归辅助模式（复用全部 5 种传输与 SOCKS5，自动固定 `EDNS=on, DO=1, RD=1, CD=1`）；指定 `--iterative` 时跳过递归器从根权威服务器逐级迭代验证（仅 UDP/TCP，固定 `RD=0`）。`--ecs` 仅携带在目标及 CNAME/DNAME 业务查询上，不携带在 `DS`/`DNSKEY` 信任链查询上。

```sh
qiz verify @1.1.1.1 example.com A
qiz verify @https://1.1.1.1/dns-query example.com AAAA -v
qiz verify @tls://1.1.1.1 dnssec-failed.org A --json
qiz verify --iterative example.com A -v
qiz verify --iterative --root 10.0.0.53:5353 internal.example A --no-default-anchors --trust-anchor-file bind.anchors
qiz verify @1.1.1.1 example.com A --verify-time 2026-12-09T00:00:00Z --max-queries 32
```

| 参数 | 说明 |
|---|---|
| `-i, --iterative` | 从根权威服务器直接迭代解析并验证（仅 UDP/TCP，与 `@server`/`--server`、`--port`、TLS/DoH 互斥） |
| `-R, --root <server>` | 配合 `--iterative` 指定自定义起始根服务器（`<ip\|host>[:port]` 或 `[ipv6]:port`），可重复 |
| `--trust-anchor <record>` | 内联自定义 `DS` 或 `DNSKEY` 信任锚，可重复 |
| `--trust-anchor-file <path>` | 从标准文本 `DS`/`DNSKEY`、BIND 9 `trust-anchors` 或 IANA `root-anchors.xml` 加载信任锚（上限 1 MiB），可重复 |
| `--no-default-anchors` | 禁用内置 IANA 根信任锚（须至少提供一个自定义锚） |
| `--verify-time <time>` | 覆盖 RRSIG 有效期验证时间（UTC ISO-8601、`YYYYMMDDHHMMSS`、Unix 秒或 `(+|-)<n><s\|m\|h\|d>`）；不影响 TLS 校验 |
| `--max-queries <n>` | 单次验证最大 DNS 请求数（含重试与 TCP fallback），默认 `64` |

**退出码：**

| 退出码 | 含义 |
|---:|---|
| `0` | `SECURE` 或已证明未签名的 `INSECURE`（含 `SECURE + NXDOMAIN`/`NODATA`） |
| `1` | `BOGUS`、`INDETERMINATE` 或运行时/预算错误 `ERROR` |
| `2` | 参数非法/冲突或信任锚配置错误 |

> [!NOTE]
> 自定义信任锚按最长后缀匹配，验证失败不回退上级或根锚。支持默认 human、`-v`、`--json`；不支持 `--short`、`-V`、`--no-edns`、RD/CD/AD/DO 覆盖、`--file`。

### `qiz trace` — 迭代追踪

独立的 UDP/TCP 迭代查询，默认从内置 root hints 起步，可用 `-R, --root <ip|host>[:port]`（IPv6 带端口用 `[ipv6]:port`，可重复）指定自定义起始服务器。迭代请求固定发送 `RD=0`，EDNS 开启时固定 `DO=1`，展示 DNSSEC 记录但不做本地密码学验签。

```sh
qiz trace example.com A
qiz trace example.com A --json
qiz trace example.com AAAA --tcp --max-queries 32
qiz trace internal.example A --root 10.0.0.53 --root 10.0.0.54:5353
qiz trace -r 1.1.1.1 --verbose
```

- `--max-queries <n>` 默认 `64`（计入重试与 TCP 回退）；支持 `--json`（输出每一跳的结构化委派链）、CD/AD、EDNS、`-4/-6`、`--bind`、`--proxy`、`--timeout`、`--retries`、`-v`。
- 无可用 glue 时：使用自定义 `--root` 会沿同一组根迭代解析 NS 地址，默认公网根则回退系统 resolver 并标记；同区节点遇超时或 `FORMERR`/`SERVFAIL`/`NOTIMP`/`REFUSED` 自动切换下一个 NS；默认不跨区追踪 CNAME（传 `--follow-cname` 可跨区重启迭代追踪并检测环路）。使用系统解析器补查时发送 `RD=1`。直连回环解析器时，若 `--bind` 指定非回环地址，将对该次补查取消源地址和端口绑定。
- 收到权威 `NOERROR` 或权威 `NXDOMAIN` 时退出码 `0`，其余终止原因返回非零。
- 不支持 `@server`/`--server`、`--port`、`--file`、`--short`、DoT/DoH/DoQ 及 RD/DO 覆盖。

### `qiz whois` — RDAP 注册信息查询

通过 RDAP 查询 IPv4、IPv6、CIDR、ASN 与域名注册信息。

```sh
qiz whois 8.8.8.8
qiz whois 2001:4860:4860::8888
qiz whois 8.8.8.0/24
qiz whois AS15169 --json
qiz whois example.com -v
qiz whois --rdap-base https://rdap.arin.net/registry/ 8.8.8.8
```

- 默认按 ARIN Bootstrap → RDAP.org → RDAP.net 顺序导航；`--rdap-base <https-url>` 可直接指定端点。
- 每个 RDAP 服务的默认超时（含重定向）为 `3s`（可用 `--timeout <n><ms|s|m|h>` 覆盖）；支持 `-4/-6`、`--bind`、`--proxy`、`--tls-ca-file`、`--insecure`、`--no-idn`、`--json`、`-v`。

### `qiz bench` — 轻量压测

复用全部 DNS 传输协议执行压测，默认 `--count 1000`、`--retries 0`、`--concurrency 1`。

```sh
qiz bench @1.1.1.1 example.com A --count 10000 --concurrency 100
qiz bench @1.1.1.1 --file queries.txt --count 10000 --file-mode random --seed 7
qiz bench @https://dns.google/dns-query example.com A --http2 --connections 4 --concurrency 100
qiz bench @quic://dns.adguard-dns.com example.com A --connections 4 --concurrency 100
```

| 参数 | 说明 |
|---|---|
| `-c, --count <n>` | 目标查询数，默认 `1000`（与 `--duration` 互斥） |
| `-d, --duration <n><ms\|s\|m\|h>` | 按时长压测，必须带单位（如 `30s`、`5m`） |
| `-C, --concurrency <n>` | 最大在飞查询数，默认 `1` |
| `--rate <qps>` | 全局启动限速 |
| `--connections <n>` | 协议连接或会话池大小，默认按并发与协议自动缩放 |
| `--warmup <n\|duration>` | 在正式压测前执行的预热查询数或时长（不计入 `--count`/`--duration` 与统计） |
| `-f, --file <path>` | 从文件或 `-`（stdin）读取查询集（上限 1 MiB；与位置 `name`、`--class` 互斥；可重复或逗号分隔 `--type` 供未写类型的文件行使用） |
| `--file-mode <cycle\|random>` | 文件遍历模式，默认 `cycle` |
| `--shuffle` / `--seed <n>` | 启动时打乱查询文件 / 指定随机种子 |
| `--random-label <len>` | 每次查询追加随机最左 label（最长 63） |
| `--progress` | 每 500 ms 向 stderr 输出实时进度、窗口 QPS 与失败数 |
| `-v, --verbose` | 输出详细配置与错误分类明细（配合 `--json` 输出 `diagnostics` 对象） |
| `--fail <condition>` | 失败判定条件（可重复或逗号分隔）：`timeout`、`network`、`rcode`、`negative`、`idmismatch`、`validation`、`all`、`any` |
| `-j, --json` / `--jsonl <path>` | 汇总 JSON / 逐查询 JSON Lines。首次写入正式测量记录时覆盖原内容。输出不可与查询输入、CA 文件指向同一文件，包括硬链接。 |

**关键行为：**

- DoH 压测默认通过 ALPN 自动协商 HTTP/2 或 HTTP/1.1（与普通查询一致）；也可显式指定 `--http1`/`--http2`/`--http3`（或在 `@https://...` URI 中加 `#http1`/`#http2`/`#http3`）；人类可读头部（`DoH/1.1`、`DoH/2`、`DoH/3`）与 `--json` 输出中的 `bench.server.http_version` 均会标明实际使用的 HTTP 版本。ALPN 探测失败时终止压测并报告错误。
- `--duration` 和按时间指定的 `--warmup` 上限均为 `18446744073709ms`。
- `--fail negative` 统计 `NXDOMAIN` 和 `NODATA`。对完整的 `NOERROR` 响应，若没有所查类型的记录且 Authority 中有 SOA，或 Answer 为空且 Authority 中无 NS，则计为 `NODATA`。仅包含 NS 委派的响应不计入。
- `--fail all` 和 `--fail any` 都启用全部失败条件，命中任何一项即退出 1。
- `cycle` 顺序循环，`random` 有放回抽样。`--shuffle` 在循环或抽样前打乱一次文件。bench 的重复类型表示权重。
- 同一输入和 `--seed` 下，不同并发度、预热设置的正式测量按 JSONL `token` 复现随机行和随机标签。完成顺序、限时测试的总请求数可能不同。
- `-v` 显示实际测量执行模式，`-jv` 在 `diagnostics.execution` 中输出 `serial`、`worker_pool` 或 `multiplexed`。文件输入、随机标签、限速等可能改变执行模式。
- 当 `--connections` 大于 `--concurrency` 时会在 `stderr` 给出提示（多路复用模式下自动收敛到并发度，串行/worker 池模式下按连接池轮询）。
- 按下一次 `Ctrl+C`（`SIGINT`/`SIGTERM`）停止继续派发新请求并输出已完成统计（JSON 附带 `"interrupted":true`），退出码 `130`；再次按下立即退出。
- 延迟百分位由固定内存直方图近似计算（JSON 中标记 `percentiles_approximate`）；`qps` 统计成功响应，`attempt_qps` 统计全部尝试；零成功响应返回非零退出码。

---

## 预编译发布包

前往 [GitHub Releases](https://github.com/opswill/qiz/releases) 下载对应平台压缩包及 `SHA256SUMS`。每个平台只发布一个 `ReleaseFast` 压缩包，文件名不带优化模式后缀。

```sh
# 校验并解压示例（以 Linux x86_64 musl 为例）
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf qiz-linux-x86_64-musl.tar.gz
```

> [!TIP]
> - 发布包以 `-Dcpu=baseline` 编译，默认移除调试符号，并静态链接 C 依赖；体积优先时可从源码用 `-Doptimize=small` 自行构建。
> - Linux 下优先选择 `musl` 变体以获得零 libc 运行时依赖的全静态二进制；需要与系统 glibc / NSS 环境集成时选择 `gnu` 变体。

---

## 从源码构建

### 环境要求

- **Zig**：[0.17.1+](https://ziglang.org/download/)（优化模式：`debug`、`safe`、`fast`、`small`）
- **系统基线**：Linux 5.10、FreeBSD 14、Windows 10（默认 GNU ABI，无需 WSL）、macOS 15
- **C 依赖构建工具**（首次编译 BoringSSL、nghttp2、ngtcp2、nghttp3）：Git、CMake 3.24+、Ninja、Perl（构建 Windows x86 / x86_64 目标的 BoringSSL 汇编加速还需 NASM）

### 构建与打包

```sh
zig build deps-fetch          # 按根目录的 deps.lock 浅拉取 C 依赖源码到 deps/src/
zig build deps                # 构建并校验当前目标的静态 C 依赖
zig build                     # 构建 qiz（默认 native, debug）
zig build -Doptimize=fast     # 性能优化构建
zig build package -Dtarget=x86_64-linux-musl -Doptimize=small
```

<details>
<summary>更多构建命令与依赖环境变量</summary>

```sh
zig build -Dversion=0.1.0 -Dstrip=true
zig build run -- @1.1.1.1 example.com A
zig build deps-resolve        # 仅在有意更新依赖时运行，审查 deps.lock 的变更
zig build deps -Dtarget=x86_64-windows-gnu
zig build deps-fingerprint -Dtarget=x86_64-windows-gnu
zig build deps-verify -Dtarget=x86_64-windows-gnu
zig build -Ddeps-path=/path/to/deps/install/x86_64-linux-gnu
zig build doctor
zig build clean               # 删除 zig-out/ 与 .zig-cache/
zig build clean-deps          # 删除 deps/build/ 与 deps/install/（保留 deps/src/）
zig build clean-all           # 删除全部生成目录
```

- `deps-resolve` 将稳定 tag 或显式 ref 解析为完整提交 SHA，原子更新项目根目录的 `deps.lock`，不改动源码目录。每行格式为 `<依赖名> <提交 SHA> [版本号]`；只在选中 tag 时写入版本号，供人阅读，不参与源码检出或依赖构建指纹。用 `-Ddeps-lock=<path>` 可指定采用相同格式的替代锁文件；后续依赖和 qiz 构建须使用同一份锁。
- `deps-fetch` 只同步锁定的提交及其子模块，不更新锁文件，也不覆盖本地修改。`deps` 只从已同步的源码构建，不隐式下载；已有安装若缺少指纹或指纹不匹配，须先运行 `zig build deps` 重新生成。
- `deps-fingerprint` 离线输出选中目标的 64 个十六进制字符（SHA-256），覆盖锁定的提交、目标、Zig、SDK/sysroot 路径和可用的 `SDKSettings.json`、编译环境和构建配方。不要原地替换自定义 sysroot 后继续复用旧安装：请改用版本化路径或重新构建依赖。`deps-verify` 不构建、不需要源码；校验库、头文件及其构建指纹。CI 只恢复匹配精确指纹的依赖安装目录，并在使用前校验。
- `package` 会原子生成 `releases/qiz-<platform>.tar.gz` 与 `.sha256`（归档权限归一化，支持多目标并发打包）。
- 依赖环境变量：`QIZ_{BORINGSSL,NGHTTP2,NGTCP2,NGHTTP3}_URL`（解析和抓取时使用的镜像地址）、`QIZ_<LIB>_REF` / `QIZ_<LIB>_TAG_PATTERN`（只影响 `deps-resolve`；BoringSSL 默认 `0.*`，其余默认 `v*`）、`QIZ_DEPS_JOBS`（CMake 并行度）、`ZIG_SYSROOT`（或 `-Dsysroot=<path>`）。

</details>

### 支持目标

| 平台 | `-Dtarget` | 打包平台名（`<platform>`） | 说明 |
|---|---|---|---|
| **Linux** | `x86_64-linux-gnu` | `linux-x86_64-gnu` | x86_64，动态链接 glibc |
| **Linux** | `x86_64-linux-musl` | `linux-x86_64-musl` | x86_64，全静态二进制（musl） |
| **Linux** | `aarch64-linux-gnu` | `linux-aarch64-gnu` | ARM64，动态链接 glibc |
| **Linux** | `aarch64-linux-musl` | `linux-aarch64-musl` | ARM64，全静态二进制（musl） |
| **Linux** | `riscv64-linux-gnu` | `linux-riscv64-gnu` | RISC-V 64，动态链接 glibc |
| **Linux** | `riscv64-linux-musl` | `linux-riscv64-musl` | RISC-V 64，全静态二进制（musl） |
| **Linux** | `arm-linux-gnueabihf` | `linux-arm-gnueabihf` | 32 位 ARM hard-float，动态链接 glibc |
| **Linux** | `arm-linux-musleabihf` | `linux-arm-musleabihf` | 32 位 ARM hard-float，全静态二进制（musl） |
| **Linux** | `x86-linux-gnu` | `linux-x86-gnu` | x86（32 位），动态链接 glibc |
| **Linux** | `x86-linux-musl` | `linux-x86-musl` | x86（32 位），全静态二进制（musl） |
| **FreeBSD** | `x86_64-freebsd` | `freebsd-x86_64` | x86_64（FreeBSD 14+） |
| **FreeBSD** | `aarch64-freebsd` | `freebsd-aarch64` | ARM64（FreeBSD 14+） |
| **Windows** | `x86_64-windows-gnu` | `windows-x86_64` | x86_64（GNU ABI） |
| **Windows** | `aarch64-windows-gnu` | `windows-aarch64` | ARM64（GNU ABI） |
| **Windows** | `x86-windows-gnu` | `windows-x86` | x86 32 位（GNU ABI） |
| **macOS** | `x86_64-macos` | `macos-x86_64` | Intel（需 macOS SDK/sysroot） |
| **macOS** | `aarch64-macos` | `macos-aarch64` | Apple Silicon（需 macOS SDK/sysroot） |

---

## 测试

```sh
zig build format                      # 格式化源码
zig build format -Dfmt-check=true     # 仅检查格式
zig build test                        # 模块测试 + 源码架构边界检查（离线）
zig build test -Dtest-filter=cli      # 按子串过滤（可重复，支持所有套件）
zig build test-integration            # 本地二进制 CLI / DoT / DoH1-3 / DoQ / verify 集成测试（离线）
zig build test-build                  # 宿主机离线构建系统回归（需 Git/CMake/Ninja）
zig build test-network                # 公网全协议、子命令与 verify canary（需公网）
zig build test-all                    # 运行全部 4 个测试套件
```

所有测试套件由监督运行器执行，支持可重复 `-Dtest-filter=<子串>` 与 `-Dtest-timeout=<秒数>`（默认 `300`），超时或异常退出时自动回收残留子进程。

**CI 覆盖范围：** CI 在 Linux x86_64（GNU/musl）、Windows x86_64（GNU）和 macOS ARM64 上运行完整的 `zig build test-all`，包括公网 canary。发布包还覆盖 32 位、FreeBSD、RISC-V 等目标，但提供构建产物不代表该目标已通过原生测试。

**发布包验证：** 发布包使用锁定版本的依赖构建；可原生运行的目标还会对归档中的二进制执行版本和帮助命令检查。所有压缩包通过 SHA-256 校验后才发布，并提供 `SHA256SUMS` 供下载后校验；发布附件 `DEPENDENCIES` 记录依赖的锁定提交，便于追溯。流水线实现详见 [CI 工作流](.github/workflows/ci.yml)和[发布工作流](.github/workflows/release.yml)。
