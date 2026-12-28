<div align="center">

# qiz

**Query in Zig.** 读音同 ***quiz***。

用 Zig 编写的跨平台、多协议 DNS 命令行客户端，支持本地 DNSSEC 验证、故障诊断与压测。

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
  <strong>中文</strong> · <a href="README.md">English</a>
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
qiz diff @s1 @s2 <name> [type] [class] [options]     # 多服务器响应差异对比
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
printf 'example.com\nexample.org\n' | qiz -f - -t A,AAAA
qiz @https://dns.google/dns-query example.com A --http2
qiz @https://dns.adguard-dns.com/dns-query example.com A --http3
qiz @quic://dns.adguard-dns.com example.com A

# 对比响应、检查委派、验证签名、追踪解析与查询注册信息
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz check example.com
qiz verify @1.1.1.1 example.com A
qiz verify --iterative example.com A -v
qiz trace example.com A
qiz whois 8.8.8.8

# 对自己的本地 DNS 服务器压测
qiz bench @127.0.0.1:5353 example.com A -c 100 -C 4
```

> [!NOTE]
> - 运行 `qiz` 或 `qiz -h` 查看普通查询帮助，运行 `qiz <子命令> -h` 查看子命令帮助。仅顶层 `qiz` 支持 `-V` / `--version`。
> - 首个参数若是子命令名，程序会执行该子命令。要查询同名域名，请在末尾加点，例如 `qiz trace. A`。
> - `diff`、`check`、`verify`、`trace`、`whois`、`bench` 作为首参数时视为子命令；查询这些字面域名时加尾点（如 `qiz trace. A`）。

<details>
<summary>查看本地 DNS 服务器的查询输出示例</summary>

例如，在本地测试服务器上运行 `qiz @127.0.0.1:5353 demo.test A` 得到以下结果。实际记录和耗时取决于服务器。

```text
demo.test. A -> NOERROR via 127.0.0.1:5353 UDP, 0 ms

Answers (1)
NAME        TTL  TYPE  VALUE
demo.test.  1m   A     192.0.2.1

Flags: response, recursion-desired, recursion-available
```

</details>

---

## DNS 查询

### 查询目标

默认查询类型为 `A`，类别为 `IN`。类型名和类别名不区分大小写。也可使用 0 到 65535 的十进制编号，前缀 `TYPE` 或 `CLASS` 可省略。例如，`-t HTTPS`、`-t TYPE65` 和 `-t 65` 等价。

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
| `@server`、`--server <server>` | 指定一台服务器，支持主机名、IP 或 URI，例如 `@host:53`、`@[::1]:53` |
| `-p, --port <port>` | 服务器地址未写端口时指定端口 |
| `-t, --type <type>` | 可重复指定或用逗号分隔（`-t A,AAAA`）。普通查询去重，`bench` 保留重复类型作为权重。 |
| `--class <class>` | 指定 DNS 类别 |
| `-r, --reverse <ip>` | 反向查询 IPv4 或 IPv6 的 PTR 记录，不再传入位置参数。 |
| `-f, --file <path>` | 从文件或标准输入（`-`）读取，每行 `name [type] [class]`，上限 1 MiB。忽略空行和以 `#` 开头的整行注释，不支持行尾注释。 |
| `--search` | 按 `ndots` 决定先查原名还是先尝试系统搜索域。收到 `NXDOMAIN` 后继续。默认关闭，末尾带点的域名和反向查询不展开。 |
| `--ndots <n>` | 搜索域展开的点号阈值（`0..15`，默认取系统配置或 `1`；隐式启用 `--search`） |
| `--no-idn` | 拒绝含非 ASCII 字符的域名。默认将 Unicode 标签转换为 Punycode，不执行完整的 IDNA2008 校验。 |
| `-h, --help` | 显示帮助 |
| `-V, --version` | 显示版本号（仅顶层 `qiz`） |

> [!NOTE]
> - 除标明可重复的选项外，每个选项只能使用一次。重复指定或组合不兼容的选项时返回 `2`。长短别名视为同一选项。短选项可以合并（`-4vj`），也可以紧跟参数值（`-tAAAA`、`-T=2s`）。
> - 使用 `--file` 时，不可再指定域名位置参数、`--class` 或 `--reverse`。若同时使用 `-t`，文件中每条查询只能写域名。

<details>
<summary>查看文件与标准输入的批量查询示例</summary>

```sh
cat > queries.txt <<'EOF'
# 每行指定一种记录类型
example.com A
example.org AAAA
example.net MX IN
EOF
qiz -f queries.txt -j
```

```sh
printf 'example.com\nexample.org\n' | qiz -f - -t A,AAAA
```

文件语法错误会在发出查询前报告行号并返回 `2`。批量查询中单项失败不影响后续查询。使用 `-j` 可按输入顺序查看域名、类型和错误信息。

</details>

### 协议与网络

| 参数 | 说明 |
|---|---|
| `-P, --protocol <p>` | 选择协议：`udp`、`tcp`、`dot`、`doh`、`doq` |
| `--udp`, `--tcp`, `--dot`, `--doh`, `--doq` | 协议快捷参数 |
| `-4, --ipv4`, `-6, --ipv6` | 强制 IPv4 或 IPv6 |
| `--bind <addr>` | 绑定本地源地址和可选端口（支持 `addr[#port]`、`ipv4:port`、`[ipv6]:port`） |
| `--proxy <socks5://[user:pass@]host:port>` | SOCKS5 代理，端口必填。UDP、DoQ 和 HTTP/3 要求代理支持 UDP ASSOCIATE。 |

**服务器 URI、默认端口与单独设置**

| URI | 协议 | 默认端口 |
|---|---|---:|
| `udp://host` | UDP | `53` |
| `tcp://host` | TCP | `53` |
| `tls://host` | DoT | `853` |
| `https://host/path` | DoH | `443` |
| `quic://host` | DoQ | `853` |

- URI 指定协议及默认端口。单服务器模式下，命令行显式指定的协议须与 URI 一致。
- 在 URI 后追加 `#选项=值&开关`。建议用引号包住整个参数，避免 shell 解释 `&`。选项值按 `%XX` 解码（`%26` 表示 `&`），`+` 保留原义。
  - **TLS（DoT / DoH / DoQ）** — `tls-server-name=<name>`、`tls-ca-file=<path>`、`insecure`
  - **DoH** — `http-version=<1.1|2|3>`、`http1`、`http2`、`http3`、`doh-method=<post|get>`、`doh-header=<name:value>`（可重复）
- 单服务器模式下，端口、路径和各单值选项只能在 URI 或命令行中指定一次。两处的 HTTP 请求头会合并，遇到同名请求头则报错，名称比较不区分大小写。诊断信息省略 URI 的 `#` 片段。

```sh
qiz diff '@https://dns.google/dns-query#http2&doh-method=get' \
         '@https://dns.google/dns-query#http3' example.com A
```

### DoH、DoT、DoQ 与 TLS

| 参数 | 说明 |
|---|---|
| `--doh-path <path>` | DoH 路径，必须以 `/` 开头，默认 `/dns-query` |
| `--doh-method <post\|get>` | DoH 请求方法，默认 `post` |
| `--doh-header <name:value>` | 所有 DoH 版本均支持，可重复指定。禁止设置 `Host`、`Content-Length`、`Content-Type`、`Accept` 等保留头及逐跳请求头。 |
| `--http-version <1.1\|2\|3>` | 显式指定 DoH HTTP 版本（`1` 等价于 `1.1`） |
| `--http1`, `--http2`, `--http3` | DoH HTTP/1.1、HTTP/2、HTTP/3 快捷参数 |
| `--tls-server-name <name>` | 指定 TLS SNI 与证书校验名 |
| `--tls-ca-file <path>` | 指定自定义 CA 证书文件 |
| `--insecure` | 跳过 TLS 证书校验（仅用于调试）。同时指定的 CA 文件不参与验证，`-v` 会在 stderr 提示。 |

- **协议选择** — 未指定协议且服务器地址不含协议时，任一 `--doh-*` 或 `--http*` 选项都会启用 DoH。
- **HTTP 版本** — 默认通过 ALPN 协商 HTTP/2 或 HTTP/1.1。使用 `--http3`、`--http-version 3` 或 URI 选项显式选择 HTTP/3。QUIC 失败时不会回退到 HTTP/2。
- **TLS 身份校验** — DoT、DoH 和 DoQ 默认对域名目标发送 SNI 并校验证书中的 DNS SAN，对 IP 目标校验 IP SAN 且不发送 SNI。可用 `--tls-server-name` 指定校验名称。普通 UDP 和 TCP 不接受 TLS 选项。

### DNS 标志与 EDNS

默认启用 EDNS 0，声明的 UDP 载荷大小为 1232 字节。收到 `BADVERS` 或 `FORMERR` 时不会自动关闭 EDNS 重试。

| 参数 | 说明 |
|---|---|
| `--no-rd` | 清除 RD（默认开启） |
| `--cd` | 设置 CD |
| `--ad` | 设置 AD |
| `--dnssec` | 设置 DO 位，请求 DNSSEC 记录 |
| `--no-edns` | 禁用 EDNS（默认开启） |
| `--bufsize <n>` | EDNS UDP 载荷大小，默认 `1232` |
| `--edns-option <code[:hex]>` | 追加原始 EDNS 选项，可重复指定，相同编号的选项也会保留。 |
| `--ecs <cidr\|ip\|0>` | 仅限 IN。未写掩码的 IPv4 和 IPv6 地址分别使用 `/24`、`/56`。`0` 表示请求不使用客户端子网。 |
| `--cookie[=hex]` | 自动生成客户端 Cookie。也可用 `--cookie=<hex>` 指定十六进制字符串，长度须为 16 或 32 至 80 之间的偶数。 |
| `--nsid` | 请求 NSID |
| `--padding <n>` | 填充 `n` 个零字节。UDP 查询填充后的报文大小不得超过 `--bufsize`。显式设置该值也会限制其他协议的填充后报文大小。 |

> [!NOTE]
> - `--no-edns` 不能与 `--dnssec`、`--ecs`、`--cookie`、`--nsid`、`--padding`、`--bufsize` 或 `--edns-option` 同时使用。
> - `--dnssec` 和 `--ad` 仅设置请求标志。要在本地验证签名，请使用 `qiz verify`。

### 输出、超时与重试

| 参数 | 说明 |
|---|---|
| `-s, --short` | 只输出应答区的记录值，不着色。与 `--json`、`--verbose` 互斥。 |
| `-j, --json` | 输出不带颜色的 JSON。若已知服务器 IP，则写入 `server.resolved_ip`。多类型和文件查询使用 `responses` 数组。 |
| `--color <auto\|always\|never>` | 控制所有子命令的终端着色（默认 `auto`：`stdout`/`stderr` 独立检测 TTY，遵循非空 `NO_COLOR` 与 `TERM=dumb`） |
| `-v, --verbose` | 显示 DNS 报头、各区段、EDNS、传输详情及十六进制报文。与 `-j` 合用时增加 `diagnostics`。 |
| `-T, --timeout <n><ms\|s\|m\|h>` | 每次网络尝试的超时时间，默认 `5s`，必须带单位，例如 `500ms`。系统主机名解析另计。 |
| `--retries <n>` | 首次尝试后的重试次数（0–255）。普通查询默认 2 次，`bench` 默认 0 次。 |
| `--no-tcp-fallback` | 禁用 UDP 响应 `TC=1` 时的自动 TCP 重试（默认开启，仅 UDP 有效） |

重试、TCP 回退和切换解析器可能延长总耗时。`check` 和 `verify` 还受整体截止时间限制。

**查询退出码** — 收到有效 DNS 响应（包括 `NXDOMAIN` 和 `SERVFAIL`）返回 `0`，查询失败或批量查询中任一项失败返回 `1`，参数或文件语法错误返回 `2`。

<details>
<summary>使用 jq 筛选 JSON 结果</summary>

```sh
qiz example.com -j | jq '{rcode: .response.rcode, ip: .server.resolved_ip, timing}'
qiz example.com -t A,AAAA -j | jq '.responses[] | {query, response, error}'
```

**查询成功不保证返回地址。** 脚本需要具体记录时，请检查 RCODE 和记录类型。以下过滤器仅在收到 `NOERROR` 且 Answer 中包含 A 记录时成功。

```sh
qiz example.com A -j | jq -e '.response | .rcode == "NOERROR" and any(.sections.answer[]; .type == "A")'
```

</details>

---

## 子命令

### `qiz diff` — 多服务器响应差异对比

并发比较至少两台服务器的响应。默认比较 RCODE 和规范化后的 Answer 记录，忽略顺序与 TTL。

- **普通地址**共享协议、TLS 和 DoH 设置。仅当所有地址都省略端口时才能使用全局 `-p`。
- **服务器 URI** 必须全部带协议。协议、端口、TLS 和 DoH 选项分别写入各 URI，不能再指定对应的全局选项或 `--no-tcp-fallback`。两种地址写法不能混用。

```sh
qiz diff @1.1.1.1 @8.8.8.8 example.com A
qiz diff @udp://192.168.1.1 @https://dns.google/dns-query#http2 example.com A
qiz diff @https://1.1.1.1/dns-query#http2 @https://1.1.1.1/dns-query#http3 example.com A
qiz diff @1.1.1.1 @8.8.8.8 example.com A --compare answer,flags --ttl-tolerance 10s --json
```

| 参数 | 说明 |
|---|---|
| `@server`、`--server <server>` | 至少指定两台服务器。每次比对一种记录类型，也可用 `-r` 进行反向查询。 |
| `--compare <section>` | 可重复或用逗号组合 `answer`（默认）、`authority`、`additional`、`flags`、`ttl`。`all` 仅包含前四项。 |
| `--ttl-tolerance <sec\|duration>` | 允许的 TTL 最大偏差，支持纯秒数或 `<n>[s\|m\|h\|d]`（隐式开启 `ttl` 比对） |

比较 TTL 时至少要选择一个记录区段。单独指定 `--compare ttl` 时默认选择 Answer。要比对全部内容及 TTL，可用 `--compare all,ttl`。

- 固定 `--bind` 端口时，UDP 和 TCP 各最多使用一个套接字。DoQ 和 HTTP/3 使用 UDP，SOCKS5 还需要 TCP 控制连接。省略源端口可避免冲突。
- 退出码 — 所有服务器响应一致返回 `0`，存在差异或任一查询失败返回 `1`，参数错误返回 `2`。

### `qiz check` — 域委派与权威 NS 健康检查

检查父区委派，逐一探测权威服务器的可达性、权威应答、NS 与胶水记录一致性、SOA 序列号、冗余度、TCP 和 EDNS 支持。

```sh
qiz check example.com
qiz check example.com --json
qiz check example.com --parent 192.5.6.30 --no-tcp-check -v
qiz check internal.example --root 10.0.0.53:5353
```

| 参数 | 说明 |
|---|---|
| `-R, --root <server>` | 自定义起始根服务器（`<ip\|host>[:port]`），可重复 |
| `--parent <server>` | 直接向父区权威服务器查询委派，跳过从根开始的查找。可重复指定。 |
| `--max-queries <n>` | 最大 DNS 请求数（含重试和 TCP 回退），默认 `128` |
| `--no-tcp-check` | 跳过对各权威 NS 的 TCP SOA 探测 |
| `--no-edns-check` | 跳过 EDNS0 兼容性探测 |

- `check` 自行安排 UDP、TCP 和 EDNS 探测。请用 `--root` 或 `--parent` 指定服务器及可选端口，不接受 `@server`、`--port` 或 `--protocol`。
- 不支持固定源端口。直连时若省略 `-4` 和 `-6`，则按 `--bind` 地址选择 IP 地址族。
- 请求预算或时间耗尽时，检查标为未完成。未探测的端点不计为不可达。缺少胶水记录验证依据时报告警告。TCP 检查要求返回目标区的权威 SOA。
- 退出码 — `PASS` 或 `WARN` 返回 `0`，出现 `FAIL`、检查未完成或运行错误返回 `1`，参数错误返回 `2`。

### `qiz verify` — 本地 DNSSEC 链验证

在本地验证 `IN` 类别的 DNSSEC 信任链，默认使用内置 IANA 根信任锚。默认模式通过任一支持的 DNS 协议向递归解析器获取记录（`RD=1`、`CD=1`、`DO=1`）。使用 `--iterative` 可直接通过 UDP 或 TCP 查询权威服务器（`RD=0`）。

```sh
qiz verify @1.1.1.1 example.com A
qiz verify @https://1.1.1.1/dns-query example.com AAAA -v
qiz verify @tls://1.1.1.1 dnssec-failed.org A --json
qiz verify --iterative example.com A -v
qiz verify --iterative --root 10.0.0.53:5353 internal.example A --no-default-anchors --trust-anchor-file bind.anchors
```

| 参数 | 说明 |
|---|---|
| `-i, --iterative` | 从根权威服务器直接迭代解析并验证（仅 UDP/TCP，与 `@server`/`--server`、`--port`、TLS/DoH 互斥） |
| `-R, --root <server>` | 配合 `--iterative` 指定自定义起始根服务器（`<ip\|host>[:port]` 或 `[ipv6]:port`），可重复 |
| `--trust-anchor <record>` | 内联自定义 `DS` 或 `DNSKEY` 信任锚，可重复 |
| `--trust-anchor-file <path>` | 从标准文本 `DS`/`DNSKEY`、BIND 9 `trust-anchors` 或 IANA `root-anchors.xml` 加载信任锚（上限 1 MiB），可重复 |
| `--no-default-anchors` | 禁用内置 IANA 根信任锚（须至少提供一个自定义锚） |
| `--verify-time <time>` | 仅调整 RRSIG 校验时间。支持 UTC ISO 8601、`YYYYMMDDHHMMSS`、Unix 秒数及 `-1h`、`+2d` 等相对时间。 |
| `--max-queries <n>` | 单次验证最大 DNS 请求数（含重试与 TCP 回退），默认 `64` |

**退出码：**

| 退出码 | 含义 |
|---:|---|
| `0` | `SECURE` 或已证明未签名的 `INSECURE`（含 `SECURE + NXDOMAIN`/`NODATA`） |
| `1` | `BOGUS`、`INDETERMINATE` 或运行时/预算错误 `ERROR` |
| `2` | 参数非法/冲突或信任锚配置错误 |

> [!NOTE]
> - 自定义信任锚按最长区域后缀匹配。验证失败时不会改用上级或根信任锚。
> - 查询信任链中的 DS 和 DNSKEY 时不携带 ECS，包括原始 EDNS 选项 8。
> - `verify` 要求启用 EDNS，由程序设置 RD、CD、AD 和 DO。每次仅支持一种记录类型，不支持 `--short` 和 `--file`。

### `qiz trace` — 迭代追踪

通过 UDP 或 TCP 逐级追踪委派，默认从内置根服务器开始。可重复使用 `-R, --root <host>[:port]` 指定起点，带端口的 IPv6 地址写成 `[ipv6]:port`。迭代请求清除 RD，启用 EDNS 时设置 DO。追踪过程展示 DNSSEC 记录，不验证签名。

```sh
qiz trace example.com A
qiz trace example.com A --json
qiz trace example.com AAAA --tcp --max-queries 32
qiz trace internal.example A --root 10.0.0.53 --root 10.0.0.54:5353
qiz trace -r 1.1.1.1 --verbose
```

- `--max-queries` 默认 `64`，重试和 TCP 回退均计入请求总数。使用 `--json` 查看每一跳的结构化结果。
- 缺少可用的胶水记录时，若指定了自定义根，qiz 会从这些根迭代查询 NS 地址。使用内置根时，qiz 会借助系统解析器补查（`RD=1`）并在输出中注明。直连回环解析器时，本次补查会解除非回环源地址及端口绑定。
- 超时或收到 `FORMERR`、`SERVFAIL`、`NOTIMP`、`REFUSED` 时，尝试下一台名称服务器。
- 默认不跨区追踪 CNAME。使用 `--follow-cname` 可对目标名称重新发起迭代查询并检测循环。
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

- 默认依次尝试 ARIN Bootstrap → RDAP.org → RDAP.net。使用 `--rdap-base <https-url>` 可直接指定服务。
- 每个服务默认超时 `3s`，包含重定向耗时，可用 `-T, --timeout` 调整。支持 `-4`、`-6`、`--bind`、`--proxy`、`--tls-ca-file`、`--insecure` 和 `--no-idn`。不接受 DNS 服务器选项和 `--retries`。
- 查询成功时，`-j` 输出原始 RDAP JSON。用 `-v` 查看公告和链接，或用 `-jv` 在出错时查看各次请求的详情。
- 退出码 — 查询成功返回 `0`，未找到记录、服务或网络故障返回 `1`，参数错误返回 `2`。

### `qiz bench` — 轻量压测

对一台 DNS 服务器测量吞吐量和延迟。请使用自有或获准测试的服务器。以下示例假设本地 DNS 服务监听 5353 端口。未指定目标时，UDP 和 TCP 使用系统配置的第一台 DNS 服务器。

```sh
qiz bench @127.0.0.1:5353 example.com A -c 100 -C 4
qiz bench @127.0.0.1:5353 example.com -d 10s --rate 20 --warmup 1s --progress
qiz bench @127.0.0.1:5353 -f queries.txt --file-mode random --seed 7 -c 100 \
  --fail timeout,network --jsonl results.jsonl -j
```

| 参数 | 说明 |
|---|---|
| `-c, --count <n>` | 目标查询数，默认 `1000`（与 `--duration` 互斥） |
| `-d, --duration <n><ms\|s\|m\|h>` | 按时长压测，必须带单位（如 `30s`、`5m`） |
| `-C, --concurrency <n>` | 最大并发查询数，默认 `1` |
| `--rate <qps>` | 限制每秒发起的查询总数，默认不限速。 |
| `--connections <n>` | 协议连接或会话池大小，默认按并发与协议自动缩放 |
| `--warmup <n\|duration>` | 在正式压测前执行的预热查询数或时长（不计入 `--count`/`--duration` 与统计） |
| `-f, --file <path>` | 文件和标准输入规则与普通查询相同。搭配 `-t` 时，所有行都只能写域名。 |
| `--file-mode <cycle\|random>` | 需指定文件。默认顺序循环，也可随机有放回抽样。 |
| `--shuffle` | 选择前打乱一次文件行序，须指定 `--file`。 |
| `--random-label <1..63>` | 在域名前加一个指定长度的随机标签，与 `-r` 互斥。 |
| `--seed <n>` | 须搭配 `--file-mode random`、`--shuffle` 或 `--random-label` |
| `--progress` | 定期向标准错误输出进度 |
| `-v, --verbose` | 显示配置和各类错误计数。与 `-j` 合用时输出 `bench.diagnostics`。 |
| `--fail <condition>` | 失败判定条件（可重复或逗号分隔）：`timeout`、`network`、`rcode`、`negative`、`idmismatch`、`validation`、`all`、`any` |
| `-j, --json` / `--jsonl <path>` | 前者输出汇总，后者将每次正式测量写为一行 JSON。首次写入时覆盖原内容。输出与查询输入或 CA 文件不能指向同一文件，包括硬链接。 |

**关键行为：**

- 默认重试 `0` 次。固定源端口时须指定 `--connections 1`，或使用默认连接池且并发度为 1。压测不支持 `--proxy`、`--short`、`--search` 和 `--ndots`。
- DoH 默认协商 HTTP/2 或 HTTP/1.1。ALPN 探测失败时终止压测。JSON 中的 `bench.server.http_version` 显示实际版本。使用 `-jv` 可通过 `bench.diagnostics.execution` 查看执行模式。
- `--fail negative` 统计 `NXDOMAIN` 和 `NODATA`。对完整的 `NOERROR` 响应，若没有所查类型的记录且 Authority 中有 SOA，或 Answer 为空且 Authority 中无 NS，则计为 `NODATA`。仅包含 NS 委派的响应不计入。
- `--fail rcode` 匹配所有非零 RCODE。一次 `NXDOMAIN` 响应同时计入 `success`、`rcode_error` 和 `negative`。`--fail all` 与 `--fail any` 均启用全部条件，命中任一条件时在测量结束后返回 `1`。
- 重复的类型表示权重，例如 `-t A,A,AAAA` 每轮安排两次 A 查询和一次 AAAA 查询。
- 同一输入和 `--seed` 下，不同并发度、预热设置的正式测量按 JSONL `token` 复现随机行和随机标签。完成顺序、限时测试的总请求数可能不同。
- `--connections` 大于 `--concurrency` 时，程序向标准错误输出提示。多路复用模式将连接数限制在并发度以内，串行和工作线程池模式则轮流使用配置的连接。
- 正式测量时按 `Ctrl+C` 停止发起新查询，输出部分汇总（JSON 中 `bench.interrupted` 为 `true`），退出码为 `130`。再次发送信号会立即终止进程。
- `qps` 统计每秒有效响应数，包括 `NXDOMAIN` 和 `SERVFAIL`。`attempt_qps` 统计每秒完成的查询数（成功和失败之和），重试不单独计数。没有有效响应时返回 `1`。

<details>
<summary>查看延迟百分位与 JSON Lines 示例</summary>

延迟百分位由固定内存直方图估算。第二条命令筛选上方示例生成的 `results.jsonl` 中的失败记录。

```sh
qiz bench @127.0.0.1:5353 example.com -c 100 -j | jq '.bench | {qps, p95_ms, failed}'
jq 'select(.ok == false) | {token, name, error}' results.jsonl
```

</details>

---

## 预编译发布包

前往 [GitHub Releases](https://github.com/opswill/qiz/releases) 下载对应平台压缩包及 `SHA256SUMS`。每个平台只发布一个 `ReleaseFast` 压缩包，文件名不带优化模式后缀。

```sh
# 校验并解压示例（以 Linux x86_64 musl 为例）
sha256sum --ignore-missing -c SHA256SUMS
tar -xzf qiz-linux-x86_64-musl.tar.gz
./linux-x86_64-musl/qiz --version
./linux-x86_64-musl/qiz example.com
```

将解压出的目录加入 `PATH` 后即可在任意目录运行 `qiz`。在 PowerShell 中请用引号包住以 `@` 开头的参数。

<details>
<summary>查看 macOS 和 Windows 安装命令</summary>

**macOS** — Intel 机型请将两条命令中的 `aarch64` 换成 `x86_64`。

```sh
tar -xzf qiz-macos-aarch64.tar.gz
./macos-aarch64/qiz --version
```

**Windows PowerShell**

```powershell
tar -xzf qiz-windows-x86_64.tar.gz
.\windows-x86_64\qiz.exe --version
```

</details>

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

# 打包前先构建对应目标的依赖
zig build deps -Dtarget=x86_64-linux-musl
zig build package -Dtarget=x86_64-linux-musl -Doptimize=small
```

在 Unix 系统上，本机构建完成后运行 `./zig-out/bin/qiz --version`，Windows 下运行 `.\zig-out\bin\qiz.exe --version`。压缩包和校验文件生成在 `releases/`。

<details>
<summary>更多构建命令与依赖环境变量</summary>

```sh
zig build run -- @1.1.1.1 example.com A
zig build deps -Dtarget=x86_64-windows-gnu
zig build deps-fingerprint -Dtarget=x86_64-windows-gnu
zig build deps-verify -Dtarget=x86_64-windows-gnu
zig build doctor
```

- 仅在需要更新依赖版本时运行 `zig build deps-resolve`，检查锁文件变更后再抓取源码。
- `zig build clean` 删除构建输出及本地缓存。`clean-deps` 删除依赖构建目录和安装目录。`clean-all` 删除全部生成目录。
- `deps-fetch` 读取 `deps.lock`。`deps` 只使用本地锁定源码构建。依赖指纹变化后须重新构建。
- `-Ddeps-path` 覆盖当前目标的 `deps/install/<triple>` 路径。使用 `deps-verify` 离线校验现有安装。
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

可重复使用 `-Dtest-filter=<substring>` 筛选测试，用 `-Dtest-timeout=<seconds>` 调整默认的 300 秒超时。`test-all` 包含公网测试。
