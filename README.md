# Gemini Region Access Troubleshooter

[English documentation](README.en.md) · [Codex 技能](SKILL.md)

**TUN 已开启，Google 账号订阅有效、归属地区也符合要求，但 Gemini 仍不可用？** 本项目帮助定位断在 DNS、代理连接、TLS、登录还是地区资格。它提供无凭据 HTTPS 探测、Mihomo 实时路由核查，以及面向 Gemini for Mac 和 Google Antigravity CLI（`agy`）的本地日志审计。支持 macOS 和 Linux。

## 先按症状定位

| 现象 | 优先核对 |
| --- | --- |
| 浏览器和客户端都超时、`EOF` 或 TLS 失败 | 检查当前网络、TUN 规则和目标域名的连接记录，再对比一次相同路由下的 HTTPS 探测 |
| 网页能用，Gemini for Mac 或 `agy` 失败 | 检查登录的账号、实际失败的 API 域名，以及桌面端和终端进程各自命中的代理规则 |
| 已认证日志有 `403`、`LOCATION_NOT_ELIGIBLE` 和 `Detected location: CN` | Google 的这次请求按 `CN` 被拒绝。核查事发时对应主机、进程、域名的实际出口，再核对该产品的资格要求 |
| 返回 `User location is not supported for the API use`，没有明确国家码 | 按地区限制错误复核请求上下文；缺少国家码时地区未知 |
| 只有普通 `403`、`401`、`429` 或 `5xx` | 分别检查权限、认证、额度及服务状态。仅凭状态码无法确定地区 |
| 对话能用，下载更新失败 | 单独检查下载域名。通知、模型服务和下载可能走不同代理规则 |

TUN 的开关只表示配置已启用。分流规则、进程或路由排除、其他 VPN、DNS、IPv4/IPv6 和故障后回退都会影响具体连接。某一次外部 IP 查询只反映那次查询的出口。地区拒绝也不能单独证明账号被封或判定拒绝发生在哪一段网络。代理规则的匹配与优先级可对照 [Mihomo TUN](https://wiki.metacubex.one/en/config/inbound/tun/)、[路由规则](https://wiki.metacubex.one/en/config/rules/)、[DNS 文档](https://wiki.metacubex.one/en/config/dns/)。

第三方 GeoIP 显示支持的国家时，Google 的已认证请求仍可能返回地区限制。分别记录检测来源、IP 地址族、实际客户端、所用模型及该请求的响应。比较其他已授权线路时，按实际请求验证，切换后回读策略并复测；节点测速成功和 HTTP 404 只说明对应探测的连通性。

网页测速遇到重定向时，查看跳转目标和最终响应。Google 的 `/sorry/` 路径可能要求额外验证，应将网页状态单独报告。已认证模型返回成功，也只说明该次模型调用成功。若测试使用临时日志，先读取并概括拒绝原因，再按临时目录的生命周期清理，避免丢失排查证据。

## 快速开始

需要 Python 3.9+。网络探测需要 `curl`，日志清理需要 `lsof`。从仓库根目录运行。

```bash
git clone https://github.com/Chemwzd/gemini-region-access-troubleshooter.git
cd gemini-region-access-troubleshooter

# 先从可见日志找过去 24 小时的证据
python3 scripts/audit_logs.py --hours 24

# 检查当前系统路由下 Antigravity 的 HTTPS 连通性
python3 scripts/probe_network.py --group antigravity
```

### 1. 核对资格和登录对象

用同一账号对照故障发生在哪个入口。Gemini 网页、Gemini for Mac、Antigravity 和 Gemini API 各有独立的地区、账号类型或组织要求。付费订阅能说明订阅状态，地区资格仍以对应产品的说明为准。账号关联国家信息有误时，通过 Google 官方流程更正。

- [Gemini 网页可用地区](https://support.google.com/gemini/answer/13575153)
- [Gemini for Mac 使用要求](https://support.google.com/gemini/answer/17011627)
- [Antigravity 地区与账号要求](https://antigravity.google/docs/faq)
- [Gemini API 支持地区](https://ai.google.dev/gemini-api/docs/available-regions)
- [Google 服务条款与关联地区](https://policies.google.com/terms) · [Antigravity CLI 官方排查](https://antigravity.google/docs/cli/troubleshooting)

### 2. 对比实际网络路径

```bash
python3 scripts/probe_network.py --group web
python3 scripts/probe_network.py --group antigravity
python3 scripts/probe_network.py --group updates
python3 scripts/probe_network.py --group api

# 端口是示例，替换成已经运行的本机 HTTP 或 mixed-port
python3 scripts/probe_network.py --group antigravity --proxy-port 7890

# 仅在确实需要比对 IP 协议时执行
python3 scripts/probe_network.py --group antigravity --family ipv4
python3 scripts/probe_network.py --group antigravity --family ipv6
```

默认测试系统路由，忽略 shell 代理变量与 curl 用户配置，仍受当前 TUN 路由约束。指定 `--proxy-port` 时，探测使用已有的 `127.0.0.1` HTTP 代理。两个模式均保持 TLS 验证，向固定 Google 域名发出无认证 HEAD 请求，丢弃响应正文，也不跟随重定向。

- **`https_reply`** 表示 HTTPS 服务器作出了响应。公开路径返回 `403`、`404` 或 `405` 仍可说明连通性，账号资格需要看实际认证请求。
- **`dns_failed`、`proxy_rejected`、`timeout`、`tls_handshake_failed`** 指向不同故障阶段。JSON 只报告域名、阶段、状态码和 curl 计时。使用本机代理时，前段 DNS/TCP 计时可能对应代理本身。
- 在 Clash Verge、Mihomo 或你的代理客户端的连接列表里，找到**同一时间、同一进程、同一域名**的请求，记录命中规则和选中的出站。更早的请求需要当时保留的连接记录。探测器的结果描述当前连接。
- 若探测能连、登录请求仍失败，优先看下一节的客户端证据。若多个独立 Google 域名持续失败，按网络管理要求检查代理与 TLS 配置，并从小范围比对开始。

| 比对结果 | 下一步 |
| --- | --- |
| 系统路由失败，本机代理探测成功 | 查看实际进程是否被 TUN 捕获，并检查该域名有没有落入意外的 `DIRECT`、`REJECT` 或排除规则。修正对应规则后复测同一 Google 域名 |
| IPv4、IPv6 的结果不同 | 检查两种地址族的 DNS 响应和出口是否都在预期路由内。用失败域名复测，保留原本需要的内网或 VPN 例外 |
| 仅报告证书或 TLS 错误 | 先核对系统时间、客户端版本和网络要求的证书链。保持 TLS 校验，向网络管理员核实是否有合法的 HTTPS 检查或代理策略 |
| 同一已认证请求持续发生地区拒绝 | 用实际客户端复现，记录时间、服务端状态和检测地区。核对官方支持资格后，通过 Google 的账户地区更正或产品支持渠道处理 |

### Mihomo 全局出口与 DNS

**TUN、Global 模式、`GLOBAL` 组的最终选择是三个独立检查项。** 切到 Global 后，`GLOBAL` 仍可能选中 `DIRECT`，也可能指向一个嵌套的自动选择组。先选定已验证的代理节点，再切模式。以下检查只读取已有的本地控制器。 [Mihomo 运行模式与选择缓存](https://wiki.metacubex.one/en/config/general/) · [控制器 API](https://wiki.metacubex.one/en/api/)

```bash
# 把 9090 换成当前回环控制器的端口。需要认证时使用隐藏输入。
python3 scripts/audit_mihomo.py --port 9090 --ask-secret --show-names

# 若客户端只启用了 Unix 套接字，填写自己的本地路径。
python3 scripts/audit_mihomo.py --socket /path/to/mihomo.sock

# 先开始采样，在另一终端执行下方的 Google 和出口检测。
python3 scripts/audit_mihomo.py --port 9090 --ask-secret --seconds 10 \
  --expected-node "Example Japan node" --changed-at 2026-01-15T09:00:00+09:00
python3 scripts/probe_network.py --group antigravity --family ipv4
curl -q -4fsS --proxy '' --noproxy '*' --max-time 8 \
  https://www.cloudflare.com/cdn-cgi/trace | awk -F= '$1=="loc" {print $2}'
```

控制器令牌也可通过本地的 `MIHOMO_CONTROLLER_SECRET` 环境变量提供。脚本只使用回环 HTTP 或指定的 Unix 套接字，不跟随重定向。默认输出范围包括模式、选择链类型、已观察的目标域名和连接计数。`--show-names` 仅供本机查看实际节点名。

- 用 `global_selection_at_start` 确认最终出站类型和是否存在动态组。`GLOBAL` 选择只有在实时模式为 `global` 时才决定全局出站。用 `observed_target_connections` 核对 Google 与出口测试是否都命中同一个已验证节点。节点名称中的国家只是标签。
- 切换前建立的公网 `DIRECT` 连接可能一直保留到应用重连。将示例中的 `--changed-at` 换成实际切换时间并带上时区，`public_direct_by_start` 会区分切换前、切换后及时间未知的连接。先核对证据，再等待应用重连，或经授权只结束已确认的旧公网直连。Fake-IP、缺失地址和没有对应样本的情形应保留为未知。
- 公网 DNS 可能使用独立于全局代理的解析链。把普通公网 DoH 上游及相应的 `nameserver-policy`、`fallback` 指向已选代理，例如带 `#GLOBAL` 的 HTTPS 上游。为节点域名保留可独立访问的 `proxy-server-nameserver`，避免建立代理前的解析循环。保留内网分流和管理链路。 [DNS 上游路由与节点启动解析](https://wiki.metacubex.one/en/config/dns/)
- 先备份当前配置，验证新配置，再重载并复测管理链路、普通 DNS 和公网出口。重载或切换订阅后，重新读取实时模式和节点选择。Clash Verge Rev 的扩展配置可能整体替换 `dns`，合并示例时应保留自己的私有域名策略和 TUN 例外。 [脱敏 YAML 示例](examples/mihomo-global-dns.example.yaml) · [Clash Verge Rev 合并规则](https://www.clashverge.dev/guide/extend.html)
- IPv4 和 IPv6 分别测试。某一协议探测失败只说明当次没测通，无法得出其出口国家。公网抽测和 Mihomo 连接样本也无法覆盖管理 VPN、节点启动解析或其他网络命名空间。

### 3. 解读本地日志

```bash
python3 scripts/audit_logs.py --scope cli --region CN --hours 24
python3 scripts/audit_logs.py --scope desktop --hours 24 --show-paths
```

| 项目 | 含义 |
| --- | --- |
| `matches` | 有匹配的 Google API、请求操作、拒绝状态、地区原因及单一检测地区的记录 |
| `review_needed` | 存在地区拒绝标记，证据不足或存在冲突，需在本机查看上下文 |
| `coverage` | 实际识别的文件、记录数、窗口内第一条和最后一条。文件为空、格式不兼容或保留期不足时，结论仅覆盖可见数据 |
| `skipped` | 没有标准日志、权限不足、仍在写入、链接或其他安全核验失败的文件 |

默认读取 `~/.gemini/antigravity/log/` 和 `~/.gemini/antigravity-cli/log/` 下标准的日期日志，并检查客户端目录中的普通 `cli.log`。可用 `--gemini-dir` 指向同一结构的其他根目录。Gemini 网页、普通 Gemini CLI（`gemini`）、Antigravity IDE 的其他日志格式不在该解析器覆盖范围。远程主机应在远端以日志所有者身份运行，时间按远端当地时区解释。

`USER_LOCATION_NOT_SUPPORTED_TEXT` 表示日志中出现确切的地区不支持原文。即使缺少国家码或其他结构化字段，它也会进入 `review_needed`，需要结合本机上下文判断；此类待复核记录不会被 `--apply` 自动删除。超时、EOF、429 和任务文本中的国家简称不能单独作为地区拒绝证据。

### 4. 可选清理与备份

清理用于维护本地诊断日志。Google 侧的地区判定与账号资格仍以其服务端为准。

以下为示例时间。先用不带 `--apply` 的命令核对完全相同的客户端、地区和窗口，随后再执行第二条。`--until` 为不包含的上界。只指定 `--until` 时核查此前 24 小时，可用 `--hours` 改变长度。

```bash
python3 scripts/audit_logs.py --scope cli --region CN \
  --since 2026-01-15T09:00:00 --until 2026-01-16T09:00:00 --show-paths

python3 scripts/audit_logs.py --scope cli --region CN \
  --since 2026-01-15T09:00:00 --until 2026-01-16T09:00:00 --show-paths --apply
```

工具先把原始文件和 SHA-256 清单写入私有备份目录，再原子替换日志。默认备份根目录为 `~/.local/state/gemini-region-access-troubleshooter/`。它只清理确证的完整记录。活动日志、链接、非当前用户所有的文件、扫描中发生变化的文件均跳过。Docker 挂载告警只有在 Linux 挂载信息确认其设备与日志设备不同时才会被忽略，其他告警仍阻止改写。

操作后重跑首条命令复查。需要恢复时，先确认客户端已停写，检查现文件与 `manifest.json` 的 `cleaned_sha256` 一致、备份与 `original_sha256` 一致，再从备份覆盖对应文件。存在新写入时先保全现文件，再手工合并。私有备份含原始日志，应像原日志一样保管。

排查全部留存日志时，保留 `--until`，将 `--since <时间>` 换成 `--all`，并按首查确认的地区代码逐一处理。复查应区分已有日志归零与切换后新的认证结果。一次启动未记录地区拒绝，仍需实际模型调用才能确认服务恢复。

## 安装为 Codex 技能

```bash
skill_dir="${CODEX_HOME:-$HOME/.codex}/skills/gemini-region-access-troubleshooter"
mkdir -p "$skill_dir"
cp -R SKILL.md README.md README.en.md agents scripts examples "$skill_dir/"
```

在新会话里使用 `$gemini-region-access-troubleshooter`，例如「诊断本机 TUN 已开但 `agy` 无法访问的问题，先检查最近 24 小时的证据」。脚本也可以脱离 Codex 直接运行。

## 隐私、测试和反馈

- 日志审计器在本机运行，默认省略绝对路径和原始日志行。路由核查器只读取本地控制器。HTTPS 探测器只访问预设 Google 域名。这些脚本均无遥测或日志上传。
- 提交问题时，只提供系统和客户端版本、失败类别、Google 域名以及经过脱敏的状态与原因。原始日志、备份、完整路径、截图中的账号和订阅地址应保存在本机。
- 回归测试使用临时目录中的合成日志，离线运行，并在 macOS 与 Linux 上执行。

```bash
python3 -m unittest discover -s tests -v
```
