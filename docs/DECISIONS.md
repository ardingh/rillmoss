# 个人决定与打底调整

2026-10-15 双版本决定：基础版继续使用 `rillmoss.conf` 原地址及原策略；新增 `rillmoss-ad.conf`，仅在同轮已验证的基础版上加入 anti-AD。现有 Claude、OpenAI、Muse、住宅检测规则及个人例外完整前置，保留所有基础规则及相对顺序。广告名单不能改写分组、节点绑定、DNS、Host、Google 重写或 MITM。两个版本分别固定自己的 `update-url`，不添加解密或远程脚本。

去广告以现有分流有效为优先：排除覆盖基础规则已有域名探针和已验证目标的广告后缀，也排除现有明确直连范围与住宅范围内的新广告域名；通用 `.cn`、GeoIP 与 FINAL 属于兜底，不作为整片放行依据。广告规则只插入个人规则之后、普通来源之前。再次运行原有住宅、核心目标和全部直连保护检查，并核对全部基础域名探针首匹配未变；冲突由广告补充退让，不放宽基础检查。这意味着部分与现有明确路由冲突的广告会保留原出口，不能承诺完整采用 anti-AD 的每一条拦截。

先完成基础版，再单独抓取固定提交的 anti-AD 规则和许可、生成和校验去广告版。基础失败不接触广告源、不更新两个成品；广告失败时允许已验证的基础版更新，保留上一份完整去广告版及它当时的完整基础快照，记录失败并让每日任务标红。两者通过时在同一 Git 提交发布。`policy/adblock.json` 单独保存已批准来源、数量基线和优先策略；不将 anti-AD 加入基础版的 35 个来源。

以下是生成器的输入约束，不由每日上游更新覆盖。打底是 LOWERTOP 的 `lazy_group.conf`；具体版本见 `snapshot/manifest.json`。

| 分类 | 保留 / 修改 / 替换 / 删减 |
|---|---|
| R01 苹果 | 保留完整 Apple 列表并固定 DIRECT；补充 Apple / iCloud / CloudKit 同步域名，`humb.apple.com` 明确直连。Apple 原始列表仍在原来的相对位置，只有明确核心例外前置。普通 Siri、听写、搜索不再进入混合 AI 分组。 |
| R02 OpenAI | 替换混合 AI 入口：仅提取打底 AI 文件的 ChatGPT 段，合并 ACL4SSR OpenAi.list，并纳入个人确认的 `oaistatsig.com`、`workos.com`、`workoscdn.com`、`authkit.app` 后缀；统一 OpenAI 住宅分组，覆盖 ChatGPT / OpenAI / Codex 共用端点。 |
| R02 Claude | 新增独立住宅分组。只采用指定页面的类型前缀规则块中的域名规则，并纳入个人确认的 `claude.app`、`hcaptcha.com` 后缀；采用已审核的官方入站 IPv4 `160.79.104.0/23`、`153.61.224.0/22` 与 IPv6 `2607:6bc0::/48`，加 `no-resolve`。 |
| Muse | 独立住宅分组，覆盖 `muse.ai`、`metaaivm.com`、`meta.ai`、`metaaiusercontent.com`、`ecto1usercontent.com`、`meta-agents-apps.workers.dev`、`meta.com`、`facebook.com`、`instagram.com`、`fbcdn.net`、`facebook.net`、`fbsbx.com`、`cdninstagram.com`、`igcdn.com`、`instagr.am`、`threads.net`、`threads.com`、`messenger.com`、`fb.com`、`fb.me`、`m.me`、`tfbnw.net` 及其子域；放在 Claude / OpenAI 之后、普通底座之前。 |
| Claude Check 检测 | 恢复旧规则的 `DOMAIN,api64.ipify.org,V3 Static Residential` 精确前置例外；只改变此检测域名，其他 ipify.org 域名仍按通用规则分流。个人输入保存为 `claude_check_probe`，本次不改 Claude Check 配置。 |
| R03 同花顺 | 补充原始 12 条 DIRECT；不因父域覆盖删掉子域条目。 |
| R04 懂球帝 | 补充 `DOMAIN-KEYWORD,apimg.qunliao.info,REJECT` 作为去广告起点。后续按广告和正常内容实测增补，不承诺单条规则去尽全部广告。 |
| R05 国内 | 沿用打底国内专用、通用 China、GEOIP CN；哔哩哔哩固定 DIRECT。重点名单保存在 personal.json，第一版不为每个应用添加独立来源。 |
| 海外服务 | 保留 YouTube、Netflix、Disney、HBO/Max、Spotify、Telegram、PayPal、Twitter、Amazon、GitHub、Microsoft、Google、TikTok，策略归并为Overseas。 |
| 游戏 | 保留 Sony、SteamCN、Game；删除被 Game 覆盖的 Nintendo、Epic、Steam 独立引用。SteamCN 仍代理。 |
| 字节跳动例外 | `bytedapm.com` 及子域明确代理，早于国内通用规则；`snssdk.com` 及子域直连，移除代理侧重复。 |
| 策略组 | 删除地区测速组与合并后的服务组，只保留 Overseas、OpenAI、Claude、Muse 四个精确绑定的固定 select 组。 |
| Google 重写 | 原样保留 g.cn / google.cn → google.com 两条重写，以及 `hostname = *.google.cn`。不添加证书或解密开关。 |

AI 规则先于普通 Apple 与通用国内规则；`humb.apple.com` 例外更早。其余保留来源按打底相对顺序展开。一般精确重复仍只保留最先的一条，不做父域压缩；OpenAI / Claude 之间的共享条目例外，两组分别保留独立副本，各组内仍精确去重。当前匹配顺序为 Claude 在前，共享条目优先命中 Claude；OpenAI 的独立副本完整保留。共享认证、监控、客服等依赖被其他应用使用时也走住宅。

OpenAI 不把官方允许列表当作第三个自动来源，不加入 `humb.apple.com`（早先暂缓的 WorkOS 与 `oaistatsig.com` 已于 2026-12-15 经用户确认纳入个人后缀）。Claude 保留 `datadog`、`sift` 关键词，不转换页面说明、NTP 建议、较宽网段或 ASN。官方入站网段发生变化时停止更新，交由核对。

保留已选 DNS、系统备用 DNS、Apple / iCloud 系统 DNS 指定及下列行为：

```ini
dns-direct-fallback-proxy = true
ipv6 = true
prefer-ipv6 = false
udp-policy-not-supported-behaviour = REJECT
block-quic = all-proxy
close-if-proxy-chain-missing = true
```

最后一项是新增的中转缺失保护，不能替代住宅节点本身异常的实际验收。未知的新 AI 端点仍可能没有被静态列表覆盖，必须在真实功能测试中核对。

2026-09-13：用户确认将境外策略组名称统一改为 `Overseas`。所有规则引用与 FINAL 同步改名，仍绑定原普通 V3；分流顺序、目标、节点及住宅策略不变。

2026-09-14（第一阶段，后续顺序决定见下）：补齐 Claude 的 sentry.io、intercom.io、intercomcdn.com 三条独立规则。policy/personal.json 的 claude_required_rules 固定已审阅的 19 条域名及关键词规则；缺失时停止生成，不能以 OpenAI 仍有同类规则判为完整。仍从既定网页来源更新，不新增来源、ASN、NTP 或扩大 IP 段。本次仅完善规则内容，尚未调整匹配顺序：anthropic.auth0.com、events.statsigapi.net 和共享服务仍先命中 OpenAI。两组独立内容不等于共享域名能按调用应用区分出口；优先级调整需另作决定。

2026-09-14（最终决定）：用户采纳 Claude 规则前置，并要求 OpenAI / Claude 两套独立、不互相补齐。policy/personal.json 的 ai_rule_order 固定为 Claude、OpenAI；claude_required_rules 保留 19 条域名/关键词，openai_required_rules 保留 25 条已审阅规则，另保留官方 Claude 入站 IP 校验。两组分别保留所有来源规则，组内去重、组间不去重；任何一组缺失规则均停止生成，即使另一组仍能匹配该域名。验证分别移除另一组来源后剩余组的目标仍归本组，并核对合并配置的 Claude 优先级及 OpenAI 核心端点。共享域名优先归 Claude，也适用于 OpenAI 发出的同域名请求；这是用户接受的域名优先级取舍，不承诺按应用隔离。节点绑定、其他规则、DNS、NTP、ASN 与 IP 范围不变。

2026-09-30：修复直连规则被宽泛代理规则抢先匹配的问题，并保护每日生成。用户明确要求 Claude 内容不变；Claude / OpenAI 的内容、优先级和精确节点绑定保留。新的个人直连例外放在两组 AI 之后，遇到 AI 冲突停止生成并说明冲突，不通过提高 DIRECT 优先级覆盖 Claude。

- `direct_routing.priority_rules` 前置 59 条规则：51 条原 Apple 来源的具体 CDN 域名表达式、补充 Apple 已有关键词覆盖的 `apple.com.akadns.net` 子域、2 条 qingmail 后缀、4 条原 Lan 来源规则，以及 `DOMAIN,h-adashx.ut.hzshudian.com`。共享的 `akadns.net`、`edgesuite.net`、`crashlytics.com` 沿用原分类；不把整个共享 CDN 直连。
- `direct_routing.domestic_targets` 为原 28 个重点 App 加盒马保存 56 个已核对的核心直连域名。校验主域、子域探针及代理侧的具体子域，不能仅靠 App 名称或条数判断正确。
- 全部选定 DIRECT 来源的域名表达式、IP 范围交叉覆盖及非域名精确重复另行检查。`direct_routing.reviewed_conflicts` 固定登记保留的既有代理冲突，包含境外服务取舍、未改出口的 IP 重叠、建行境外分支和中国移动香港测速。登记精确的来源、规则、实际策略、命中规则和原因；新的冲突或原冲突出口变化停止候选采用，不自动扩大豁免。
- Microsoft、海外游戏、`bytedapm.com` 与共享 AI 依赖继续按既定取舍代理；四条 Global/China IP 范围冲突未在缺少设备与用途证据时改成整段直连。DNS 失败代理兜底、IPv6、Google 重写、MITM 与发布开关不变。

这些检查不代替手机实际解析、GeoIP、模块及 App 功能验收。更严格的检查可能使合理的上游新分类进入待审阅状态；失败保留上一完整版本。仅本地候选存在不代表 GitHub 每日任务和手机已经更新。

2026-10-14：按用户要求新增 Muse 独立组，只绑定 `V3 Static Residential`。个人输入 `muse_rules` 固定两个域名后缀；每日生成先加入个人 Muse 规则，再展开通用底座并去除两个精确重复，避免恢复为 Overseas。Claude / OpenAI 的内容、相对优先级与节点绑定不变；Meta 的其他域名、共享依赖、DNS 和发布开关不变。不新增上游来源；未知的新 Muse 域名仍须核对后明确增补。

2026-10-14 后续决定：用户要求将 `meta.ai` 及其子域改归 Muse 住宅，并防止每日更新恢复为 Overseas。个人清单和固定校验同步扩为三个后缀；普通来源的重复由生成器去重。上游的具体域名、后缀或通配表达式若在 Muse 范围内被更早规则抢先，停止采用新候选并保留上一完整版本，不调整 Claude / OpenAI 优先级来消除冲突。新增归组同时影响 Meta AI 网站/API；按用户决定不补三个内容/应用域名，不新增或切换每日来源。

2026-10-15：用户要求补入此前未纳入的三个内容/应用域名，并补充 Meta、Facebook、Instagram。个人清单与固定校验扩为上述九个后缀，其中 `muse.ai` 已有，保留不重复；新加六个后缀及其子域统一归 Muse 住宅。这也改变 `auth.meta.com` 等认证端点及 Facebook/Instagram 主域下的出口，不承诺未列出的共享 CDN 或全部 App 功能均住宅。仅纳入 `meta-agents-apps.workers.dev` 这个应用范围，不扩大到其他 `workers.dev` 租户；`fbcdn.net`、`cdninstagram.com`、WhatsApp 仍按原规则。Claude / OpenAI 优先级不变，每日候选遇到已覆盖端点冲突仍拒绝采用。生成输入、固定校验、回归测试与完整快照同步；来源和设备设置不变。

2026-10-15 后续补充：用户要求把缺少的 `fbcdn.net`、`facebook.net`、`fbsbx.com` 及全部子域从 Overseas 改归 Muse，唯一绑定 `V3 Static Residential`，个人清单与固定校验共十二后缀。这三个共享后缀被其他应用或网页访问时也走住宅；`cdninstagram.com`、WhatsApp 与其他未列出的域名仍按原规则，不将此次修改解释为所有 Muse 依赖已经完整覆盖。同步生成输入、固定校验、每日重建回归和完整包，保留 Claude / OpenAI 优先级、原有其他规则与来源，不操作设备。

2026-11-03：用户确认修复官方入站网段变化导致的每日更新中断。仅新增官方入站 `153.61.224.0/22`，保留原两段，仍归 Claude 并唯一绑定 `V3 Static Residential`；不导入官方出站网段或第三方网页的 IP / ASN 建议。批准列表仍须与官方入站列表精确一致，未来变化继续停止采用。同步新增网段首尾保护、相邻地址及双版本保留回归，生成完整基础与去广告候选。此决定授权本地修复，公开发布另行确认；设备效果未据静态校验填为通过。

2026-11-19：按用户要求将 `claude.app` 及其子域从 Overseas 改归 Claude 住宅组。个人输入 `claude_domain_suffixes` 在通用来源之前生成后缀规则，两版均保留这条路由。[Claude 桌面端网络要求](https://code.claude.com/docs/en/desktop#network-access-requirements)

2026-11-27：修复两项 P0 工程问题（不动 Claude、OpenAI/Codex 与 Muse 的任何规则及优先级）：
1. 补齐 `no-resolve`：QuantumultX 格式来源（`apple`、`wechat`、`global`、`china`）不含 `no-resolve`，导致中间区块的 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` 规则触发后续 3 万余条海外域名的本地 DNS 解析。生成器现在在解析与组合阶段统一为所有 `IP-CIDR` / `IP-CIDR6` / `IP-ASN` 补齐 `no-resolve`（同时自动消除 44 条仅因缺失 `no-resolve` 未被精确去重的重复 IP-CIDR），并在 `constraints` 增加硬性门禁禁止 `GEOIP,CN` 前出现无 `no-resolve` 的 IP/ASN 规则；同步更新 `direct_routing.reviewed_conflicts` 中 4 条既有 IP 冲突的字符串格式。
2. 提升上游提交固定可靠性：`fetch.download` 仅在访问 `api.github.com` 时通过 stdin (`--config -`) 附带只读 `GITHUB_TOKEN`（不进入命令行参数或公开日志），重试间加入 2s/5s 退避等待；当 `api.github.com` 仍不可用（如匿名限流）时回退 `git ls-remote` 获取精确 commit SHA；`.github/workflows/update.yml` 为 `ci-check` 传入 `GITHUB_TOKEN`。

2026-11-27 后续更新（不动 Claude、OpenAI/Codex 任何规则与优先级）：
1. Muse 补齐 Instagram CDN 与短链（方案 A）：按用户批准将 `cdninstagram.com`、`igcdn.com`、`instagr.am` 及其子域加入 `muse_rules`（共 15 个后缀），消除 Instagram 主站与媒体 CDN 跨出口割裂风险；WhatsApp 及其他未列出的域名仍按原规则。
2. 零风险 `[General]` 清理：从 `sections.General` 移除空值 `direct-dns-server =` 以及已被 `224.0.0.0/4` 包含的重复项 `239.255.255.250/32`。

2026-11-29：补齐 Antigravity 精确路由与 Google `.goog` 品牌顶级域兜底（不动 Claude、OpenAI/Codex 与 Muse 任何规则及优先级）：
1. 在 `policy/sources.json` 的 `base_order` 前置 `DOMAIN,antigravity-unleash.goog,Overseas`，并紧随其后补入 `DOMAIN-SUFFIX,goog,Overseas`（与既有 `DOMAIN-SUFFIX,google,Overseas`、`DOMAIN-SUFFIX,youtube,Overseas` 一致，覆盖 Google 专属 `.goog` 品牌顶级域，避免未列出的 `*.goog` 域名穿透至末尾 `GEOIP,CN` 触发本地 DNS 解析）。
2. 保留精确规则在前以固定去广告版 `existing routing target` 保护，双版本同步离线重建并补充回归测试。

2026-12-15：经用户逐项确认，补齐 Claude 登录校验、OpenAI 灰度与 SSO 依赖、Muse 同账号体系域名及去广告两项功能误杀保护（不添加高频通用增量清单）：
1. Claude 登录 hCaptcha 住宅统一与去广告防误杀：将官方登录浏览器校验要求的 `hcaptcha.com` 纳入 `claude_domain_suffixes` 归 `Claude` 静态住宅组（同步加入 `claude_required_rules`），消除登录主站与验证码出口分裂，并由去广告派生器按住宅保护范围自动剔除 `DOMAIN-SUFFIX,a.hcaptcha.com,REJECT`。其他站点的 hCaptcha 请求亦随同走静态住宅。
2. OpenAI 官方灰度与 SSO 域名归入住宅：新增个人输入 `openai_domain_suffixes`，纳入 `oaistatsig.com`、`workos.com`、`workoscdn.com`、`authkit.app` 归 `OpenAI` 静态住宅组（同步加入 `openai_required_rules`），保持 `Claude` 在前、`OpenAI` 在后的既有优先级及全部原有规则、探针不变。
3. Muse 同账号体系域名补齐：在 `muse_rules` 与 `build.MUSE_RULES` 增补 `threads.net`、`threads.com`、`messenger.com`、`fb.com`、`fb.me`、`m.me`、`tfbnw.net`（共 22 个后缀）归 `Muse` 静态住宅组；WhatsApp 仍保留原 `Overseas` 规则。
4. 去广告功能误杀精确豁免：在 `policy/sources.json` 的 `base_order` 前置 `DOMAIN,imasdk.googleapis.com,Overseas` 与 `DOMAIN-SUFFIX,branch.io,Overseas`，借助 `existing routing target` 精确解除 anti-AD 对这两项视频 SDK / 深度链接域名的 `REJECT`，不影响 `googleapis.com` 下其他遥测子域拦截。

## 2026-12-29 分流精度与每日冲突检查（第一期）

- 在 `policy/sources.json` 按来源和完整表达式排除新浪的 `DOMAIN-KEYWORD,weibo`、Global 的 `DOMAIN-KEYWORD,jav`、China 的 `DOMAIN-SUFFIX,ms`。原始快照与条数门槛不变。基础版、直连检查、去广告版统一使用过滤后的规则。其他来源重新引入这三种表达式时停止采用。
- 保留微博七条明确后缀的直连。四个原先被关键词遮挡的域名 `freechinaweibo.com`、`freeweibo.com`、`weiboleak.com`、`whatsonweibo.com` 按 Global 走 Overseas。在 China 来源前用两条后缀保留 `java.com` 与 `blogjava.net` 原来的 Overseas 出口。同步替换两项冲突依据。
- 移除 24 条已失效的 `.ms` 直连冲突记录，将这 24 个具体海外目标与上述六项写入 `policy/personal.json` 的 `overseas_targets`。主域与测试子域必须直接命中 Overseas。未分类的 `.ms` 回到 IP、GeoIP 和 FINAL 规则，去广告版可拦截其中的广告目标。
- `policy/adblock.json` 的 `protected_routes` 保护 `branch.io` 和所有子域，另精确保护 `imasdk.googleapis.com` 与 `antigravity-unleash.goog`。保留其他 Google 子域的广告过滤能力。
- 每日采用前，比较上一份配置与候选的域名首匹配。已有直连门禁继续执行。新增检查覆盖海外目标被直连抢先、去重掩盖的海外目标、海外后缀下的具体直连子域，以及重点域名与关键词、通配符相交的测试样本。新增冲突保留旧包，原有冲突不自动扩展授权。
- OpenAI、Claude、Muse、住宅探针、节点绑定、DNS、Apple 通配符和 Google 重写均保持原状。

## 2026-12-30 Wise 直连

- `policy/personal.json` 的 `direct_routing.priority_rules` 加入 `wise.com` 和 `transferwise.com` 两个后缀，覆盖主域与各级子域。仅在 `policy/sources.json` 的 `excluded_rules.global` 排除相同的两条上游规则，保留来源原文、条数校验和每日冲突检查。
- 两版共用这项直连决定。去广告版沿用直连保护，`gtm.wise.com` 从 REJECT 改为 DIRECT。其他金融服务、第三方依赖及全局 DNS 失败回退设置保持原状。

## 2026-12-30 iFAST 英国银行直连

- 在 `policy/personal.json` 的 `direct_routing.priority_rules` 加入 `DOMAIN-SUFFIX,ifastgb.com`，并在 `policy/sources.json` 的 `excluded_rules.global` 排除这一条上游规则。每日生成的基础版和去广告版均让主域和各级子域直连。
- iFAST 集团、FSMOne 投资平台及第三方服务沿用各自原有分流。保留全局 DNS 解析失败代理兜底。
