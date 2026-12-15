# rillmoss · 溪苔

只供本人使用的 Shadowrocket 分流配置，共用于 iPhone 与 Mac。每日先生成并校验基础版 `rillmoss.conf`，再基于同一完整基础包派生并校验加入 anti-AD 的 `rillmoss-ad.conf`。设备任选一份完整配置，两个版本各自更新。

去广告优先保护既有分流，尤其是 Claude、OpenAI、Muse 及检测地址的住宅出口。广告来源失败不阻断基础版更新，去广告版保留上一完整版本并记录失败。两个[订阅入口](README.md)与[更新机制](MAINTENANCE.md)分别说明；不因添加去广告而启用 HTTPS 解密。

**本版本按用户决定启用日常使用与自动发布。** 每日任务在全部来源、规则约束和完整校验通过后更新同一个 `rillmoss.conf` 地址。住宅节点缺失时可能回退普通 V3，部分设备与协议尚未完成验收；这些限制保留，详见[启用决定](RELEASE_DECISION.md)和[设备验收](ACCEPTANCE.md)。

| 策略组 | 唯一节点 |
|---|---|
| Overseas | `V3（vless+vision+reality）` |
| OpenAI | `V3 Static Residential` |
| Claude | `V3 Static Residential` |
| Muse | `V3 Static Residential` |

Claude 保留完整的 21 条已审阅域名/关键词及个人后缀规则（含 `claude.app`、`hcaptcha.com`），以及三条官方入站 IP 规则；OpenAI 独立保留 29 条规则（含 `oaistatsig.com`、`workos.com`、`workoscdn.com`、`authkit.app`）。两组共享条目分别保留，各自校验，不能靠另一组补齐缺失。Claude 匹配规则在 OpenAI 之前，因此共享域名优先走 Claude，包括 OpenAI 使用这些域名的请求。独立是指规则内容和节点绑定各自完整，不是按调用应用隔离同一域名的流量。

Muse 独立覆盖 `muse.ai`、`metaaivm.com`、`meta.ai`、`metaaiusercontent.com`、`ecto1usercontent.com`、`meta-agents-apps.workers.dev`、`meta.com`、`facebook.com`、`instagram.com`、`fbcdn.net`、`facebook.net`、`fbsbx.com`、`cdninstagram.com`、`igcdn.com`、`instagr.am`、`threads.net`、`threads.com`、`messenger.com`、`fb.com`、`fb.me`、`m.me`、`tfbnw.net` 及其子域名，规则在 Claude / OpenAI 之后、通用底座之前。Meta AI、Meta、Facebook、Instagram、Threads、Messenger 在这些域名下的流量均走住宅出口；其他依赖仍按目标域名分流，不把整个 `workers.dev` 或未列出的域名改走住宅。

住宅节点在设备上保持“代理通过”普通 V3。配置不含任何节点连接参数。分组没有其他候选出口；客户端在节点缺失、不可达及 UDP 场景下的实际处理仍须验收。

## 本地检查与生成

需要 Python 3.11+、curl 与 Git。生成程序仅使用 Python 标准库；curl 验证 HTTPS 证书，未使用忽略证书校验。

```sh
python3 -m unittest discover -s tests -v
python3 -m rillmoss verify --bundle .
python3 -m rillmoss prepare --output .work/review-20260910
```

`prepare` 输出完整候选包，要求目标目录不存在。它不会覆盖当前配置，不会推送 Git。首个项目且没有条数基线时才允许 `--bootstrap`；之后不能用它绕过异常检查。

从当前完整成功快照离线重建，结果文件须尚不存在：

```sh
python3 -m rillmoss rebuild --bundle . --output .work/rebuilt.conf
```

`python3 -m rillmoss update` 执行一次真实来源检查。自动发布暂停时只记录结果，当前成品保持原样。完整成功候选保留在 `.work/check-*/bundle/`。这条命令没有 Git push；只有 GitHub 工作流的单独提交步骤才会写回仓库。

## 看哪里

| 文件 | 用途 |
|---|---|
| `rillmoss.conf` | 完整内嵌配置；首行是实际规则版本 |
| `policy/personal.json` | 通用设置、精确分组、个人例外与已核对打底基准 |
| `policy/sources.json` | 固定来源清单、处理方式与打底顺序 |
| `policy/counts.json` | 上次采用的成功条数基线；首次为已审阅候选基线 |
| `policy/release.json` | 发布暂停开关与设备验收依据 |
| `snapshot/` | 当前完整来源原文、提交版本、校验值及生成输入 |
| `reports/build.json` | 规则命中、精确去重与未导入的打底变化 |
| `version.json` | 当前规则版本、生成时间和快照标识 |
| `checks/` | 每轮真实检查记录；失败或无变化不伪造新规则版本 |
| [个人决定](DECISIONS.md) | 对打底的保留、替换与删减 |
| [设备验收](ACCEPTANCE.md) | 日常启用前的 Mac / iPhone 验收及实际结果 |
| [维护与恢复](MAINTENANCE.md) | 每日任务、手动更新、来源失效、回退 |
| [完整备份](BACKUP.md) | 每月 15 日日期归档、漏跑补做与离线恢复 |
| [来源说明](SOURCES.md) | 来源与引用范围 |

## 日常使用

本人仓库的[完整配置地址](https://raw.githubusercontent.com/ardingh/rillmoss/main/rillmoss.conf)用于取得本次发布后的日常配置。

[每日来源检查](https://github.com/ardingh/rillmoss/actions/workflows/update.yml)也可点击 **Run workflow** 手动运行。本版本开启发布后，全部检查通过才替换上述配置；任一失败保留原配置。

两端均使用配置模式、保持 VPN 开启，核对没有更高优先级模块覆盖。设置配置后台更新间隔为 1 天，也可手动“更新配置”。GitHub 每日台北时间 08:08 触发，设备后台加载不保证同步或准点。

Apple / iCloud 及国内服务通常直连；保留 `dns-direct-fallback-proxy = true`，所以直连解析失败时允许代理兜底。OpenAI、Claude 和 Muse 没有其他代理出口。其余 AI 没有独立分类，AI 工具访问 GitHub、软件包仓库等独立目标时按目标地址正常分流。

保留 Google 跳转重写与 MITM 域名声明不等于启用 HTTPS 解密。Apple / iCloud 不解密；懂球帝第一版只使用分流去广告。Apple Intelligence 与 ChatGPT 语音不纳入第一版功能验收。
