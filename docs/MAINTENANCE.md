# 更新、发布与恢复

## 每日更新

GitHub Actions 的 `Daily source check and update` 在 `Asia/Taipei` 每日 08:08 触发，也支持 [Actions 页面](https://github.com/ardingh/rillmoss/actions/workflows/update.yml)手动 **Run workflow**。每日任务已于 2026-09-10 启用。本版本按 2026-09-12 用户决定开启成品自动发布；2026-10-15 双版本变更发布后，基础版与去广告版分别验证和采用，失败保留对应完整版本，广告失败不阻断已验证的基础版更新。

执行顺序：测试 → 固定基础版 GitHub 来源提交 → 同轮抓取全部 35 项 → 严格解析并检查条数与出口 → 完整基础版候选通过校验 → 按发布开关采用基础版 → 固定 anti-AD 提交并抓取规则及许可 → 从本轮基础版生成去广告版 → 单独完整校验后按开关采用 → 记录两部分真实结果 → 一次 Git 提交写回。HTTP 每次最多 30 秒、最多 3 次；HTTPS 下载和重定向均要求证书验证。网页保存原始字节与 SHA-256。

两个地址为 `rillmoss.conf` 和 `rillmoss-ad.conf`，各自包含对应更新地址。基础版生成输入和内容不受广告源影响。`policy/adblock.json` 的广告数量基线独立检查，减少超过 20% 或增加超过 50% 时停止广告采用。

若基础版失败，两个成品均保持原样，不抓广告源。若只有广告失败，已验证基础版仍可更新；`checks/latest.json` 为 `base_passed_adblock_failed`，其中 `adblock` 保存失败原因及上次保留版本，工作流最终标红。不会把旧广告原文混入新基础版生成新成品。保留的 `adblock/base/` 是该去广告版当时使用的完整基础包，可能早于当前基础版；`adblock/version.json` 明确记录对应基础规则版本。

基础版任一来源失败，不能拿旧来源拼出新配置。只新增失败检查记录，两个成品、个人设置、成功快照及规则版本保持原样，工作流最终必须标红。下载阶段之前的平台故障、仓库无法写回或 GitHub 完全漏跑，可能只能在 Actions 留下失败状态，不能保证仓库出现新记录。

`checks/latest.json` 是最近实际检查；`version.json` 是当前成品。规则内容没变时不改配置首行版本或 `rules_built_at`；来源提交、网页内容或成功快照变化可独立记录。日期均采用带时区的 UTC 时间。

每日任务在替换成品前运行 `rillmoss/audit.py`。在 `checks/latest.json` 中查看基础版的 `route_changes` 和去广告版的 `adblock.route_changes`。两者均与各自上次成品比较。`changes` 逐项列出域名样本和前后策略，`totals` 按变化方向汇总。样本包括规则原文中的域名和构造的测试域名，数量不代表真实访问量。`IP/GeoIP/FINAL` 表示还需判断 IP 或设备解析结果。域名规则相同时省略 `checked_hosts`，仍检查基础版去重前的海外意图。

基础版的 `new_conflicts`、`resolved_conflicts` 记录新出现和消失的反向覆盖及模式交叉样本，每项依次为类型、样本、来源或目标、预期规则或策略、首条实际规则。出现新增冲突会停止采用两版。检查新旧原文和候选后，按个人决定更新持久输入并重新验证。既有直连保护或来源检查提前失败时，查看 `error`。单独运行 `verify` 只检查快照可重建性与静态约束，跨版本比较发生在每日 `update` 中。

成功基础候选保留在本地 `.work/check-*/bundle/`，广告候选为相邻的 `adblock-bundle/`；GitHub 工作流保存候选和部分失败证据 Artifact 30 天，便于暂停发布时核对。已采用版本的永久历史由 Git 提交保存，包括对应快照。若需要长期保存尚未采用的候选，下载其完整 Artifact，不能只保存其中某份来源。

月度完整归档由独立 `backup.yml` 处理：每月 15 日固定当时已发布的完整提交，日期标签长期保留，不依赖 Artifact 的 30 天期限。每日来源检查结束后也会检查当月是否需要补做；上游失败仍可归档最后成功版本。归档日期、实际执行时间和规则生成时间分别记录，恢复步骤见[完整备份](BACKUP.md)。此流程随工作流发布到 main 后生效，本地文件存在不代表云端已经启用。

工作流使用仓库 `GITHUB_TOKEN` 的 `contents: write`，不需要个人 token。只暂存明确的成品、对应输入、快照和检查记录。任务并发组串行化，脚本另有本地排他锁。开始提交前确认远端 main 未变；提交后 push 如遇竞态或分叉立即失败，不 rebase、不 force。

GitHub 的计划任务可能延迟、漏跑，公开仓库长期无活动也可能暂停。08:08 仅是触发时间。设备后台更新还受系统调度、应用退出与网络影响。[GitHub 调度说明](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

## 来源与个人修改

修改 `policy/personal.json` / `policy/sources.json`，生成新的候选目录。不要手改 `rillmoss.conf`。新增上游规则集、分组、开关、重写只进入 `base_changes_not_imported` 报告，不自动启用。

相对于 `policy/counts.json`，任一来源条数减少超过 20% 或增加超过 50% 即停止。条数来自实际有效规则解析，不相信文件注释。采用完整成功版本时，条数基线一并更新。若变化合理，先审阅该来源的增删、出口影响与原文校验值，把原因和旧新条数记入审阅记录，才可修改基线；出口检查始终独立执行。

`personal.json` 的 `required_ai_targets` 保存首版已核对的 66 个 AI 域名 / 匹配探测目标。即使删掉单条规则未触发数量阈值，也必须保持这些目标走住宅，否则本轮停止。实测确认的重要新端点应同步补入这份保护清单。

`direct_routing` 同步保存直连例外、重点 App 的真实域名目标和已审阅的精确覆盖冲突。每日生成还会检查全部 DIRECT 来源的域名探针、重点目标的代理子域、IP 范围重叠及跨策略精确重复。出现 `Unreviewed DIRECT routing conflict` 时，旧完整版本保留；先检查错误中的来源、直连规则、实际命中规则和出口，不用放宽条数阈值解决。确需改变取舍时，审阅原始差异后再修改个人输入中的目标或精确冲突记录，不从新上游内容自动添加豁免。

Claude 的规则及优先级不会为了直连例外而被覆盖。出现 `Direct exception conflicts with Claude; AI unchanged` 时停止生成，向用户说明冲突；用户没有确认具体取舍前不改 Claude，也不把相关直连目标的校验删除。

本地审阅候选后采用：

去广告候选可单独准备与核对，基础包必须先完整通过；输出目录须尚不存在：

```sh
python3 -m rillmoss prepare-adblock --base-bundle .work/review-next --output .work/review-ad-next
python3 -m rillmoss verify-adblock --bundle .work/review-ad-next
```

上面只准备候选，不采用或推送。完整项目使用 `verify --bundle .` 同时校验两个成品；`rebuild-adblock --bundle . --output rebuilt-ad.conf` 从广告版自己的完整快照离线重建，目标文件须不存在。广告候选的采用需连同它的 `adblock/` 与 `policy/adblock.json` 一起处理，不能只替换 conf。

原有基础候选准备与采用命令如下；这组命令仅采用基础包，之后仍须按新基础包准备、审阅对应的广告候选：

```sh
python3 -m rillmoss prepare --output .work/review-next
python3 -m rillmoss verify --bundle .work/review-next
python3 -m rillmoss adopt-candidate --bundle .work/review-next
python3 -m unittest discover -s tests -v
```

`adopt-candidate` 是本地维护动作，会暂停自动发布并清空旧验收声明；之后按改动范围复测，再恢复发布。该命令没有 push。GitHub workflow 不调用它。

永久失效的来源单独替换或删减；此期间设备继续使用最后完整版本。不得自动改来源 URL、取消严格解析，或用未经验证的原始打底当作 AI 恢复配置。

## 开发仓库与日常启用

2026-09-10 经用户明确确认，已使用 work 账号 `ardingh` 创建公开仓库 [ardingh/rillmoss](https://github.com/ardingh/rillmoss)，通过本项目 `github-work` 身份普通推送。公开范围为代码、开发候选、个人策略选择、公开来源快照和脱敏检查结果，没有节点凭据、设备备份或原始连接日志，也没有创建 GitHub Release。具体范围和验证见 [仓库交付记录](PUBLICATION_REVIEW.md)。

开发仓库公开不代表日常版本验收通过。故障复测按用户要求暂缓，该初次交付的暂停状态现由[启用决定](RELEASE_DECISION.md)取代；当前 `acceptance: null` 保留，发布依据为明确的 `user_authorization`。VPN 操作均由用户手动完成。

采用设备验收作为发布依据时，全部必需项目真实通过后才能填写 `policy/release.json` 的 `acceptance`：`mac`、`iphone`、`ai_faults`、`ipv4`、`ipv6`、`udp`、`device_update` 为 `passed`，并记录 `rules_version` 与 `evidence`。软件不能判断人为填写是否真实，严禁凭静态测试填写设备结果。本次用户已明确选择先启用，使用 `user_authorization` 记录范围、时间和证据，并保留 `acceptance: null`；这不跳过来源、条数、规则约束或完整快照校验。

2026-09-10 已只读核对 work 账号的 Actions 通知：站内和默认通知邮箱均已配置为仅失败工作流；没有修改账号设置，也未验证邮件实际送达。第一版仅用 GitHub 原生失败通知，不添加独立监测服务；完全漏跑不会主动报警。[通知机制](https://docs.github.com/en/actions/concepts/workflows-and-actions/notifications-for-workflow-runs)

## 回退

先从 Git 历史选定此前明确可用的完整提交，在独立目录检出它；不能只恢复 `.conf`。在其 `policy/release.json` 中应有对应版本的实际验收依据。用当前代码验证旧快照，仍须满足当前 AI 出口约束。

```sh
python3 -m rillmoss verify --bundle /absolute/path/to/known-good-checkout
python3 -m rillmoss rollback --bundle /absolute/path/to/known-good-checkout
python3 -m unittest discover -s tests -v
```

回退命令先把当前 `publish_enabled` 设为 false，再恢复成品、个人设置、来源快照和版本记录，并写入检查记录。每日检查继续，成品自动发布暂停。审阅后以新提交记录回退；不 reset 远端、不改历史、不强推。修复并复测后才能恢复发布。

本地安装操作支持异常回滚；公开端的原子性来自“一次 Git 提交 + 一次普通 push”。运行机器突然断电时可能留下本地暂存状态，但未经完整提交和 push 的内容不会出现在公开端。恢复时先 `verify`，不要把脏暂存目录直接发布。
