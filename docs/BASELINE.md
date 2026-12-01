# SmartSub 流水线基线盘点（S0）

- 基线分支：main
- 盘点日期：2026-12-01
- 范围：生产 workflow 及其直接调用的采集、筛选、发布、准入脚本
- 本阶段：只盘点，不修改运行行为

## 1. 当前真实数据流

```text
.github/workflows/fetch.yml
  -> pip install requirements.txt
  -> scrapling install
  -> scripts/super_collector.py
       -> runtime/super_collector_sources.txt
       -> runtime/super_collector_pages.txt
       -> super_collector_report.json
  -> scripts/self_check.py
  -> main.py（读取上述 sources/pages，合并原有来源，执行订阅/网页采集）
       -> collected_nodes.txt 等采集产物
  -> node_quality_filter.py
       -> sub/high_quality_nodes.txt
  -> scripts/download_mihomo.py
  -> scripts/publish_candidates.py
       -> test_nodes_raw_candidates.yaml / .txt
  -> scripts/realworld_quality.py
       -> test_nodes_provisional.yaml / .txt
       -> realworld_quality_report.json
  -> scripts/cloud_robot.py
       -> test_nodes.yaml / .txt（正式池）
       -> test_nodes_app_provisional.yaml / .txt
       -> state/cloud_robot_state.json
       -> cloud_robot_report.json
  -> workflow summary
  -> commit/push（当前使用 if: always()）
```

## 2. 文件与职责

| 文件 | 当前职责 |
|---|---|
| .github/workflows/fetch.yml | 单 job 串行编排、定时/手动/push 触发、执行脚本、清理与提交 |
| scripts/super_collector.py | GitHub/GitLab/网页发现，输出 runtime URL 清单和发现报告 |
| main.py | 原有订阅/网页采集；读取超级搜集器 sources/pages 并交给现有采集方法 |
| node_quality_filter.py | 初筛，输出 sub/high_quality_nodes.txt |
| scripts/generate_mihomo_config.py | URI 解析与 Mihomo proxy/config 构造 |
| scripts/publish_candidates.py | 解析候选、配置去重命名、Mihomo -t，输出 raw candidates |
| scripts/realworld_quality.py | 最多抽测 40 个节点；五站点 HTTP、代理 DoH、出口 IP 情报 |
| scripts/cloud_robot.py | 独立应用探测、跨运行状态累计、正式/临时池与报告 |
| scripts/self_check.py | 仓库配置自检 |
| requirements.txt | Python 依赖，含 Scrapling fetchers |
| tests/test_super_collector.py | URL 安全、规范化等单测 |
| tests/test_realworld_quality.py | 探测目标、国家轮询、IP 提取/摘要单测 |
| tests/test_cloud_robot.py | 地区排序、节点 ID、连续天数状态更新单测 |

## 3. 当前产物与含义

| 产物 | 当前含义 |
|---|---|
| runtime/super_collector_sources.txt | 自动发现的订阅 URL |
| runtime/super_collector_pages.txt | 自动发现的网页 URL |
| super_collector_report.json | 搜集器当前部分计数报告 |
| collected_nodes.txt | 主采集器节点输出；实现会与已有文件合并 |
| sub/high_quality_nodes.txt | 初筛节点输入 |
| test_nodes_raw_candidates.txt/.yaml | 可解析且 Mihomo 配置检查通过的原始候选 |
| test_nodes_provisional.txt/.yaml | 通过 realworld 五站点与代理 DoH 条件的候选 |
| test_nodes_app_provisional.txt/.yaml | cloud_robot 的应用级临时池 |
| test_nodes.txt/.yaml | cloud_robot 维护的正式池 |
| state/cloud_robot_state.json | cloud_robot 跨轮状态 |
| realworld_quality_report.json | 五站点、DoH、IP 查询详情 |
| cloud_robot_report.json | 严格准入结果详情 |

## 4. 当前检测与准入口径

### 4.1 初筛与 raw 候选
- node_quality_filter.py 输出 high_quality_nodes.txt；文件名容易被误读为已通过真实应用认证。
- publish_candidates.py 从输入读取最多 200 个候选；当前不是按地区/来源配额分层取样。
- 此步骤证明 URI 可解析、配置能被 Mihomo 接受，不证明代理出口实际可用。

### 4.2 realworld_quality.py
- 目标为 ChatGPT、Gemini、Roblox、Claude.ai、Anthropic.com。
- ChatGPT 接受 200/301/302/401；其余四项接受 200/301/302。
- 另经代理访问 Google DoH 查询 claude.ai A 记录。
- IP 情报查询失败只写 lookup_error/reputation_error，不参与 passed 判定，当前为 fail-open。
- passed 由五个 HTTP 探测和 DoH 成功决定；没有页面正文分类、挑战页/登录墙/地区墙识别或服务功能验证。
- 在 GitHub Actions runner 执行，证据未带 Runner 观察点标签。
- 最多测试 40 个候选；按国家 bucket round-robin。上游输入的排序/截断仍会影响样本代表性。
- DoH 可访问性不是 DNS 泄漏测试；WebRTC 未检测。

### 4.3 cloud_robot.py 正式准入
- 独立探测目标仍为 ChatGPT、Gemini、Roblox（三项），与五项候选测试不一致。
- 使用 UTC 日期与 pass_streak；现有测试覆盖连续日期累计、失败清零、间隔一天重置。
- 尚无同日重复运行去重、证据 TTL、出口 IP 变化失效、UNKNOWN/ERROR/TIMEOUT 语义的完整测试。
- stable_node_id 测试只验证展示名称变化不影响 ID；没有统一 endpoint_id 和全链路身份绑定契约。

## 5. Workflow 顺序与失败语义

当前顺序：依赖安装 → Scrapling 安装 → 超级搜集 → 配置自检 → 主采集 → 初筛 → Mihomo 下载 → raw 候选发布 → 五项 realworld 测试 → 单元测试 → 三项 cloud_robot 准入 → summary → commit。

已确认的差异/风险：
1. 单元测试在搜集、采集、筛选和网络探测之后执行，不符合先静态检查与单测的目标顺序。
2. Commit validated outputs and evidence 使用 if: always()，没有以完整产物验收成功为条件；诊断保存与正式发布提交未拆分。
3. 候选清理步骤在 raw 发布或 realworld 失败时清空 provisional 文件；命名与实际清理对象容易混淆，隔离规则需重定。
4. 单测失败后仍可能执行 always commit。
5. 当前只有一个 job，没有 job-level needs 形成显式关卡边界。
6. 多个脚本分别写入候选/临时/正式文件，尚无统一 run_id、manifest 和原子发布指针。
7. admission 未成功时，workflow 明确通过 `if: always() && steps.admission.outcome != 'success'` 执行 fail-closed 清理，主动清空 `test_nodes.txt/.yaml`。这是当前 workflow 的既定失败策略，不是偶发副作用；它与“失败时保留上一有效正式版本”的目标直接冲突。进入 S3 修改发布逻辑前，必须先明确改变这一设计决定，不能只把清理步骤机械改成保留文件。
8. git add 提交当前工作树产物，缺少本轮批次清单和逐项验收记录。

## 6. 与新版五项测试标准的差异

本基线将五项标准按当前已提出的目标理解为 ChatGPT、Gemini、Roblox、Claude.ai、Anthropic.com；若存在正式标准文档，S0 审核时需补入确切版本与条款。

| 维度 | realworld_quality.py | cloud_robot.py | 判断 |
|---|---|---|---|
| ChatGPT | HTTP 状态探测 | 有应用探测 | 两套实现并存 |
| Gemini | HTTP 状态探测 | 有应用探测 | 两套实现并存 |
| Roblox | HTTP 状态探测 | 有应用探测 | 两套实现并存 |
| Claude.ai | HTTP 状态探测 | 无 | 正式准入未覆盖 |
| Anthropic.com | HTTP 状态探测 | 无 | 正式准入未覆盖 |
| 页面分类/服务可用 | 无 | 需进一步核实探测细节 | 尚无统一可验证标准 |
| 出口 IP/ASN/信誉 | 有查询但不参与准入 | 未形成统一身份绑定 | 不满足证据契约 |
| DNS 泄漏 | 仅 DoH 连通性 | 未形成真实泄漏测试 | 应标未检测 |
| WebRTC | 未检测 | 未检测 | 应标未检测 |
| 观察点标签 | 无 | 无 | Runner/用户侧未区分 |

## 7. S0 确认的问题（本阶段不修复）

- 超级搜集器运行成功与发现为零/下游贡献为零没有完整漏斗语义；当前报告只有部分计数。
- 超级搜集器 runtime 文件到 main.py 的路径已接通，但缺少不依赖外网的端到端夹具，不能证明每级交接及最终节点贡献。
- 主采集器会读取已有 collected_nodes.txt 并合并；若不引入批次隔离，旧节点会影响本轮贡献统计。
- Runner 观测结果受到 GitHub-hosted runner 出口及目标站风控影响，不能直接等同用户客户端可用性。
- IP 情报查询失败不阻止节点通过 realworld gate（fail-open）。
- DoH 连通性不能解释为 DNS 无泄漏；WebRTC 未检测。
- 节点身份没有全链路统一 node_id/endpoint_id/exit_ip 绑定规则。
- 正式准入缺少同日重复运行去重、TTL、漏测暂停策略、出口变化失效规则。
- 正式准入实际仍只探测 ChatGPT、Gemini、Roblox 三项 App；但 workflow summary 的 `App probes` 文案列出 ChatGPT / Gemini / Roblox / Claude.ai / Anthropic.com 五项，导致报告把候选阶段的五站点探测口径写成了正式准入口径，属于报告夸大。summary 必须区分“real-world 候选五站点探测”和“strict admission 三项 App 探测”。
- 候选截断没有完整的地区/来源配额配置与报告。

## 8. S0 交付边界

本文件记录当前代码现状，不代表风险已修复。S0 不修改脚本行为、不改变准入门槛、不替换生产产物。进入 S1 前应审核本基线及五项测试标准的正式定义。