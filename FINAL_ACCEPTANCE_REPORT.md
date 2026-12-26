# SmartSub 第一代最终验收报告（2026-12-26）

## 状态

**REVIEW**

本轮完成代码修复、自主测试和 Cloud/真实候选证据核验，但最终验收四项真实节点证据不足，因此不标记 PASS。

## 修改摘要

- 加强真实出口旁路哨兵分类：仅在明确的代理错误类别下判定 `proxy_rule_enforced`，502/503、超时之外的歧义响应不再被误判为代理规则已执行。
- 增强 worker 异常报告：异常工作线程或 probe worker 失败必须显式标记为 `unexpected_error / worker_exception / probe_worker_exception`，不再可能被当作可用节点。
- 增强 Cloud Workflow 报告完整性：每次候选管道运行前清除陈旧的 `realworld_quality_report.json`；publish 阶段仅在 real-world step 成功时复制该报告。
- 新增回归测试：worker 异常、模糊 bypass 响应、陈旧/失败 real-world 报告不得复用。

## 验收证据

- 全量测试：112/112 通过。
- 新增回归：worker exception 分类、bypass 响应歧义、workflow stale report guard。
- 本地真实候选小样本：2/2 candidates attempted；0 usable；0 fully_verified；结果均为 `process_start:mihomo_process_start_error`。该错误发生在 Mihomo 启动阶段，不构成节点质量失败证据。
- 本地 binary 阻塞：下载后的 Mihomo 在 Windows 环境中无法启动，进程启动两次均失败并已清理。
- Cloud 运行：最近主计划运行 ID `51868923619`，结论 success；运行时 Mihomo Linux amd64 正常下载并启动。
- Cloud 结果：40 candidates tested，34 `mihomo_probe_http_error`，2 `mihomo_probe_timeout`，36 exit identity unknown，2 stable，0 formal，0 provisional，0 节点 final admission。
- Real-world app screening 在 bootstrap 状态下被跳过；不能据此声称真实出口身份或应用出口通过。
- Workflow 备份运行 `51872189400` 被 schedule gate 跳过，不是新的真实探测证据。

## 阻塞项

- 本地 Windows 环境缺少可执行的平台匹配 Mihomo，真实候选代理链无法完成验证。
- 当前最新 Cloud 仍处于 `awaiting_region_confirmation` bootstrap；无正式 pool，缺少真实出口身份形成 formal evidence。
- 当前外部候选主要出现 Mihomo HTTP error / timeout / upstream TLS Unexpected EOF，尚未获得真实出口一致性和应用验证通过证据。

## 真实出口身份

本轮没有获得有效真实出口身份；任何历史或候选测试中的示例 identity 不作为本轮证据。

## 保持禁止项

- 未关闭 PR #1。
- 未向 main 推送。
- 未修改 Azure。
- 未引入付费资源或使用私人凭证。
- 未伪造节点或测试结果。

## 最终结论

继续保持 **REVIEW**，直至具备平台匹配 Mihomo 的真实代理链、可复现的节点出口 identity、有效真实应用探测和正式 Cloud admission evidence。
