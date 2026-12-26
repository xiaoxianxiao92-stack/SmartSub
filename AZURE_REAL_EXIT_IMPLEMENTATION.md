# SmartSub Azure 真实出口验证改造

## 实施状态

**代码和架构已完成；真实 Azure 运行仍受外部访问凭证/网络阻塞。**

## 已实现

- 新增 Azure SSH 工作流：`.github/workflows/azure-exit.yml`
- 新增 Azure 远程执行器：`scripts/azure_exit_executor.py`
- 新增连续 3 天状态策略：`scripts/azure_streak.py`
- 新增安全部署说明：`docs/AZURE_EXIT_VERIFICATION.md`
- 新增自动化测试：
  - `tests/test_azure_exit_executor.py`
  - `tests/test_azure_streak.py`
  - `tests/test_azure_workflow.py`

## 当前架构

GitHub Actions 负责调度、候选上传、报告下载和 Artifact；`proxy-id-01` 负责 Mihomo 逐节点连接、出口 IP/国家/ASN、DNS 和应用连通性观测。Azure 自身出口只作为 baseline，不进入候选节点出口 evidence。

## 出口与连续验收规则

- 需要每天至少两次独立观测。
- IP、国家、ASN 必须跨两次观测一致。
- DNS 不能为 leak 或 unknown。
- ChatGPT、Gemini、Roblox 必须在观测中通过。
- 出口变化、身份未知、DNS leak、应用失败或只有一次观测均重置 streak。
- 连续 3 天通过才进入 formal pool。

## 现有 Cloud 证据复核

最近 Cloud Run `51868923619`：

- candidates tested: 40
- mihomo HTTP failure: 34
- Mihomo timeout: 2
- exit identity unknown: 36
- formal: 0
- provisional: 0
- real-world app screening: skipped due bootstrap

最新 backup run `51872189400` 已被 schedule gate 跳过，不是新一轮探测证据。

因此该 run 不构成真实出口 PASS。

## Azure 本轮网络验证

已确认现有 VM 信息：

- host: `proxy-id-01`
- public IP: `70.153.147.116`
- private IP: `172.16.0.4`
- known_hosts 已包含该 host
- 本地 private key fingerprint: `SHA256:MtotA0TV355rvLxXwTu1ZI9tan3OrIrJNeiZSYi166U`

严格 SSH BatchMode 验证在端口 22 超时。未能读取远端 OS、Mihomo、Docker 或执行远端探测。

## 阻塞项

- 需要在 GitHub Actions 配置：`AZURE_SSH_HOST`、`AZURE_SSH_USER`、`AZURE_SSH_KEY`。
- VM 端口 22 当前从当前执行环境不可达，需确认 NSG、SSH 服务或网络路由。
- 配置完成后，需要至少连续 3 天实际运行 Azure workflow。
- 未获得真实节点出口/ASN/应用证据，不能标记 formal 节点。

## 安全边界

- 未创建 Azure VM、IP、磁盘或付费资源。
- 未修改 Azure NSG、防火墙、VPN 或现有服务。
- 未把 SSH key 写入仓库或日志。
- 未把候选 URI 或代理 secret 写入报告。
- 未把 Azure baseline IP 当作候选出口。

## 测试结果

- Azure-targeted: 12/12
- Full suite: 121/121
- 所有 `.github/workflows/*.yml` 可由 PyYAML 解析。
