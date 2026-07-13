# CarFuzz v0.1 验收清单

> 验收日期：2026-07-03  
> 范围：`src/carfuzz_client/` 产品层、样例数据、报告导出、内置 UDS UDP 模拟器 fuzz demo、现有 `fuzz_seed_gen` / `vehfuzz` 回归测试。

## 1. 最小闭环

v0.1 当前闭环：

```text
样例 CSV / 甲方 CSV
-> CSV importer
-> 数据校验
-> 协议统计
-> fuzz_seed_gen 种子与 ProtocolKnowledgePackage
-> candidate_testcases
-> carfuzz_v0.1_report.pdf / offline_report / privacy_feedback / result.zip
-> 内置 UDS UDP 模拟器 fuzz demo
-> 本地 Streamlit 页面
```

## 2. 功能验收

| 项 | 状态 | 说明 |
|---|---|---|
| 项目说明与 v0.1 规则 | 通过 | `AGENTS.md` 和 `docs/product/` 已记录 v0.1 边界。 |
| 样例数据与 schema | 通过 | `sample_data/样例数据.csv` 覆盖 note、CAN、UDS、DoIP、SOME/IP、UNKNOWN。 |
| CSV importer | 通过 | note 行忽略，data 行转 `BenchRecord`。 |
| 数据校验器 | 通过 | 输出 `ValidationResult`，错误/警告包含 row_id、field、message。 |
| 协议统计分析 | 通过 | 输出 `ProtocolStats` 和 `high_value_entries`。 |
| 种子生成服务 | 通过 | 复用现有 `fuzz_seed_gen` pipeline，不重写核心逻辑。 |
| 候选用例生成 | 通过 | 输出 `candidate_testcases`，状态固定 `not_executed`。 |
| 报告与结果包 | 通过 | 生成 `carfuzz_v0.1_report.pdf`、`privacy_feedback.json`、`sim_fuzz_summary.json`、`result.zip`；`offline_report.md/html` 保留为调试产物。 |
| 模拟器 fuzz demo | 通过 | 仅保留内置 UDS UDP simulator 执行路径，目标限定为 `127.0.0.1:17001`。 |
| 本地 UI | 通过 | `python scripts/start_carfuzz_client.py` 可启动 Streamlit 页面。 |
| 打包准备 | 通过 | 已提供 `build/pyinstaller.spec` 草案和本地打包说明。 |

## 3. 回归命令

已执行：

```bash
python -m compileall -q src tests scripts
python -m unittest discover -s tests -v
```

结果：

```text
Ran 55 tests
OK
```

## 4. 命名与表述检查

已扫描以下误导性表达：

```text
executed_testcases
real fuzz result
vulnerability found
ECU crash
```

结论：

- v0.1 客户端输出使用 `candidate_testcases`。
- `candidate_testcases` 明确是候选用例，不是执行结果。
- `executed_testcases` 仅出现在禁止命名规则和测试断言中。
- 未在 `carfuzz_client` 输出中发现真实在线 fuzz 结果表述。
- 未在 `carfuzz_client` 输出中发现漏洞发现类表述。

## 5. 真实发送逻辑检查

v0.1 默认路径：

- 不连接真实 ECU。
- 不发送真实 CAN / DoIP / SOME/IP 报文。
- 不提供真实 CAN 发送按钮。
- 模拟器 fuzz demo 只连接 `127.0.0.1:17001` 的内置 UDS UDP 模拟器。

真实 demo 路径仅用于内置模拟器：

- 目标限制为 `127.0.0.1:17001`。
- baseline 限制为 `configs/baselines/uds-udp-sim-basic`。
- 服务层会检查 UDP loopback 配置。
- 报告明确说明目标是内置 UDS UDP 模拟器，不代表真实 ECU 或真实台架测试结果。

## 6. 脱敏反馈检查

`privacy_feedback.json` 只允许摘要字段：

- `client_version`
- `mode`
- `task_id`
- `protocol_counts`
- `uds_service_counts`
- `generated_seed_count`
- `generated_candidate_testcase_count`
- `validation_error_count`
- 可选 `sim_demo_status`

禁止并由测试覆盖的字段/内容：

- `payload_hex`
- `raw_bytes_hex`
- `data_hex`
- 完整种子
- 完整测试用例
- VIN
- 敏感 DID 值

## 7. 当前限制

- v0.1 是本地功能验证版，不是在线台架测试版。
- v0.1 的候选用例不会发送到真实设备。
- v0.1 的模拟器 demo 只证明 fuzz 执行链路存在，不代表真实 ECU 或真实台架测试结果。
- `build/pyinstaller.spec` 是打包草案，尚未在目标 Windows 交付环境完成 exe 验证。
- Streamlit 页面是本地客户端入口，后续可继续增强为更完整的桌面壳或安装包。

## 8. v0.2 建议

v0.2 建议进入在线回放验证，而不是直接在线 fuzz：

1. 增加 UDS over CAN / ISO-TP 连接参数页面。
2. 增加服务白名单 / 黑名单配置。
3. 从 v0.1 的历史请求中筛选低风险 replay seeds。
4. 实现预检查 runner 和真实 runner 双模式，真实 runner 必须显式确认。
5. 原样回放历史请求，不做随机变异。
6. 记录 tx/rx/timeout/error。
7. 生成 `replay_summary.json`、`tx_log.jsonl`、`rx_log.jsonl`、`replay_report.html`。
8. 继续保持默认不连接真实设备，必须显式确认后才进入真实台架回放。
