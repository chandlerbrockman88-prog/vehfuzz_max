# CarFuzz v0.1 需求文档

## 版本定义

v0.1 名称：**CarFuzz 本地功能验证版**。

v0.1 包含两条主线：

- 离线准备线。
- 内置模拟器 fuzz 演示线。

v0.1 不做：

- 真实 CAN 发送。
- 真实 DoIP 连接。
- 真实 SOME/IP 发送。
- 真实 ECU fuzz。
- 真实台架 fuzz。
- 在线回放。
- 受控在线 fuzz。

这些能力放到 v0.2、v0.3 和 v0.4。

## 离线准备线

目标是证明 CarFuzz 可以处理甲方台架数据，并生成后续 fuzz 准备材料。

必须支持：

- CSV 数据导入。
- 数据格式校验。
- 协议统计分析。
- 种子生成。
- 候选 fuzz 用例生成。
- 离线报告导出。
- 脱敏反馈包导出。

输入：

- 甲方台架 CSV 数据。
- 样例数据 CSV。
- 数据格式模板 CSV。

输出：

- `carfuzz_v0.1_report.pdf`
- `offline_report.md`
- `offline_report.html`（内部调试）
- `seeds.csv`
- `candidate_testcases.csv`
- `candidate_testcases.jsonl`
- `ProtocolKnowledgePackage.zip`
- `generated_online_config.zip`
- `privacy_feedback.json`
- `result.zip`

命名要求：

- 离线生成但未执行的用例必须命名为 `candidate_testcases`。
- 不得命名为 `executed_testcases`。
- `candidate_testcases.execution_status` 必须为 `not_executed`。

## 内置模拟器 fuzz 演示线

目标是证明 CarFuzz 底层具备 fuzz 执行闭环。

必须支持：

- 启动内置 UDS UDP simulator。
- 运行 vehfuzz basic baseline。
- 可选运行 vehfuzz genetic baseline。
- 解析 `summary.json` 和 `report.md`。
- 展示 `cases`、`tx`、`rx`、`errors`、`anomalies`。
- 导出模拟器 fuzz demo 报告。

输出：

- `sim_fuzz_summary.json`
- `sim_fuzz_report.html`

安全边界：

- 只连接 `127.0.0.1`。
- 只使用内置模拟器。
- 不连接真实 ECU。
- 不使用真实 CAN/DoIP/SOME/IP 发送。

## 建议模块

新增产品层代码优先放在：

```text
src/carfuzz_client/
```

建议模块：

- `importers/`：CSV schema 和导入器。
- `validators/`：台架数据校验。
- `analyzers/`：协议统计和高价值测试入口识别。
- `seed_pipeline/`：CSV 到 trace 的转换，以及复用 `fuzz_seed_gen` 的种子生成服务。
- `testcase/`：候选用例生成器。
- `reports/`：离线报告和结果导出。
- `privacy/`：脱敏反馈包。
- `demo/`：模拟器 fuzz demo 服务。
- `ui/`：本地页面。

## 验收标准

v0.1 完成后必须满足：

- 本地页面能启动。
- 样例数据 CSV 能导入。
- `record_type=note` 行能忽略。
- 数据校验能定位到 `row_id` 和字段名。
- CAN/UDS/DoIP/SOME/IP/UNKNOWN 能统计。
- UDS 服务能识别。
- 能生成 `ProtocolKnowledgePackage`。
- 能生成 seeds。
- 能生成 `candidate_testcases`。
- `candidate_testcases` 的 `execution_status` 全部为 `not_executed`。
- 能导出 `carfuzz_v0.1_report.pdf`，并可保留 `offline_report.html` 作为内部调试文件。
- 能导出 `privacy_feedback.json`，且不包含 payload、raw bytes、完整种子或敏感 DID 值。
- 能导出 `result.zip`。
- 能运行内置模拟器 fuzz demo。
- 模拟器 demo 能展示 cases/tx/rx/errors/anomalies。
- 不连接真实 ECU。
- 不发送真实 CAN/DoIP/SOME/IP 报文。
- 原有测试不被破坏。

## 开发要求

- 尽量新增代码到 `src/carfuzz_client`。
- 不破坏 `fuzz_seed_gen` 和 `vehfuzz` 原有逻辑。
- 复用现有 `fuzz_seed_gen` pipeline，不重写核心种子生成逻辑。
- 复用现有 vehfuzz simulator/baseline，不复制执行引擎。
- 修改后必须运行：

```bash
python -m unittest discover -s tests -v
```
