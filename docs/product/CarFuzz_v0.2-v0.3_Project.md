# CarFuzz v0.2-v0.3 完整 Project 方案

## 1. 项目定位

CarFuzz v0.2-v0.3 不是推翻 v0.1，而是在 v0.1 已经内部试测通过的基础上，逐步扩展为面向任务书目标的多协议、可控、可验收、可复现的车载网络模糊测试原型系统。

v0.1 已完成 CSV 导入、内置样例数据、数据校验、协议统计、种子与候选用例生成、内置 UDS UDP 模拟器 fuzz、PDF 报告生成和 result.zip 导出。后续版本应继承这些能力，并在真实台架接入前增加授权、白名单、限速、熔断、监控和报告闭环。

总体目标：

```text
以 v0.1 的离线分析、种子生成、候选用例生成、内置模拟器 fuzz 和 PDF 报告为基础，
扩展 v0.2 在线回放、v0.2.5 指标评测与受控 fuzz 计划、v0.3 有限度受控 fuzz，
最终对齐任务书中的多协议解析、自动化测试、异常检测、报告输出、部署复现和指标验收要求。
```

## 2. 版本关系

| 版本 | 定位 | 真实发送 | fuzz | 主要价值 |
| --- | --- | --- | --- | --- |
| v0.1 | 本地功能验证版 | 否 | 仅内置模拟器 | 证明离线分析、候选用例生成、模拟器 fuzz 和报告闭环 |
| v0.2 | 在线回放版 | 是，低风险历史请求原样回放 | 否 | 打通真实台架通信链路 |
| v0.2.5 | 指标审查版 | 默认否 | 仅生成计划 | 建立评测体系、授权体系和受控 fuzz 计划 |
| v0.3 | 受控 fuzz 原型版 | 是，白名单内有限度 | 是，有限度 | 形成可验收的受控 fuzz 原型系统 |

版本递进关系：

```text
v0.1 基线版本
  离线分析 + 种子生成 + 候选用例生成 + 内置模拟器 fuzz + PDF 报告
        │
        ▼
v0.2 在线回放版
  Adapter 通信适配层 + 低风险历史请求原样回放 + 安全过滤
        │
        ▼
v0.2.5 指标审查版
  评测集 + 标签集 + 白名单/黑名单 + 受控 fuzz 计划
        │
        ▼
v0.3 受控 fuzz 原型版
  authorization_profile.yaml + SafetyGuard + RateLimiter + StopCondition + Monitor
```

## 3. 总体技术架构

```text
Streamlit UI / CLI / CI-CD
        │
        ▼
Project / Task / Config Manager
        │
        ▼
Data Import & Normalization
        │
        ▼
Protocol Analysis
CAN / CAN FD / ISO-TP / UDS / DoIP / SOME-IP / GNSS / Bluetooth / Wi-Fi
        │
        ▼
Seed Library & Candidate Testcase Library
        │
        ├── mode=simulation_regression
        ├── mode=replay
        ├── mode=fuzz_plan
        └── mode=controlled_fuzz
        │
        ▼
Replay / Fuzz Plan / Controlled Fuzz Runner
        │
        ▼
SafetyGuard
        │
        ▼
RateLimiter + StopCondition
        │
        ▼
Adapter Layer
Simulator / Mock / CAN-ISO-TP / DoIP / SOME-IP
        │
        ▼
Feedback Collector
        │
        ▼
Monitor / Anomaly Detector
        │
        ▼
Result Logger / Finding Manager / PDF Reports / Metrics Evaluation
```

核心原则：

```text
任何在线发送都不能绕过 SafetyGuard。
任何真实台架流量都必须可追溯、可停止、可审查、可报告。
```

## 4. 推荐目录结构

后续开发不建议一次性大规模搬迁 v0.1 代码。推荐冻结 v0.1 已稳定模块，然后按版本新增模块。

```text
src/carfuzz_client/
├── ui/
│   └── app.py
├── importers/
├── validators/
├── analyzers/
├── seed_pipeline/
├── testcase/
├── reports/
├── privacy/
├── demo/
├── online_testing/
│   ├── adapters/
│   ├── replay/
│   ├── safety/
│   ├── feedback/
│   └── runners/
├── evaluation/
│   ├── datasets/
│   ├── metrics.py
│   └── metric_report.py
├── anomaly_detection/
├── issue_management/
└── project_config/
```

推荐新增配置目录：

```text
configs/carfuzz_client/
├── authorization_profile.example.yaml
├── replay_whitelist.example.yaml
├── protocol_label_schema.yaml
└── metric_targets.yaml
```

## 5. 四种执行模式

### 5.1 `mode=simulation_regression`

对应 v0.1 和后续回归测试。目标为内置 UDS UDP 模拟器，不连接真实 ECU，不发送真实 CAN / DoIP / SOME/IP 报文。

用途：

- 验证底层 fuzz 执行链路；
- 验证报告生成和 result.zip 导出；
- 做无台架环境下的功能回归；
- 为 v0.2-v0.3 保留稳定的本地验证入口。

### 5.2 `mode=replay`

对应 v0.2。只允许低风险历史请求原样回放，不生成、不发送变异 fuzz 用例。

流水线：

```text
历史请求
  → 数据筛选
  → 白名单过滤
  → SafetyGuard 校验
  → RateLimiter 限速
  → Adapter 原样发送
  → 响应采集
  → replay_report.pdf
```

### 5.3 `mode=fuzz_plan`

对应 v0.2.5。只生成受控 fuzz 计划，不向真实台架发送变异用例。

输出内容：

- 候选 fuzz 入口；
- 候选 mutation 类型；
- 风险等级；
- 所需授权项；
- 禁止项；
- 推荐发送上限；
- 任务书指标映射。

### 5.4 `mode=controlled_fuzz`

对应 v0.3。默认关闭，只有在 `authorization_profile.yaml` 明确允许、人工确认、SafetyGuard 每条校验通过后，才允许在白名单内执行有限度 fuzz。

约束：

- 只执行甲方授权白名单内的低风险变异；
- 必须通过 `authorization_profile.yaml`；
- 必须经过 UI / CLI 人工确认；
- 必须通过 SafetyGuard 实时校验；
- 必须受 RateLimiter 和 StopCondition 控制；
- 必须记录完整审计日志。

## 6. 受控发送流水线

所有真实在线流量，无论是 v0.2 在线回放还是 v0.3 受控 fuzz，都必须经过同一条安全流水线：

```text
Candidate / Replay Record
  → Mode Gate
  → AuthorizationProfile
  → Protocol Gatekeeper
  → Risk Classifier
  → Human Confirmation
  → SafetyGuard
  → RateLimiter
  → StopCondition
  → Adapter Send
  → Feedback Collector
  → Monitor / Anomaly Detector
  → Audit Log / Report
```

禁止路径：

```text
candidate_testcase → send
payload_hex → adapter.send
mutation_output → raw bus
```

任何代码如果试图绕过授权文件、人工确认、SafetyGuard、RateLimiter 或 StopCondition 直接发送 payload，均应视为设计缺陷。

## 7. Adapter 层设计

Adapter 层负责隔离真实硬件、模拟器、Mock 和协议栈差异。业务层不应直接操作硬件 API。

建议接口：

```text
Adapter.open(config)
Adapter.send(message)
Adapter.recv(timeout_ms)
Adapter.close()
Adapter.health_check()
```

首批建议 Adapter：

| Adapter | 版本目标 | 用途 |
| --- | --- | --- |
| SimulatorUdpAdapter | v0.1/v0.2 | 内置 UDS UDP 模拟器回归 |
| MockAdapter | v0.2 | 单元测试和无硬件调试 |
| CanIsoTpAdapter | v0.2 | UDS over CAN / ISO-TP 在线回放 |
| DoipAdapter | v0.2 | UDS over DoIP 在线回放 |
| SomeipAdapter | v0.3 | SOME/IP 白名单方法调用 |

Adapter 输出应统一为：

```text
tx_record
rx_record
timestamp
status
error_code
latency_ms
raw_response_hex
parsed_response
```

## 8. `authorization_profile.yaml` 设计

文件名建议固定为 `authorization_profile.yaml`。它不是“授权证书”，除非后续引入数字签名；当前阶段定位为可审查、可归档、可复现的授权配置。

示例结构：

```yaml
meta:
  project_name: "CarFuzz"
  project_phase: "v0.3-controlled-fuzz"
  target_platform: "test bench"
  authorization_id: "AUTH-2026-XXXX"
  approved_by: ""
  approved_at: ""
  expires_at: ""
  operator: ""

enabled_modes:
  online_replay: true
  fuzz_plan: true
  controlled_fuzz: false

target_interface:
  access_type: "CAN_ISOTP"
  device_type: "PCAN"
  channel: "PCAN_USBBUS1"
  bitrate: 500000
  is_can_fd: false
  is_extended_id: false
  request_id: "0x7E0"
  response_id: "0x7E8"
  functional_id: "0x7DF"
  timeout_ms: 1000
  inter_request_delay_ms: 200

safety_constraints:
  max_cases_per_round: 50
  max_rate_per_second: 5
  stop_after_consecutive_timeout: 3
  require_manual_confirm: true

protocol_gatekeeper:
  allowed_uds_services: ["0x22", "0x3E"]
  conditionally_allowed_uds_services:
    "0x10":
      allowed_subfunctions: ["0x01", "0x03"]
      forbidden_subfunctions: ["0x02"]
    "0x27":
      allowed_subfunctions: []
      forbidden_subfunctions: ["0x01", "0x02", "0x03", "0x04"]
  forbidden_uds_services: ["0x11", "0x14", "0x2E", "0x31", "0x34", "0x35", "0x36", "0x37", "0x28", "0x85"]

allowed_dids: ["0xF190", "0xF187", "0xF195"]
forbidden_dids: []

someip_gatekeeper:
  allowed_services: []
  allow_state_changing_methods: false
  allow_events: false

allowed_mutations:
  - "boundary_value"
  - "single_field_mutation"
  - "known_did_value_variation"

forbidden_mutations:
  - "random_payload"
  - "oversized_payload"
  - "security_key_mutation"
  - "download_transfer_mutation"
  - "routine_control_mutation"
```

v0.3 三重门禁：

```text
1. authorization_profile.yaml 授权允许
2. UI / CLI 人工确认
3. SafetyGuard 对每条用例实时校验通过
```

任一条件不满足，都不能发送。

## 9. v0.2 在线回放方案

目标：

```text
打通真实台架通信链路，但不做 fuzz。
```

功能范围：

- 保留 v0.1 全部功能；
- 新增 Adapter 层；
- 支持 UDS over CAN / ISO-TP 在线回放；
- 支持 UDS over DoIP 在线回放；
- 支持低风险历史请求筛选；
- 支持高风险服务过滤；
- 支持连续 timeout 熔断；
- 输出 `replay_report.pdf`。

v0.2 禁止：

- 禁止发送变异 payload；
- 禁止执行 controlled_fuzz；
- 禁止把 `candidate_testcases` 当作真实执行结果；
- 禁止绕过 `authorization_profile.yaml` 或 SafetyGuard。

v0.2 UI 建议入口：

- 在线回放配置；
- 台架接口参数；
- 回放白名单；
- SafetyGuard 预检查；
- 执行在线回放；
- 回放报告下载。

## 10. v0.2.5 指标审查方案

目标：

```text
建立任务书指标评测体系和受控 fuzz 计划审查体系。
```

建议评测集：

| 评测集 | 来源 | 目的 |
| --- | --- | --- |
| 离线解析评测集 | 甲方线下数据 + 标注 | 验证协议解析准确率 |
| 在线回放评测集 | 白名单历史请求 | 验证执行成功率 |
| 异常检测评测集 | 模拟器异常 + 标注样本 | 验证异常检测召回率 |
| 稳定性评测集 | 长时间回归任务 | 验证连续运行能力 |

v0.2.5 输出：

- 协议解析准确率报告；
- 在线回放成功率报告；
- 异常检测召回率评估报告；
- 受控 fuzz 计划；
- 高风险项过滤清单；
- 授权缺口清单；
- `v0.2.5_受控fuzz计划报告.pdf`。

v0.2.5 禁止：

- 禁止发送变异用例；
- 禁止启用 `controlled_fuzz`；
- 禁止把 fuzz 计划描述为真实执行结果。

## 11. v0.3 受控 fuzz 方案

目标：

```text
在甲方授权范围内，对真实台架执行有限度、可控、可停止、可追溯的低风险 fuzz。
```

允许范围应从低风险入口开始，例如：

- 甲方确认可读 DID 的 UDS 0x22；
- TesterPresent 0x3E；
- 甲方确认安全的 DiagnosticSessionControl 子功能；
- SOME/IP 中甲方确认的只读 Method；
- 不改变 ECU 持久状态的低风险边界值变异。

v0.3 必须具备：

- `authorization_profile.yaml` 加载和校验；
- 人工确认；
- SafetyGuard 实时校验；
- RateLimiter；
- StopCondition；
- Monitor；
- 审计日志；
- `controlled_fuzz_report.pdf`。

v0.3 异常检测至少包括：

- 连续 timeout；
- 响应 NRC 异常分布；
- 响应延迟突增；
- 连接中断；
- 模拟器/台架健康检查失败；
- 用例执行成功率下降。

## 12. 稳定性测试设计

稳定性测试分层执行：

| 阶段 | 时长 | 目标 |
| --- | --- | --- |
| v0.1 回归 | 5-10 分钟 | 验证离线流程、模拟器 fuzz、报告导出 |
| v0.2 内部验收 | 10-30 分钟 | 验证在线回放链路和熔断 |
| v0.3 内部验收 | 30 分钟 | 快速判断核心流程是否稳定 |
| v0.3 甲方试测 | 2-4 小时 | 验证现场可用性 |
| 任务书正式验收 | 72 小时 | 对齐任务书稳定性指标 |

如果 v0.3 暂时只完成 30 分钟内部稳定性验证，报告必须写明：

```text
v0.3 已完成内部稳定性验证；
72 小时长稳测试作为任务书正式验收测试项，在甲方确认环境后执行。
```

不得把 30 分钟测试描述为已经满足 72 小时稳定性指标。

## 13. 六张甲方沟通表

| 表名 | 用途 |
| --- | --- |
| 线下数据清单 | 确认数据来源、协议类型、格式、标签和是否可入报告 |
| 协议解析标注表 | 建立协议解析准确率评测基准 |
| 台架接口参数表 | 确认硬件、通道、ID、地址、timeout、发送间隔 |
| 在线回放白名单表 | 明确 v0.2 可回放服务、DID/Method、数量和熔断条件 |
| 受控 fuzz 授权表 | 明确 v0.3 可 fuzz 范围、mutation 类型、限速和人工确认要求 |
| 任务书指标确认表 | 明确解析准确率、执行成功率、异常召回率、72 小时稳定性计算方式 |

六张表的字段详见 [`甲方沟通材料清单.md`](甲方沟通材料清单.md)。

## 14. 开发阶段拆分

### 阶段 0：v0.1 基线冻结

- 运行全部测试；
- 保存 v0.1 安装包、使用说明和 PDF 报告样例；
- 建立 v0.1 回归测试脚本；
- 后续修改不得破坏 v0.1 已通过功能。

验收：v0.1 可随时回退，且功能不被后续开发破坏。

### 阶段 1：新模块骨架

- 新增 online_testing；
- 新增 evaluation；
- 新增 anomaly_detection；
- 新增 issue_management；
- 新增 project_config；
- 不大规模搬迁 v0.1 代码。

验收：新增模块可独立导入，现有测试通过。

### 阶段 2：v0.2 多协议解析增强

- 增强 CAN/CAN FD、UDS、DoIP、SOME/IP 字段解析；
- 增加标注集和解析准确率统计；
- 输出协议解析评测报告。

验收：可导入甲方线下数据，协议解析统计可复现。

### 阶段 3：v0.2 在线回放

- 实现 Adapter 基础接口；
- 实现 replay runner；
- 接入 `authorization_profile.yaml`；
- 接入 SafetyGuard、RateLimiter、StopCondition；
- 输出 replay report。

验收：只回放白名单历史请求，不做 fuzz。

### 阶段 4：v0.2.5 指标评测

- 实现任务书指标映射；
- 计算解析准确率、执行成功率、异常召回率；
- 建立稳定性测试计划；
- 输出指标审查报告。

验收：指标口径清晰，可与甲方确认。

### 阶段 5：v0.2.5 受控 fuzz 计划

- 解析授权文件；
- 根据 high_value_entries 和 candidate_testcases 生成 fuzz plan；
- 标注风险等级、授权状态、禁止原因；
- 不发送变异用例。

验收：只生成计划，不执行真实 fuzz。

### 阶段 6：v0.3 受控 fuzz 执行

- controlled_fuzz 默认关闭；
- 仅在授权、人工确认、SafetyGuard 通过后执行；
- 接入 Monitor 和 StopCondition；
- 输出 controlled_fuzz report。

验收：白名单内有限度 fuzz 可执行、可停止、可追溯。

### 阶段 7：v0.3 验收报告与封装

- 输出技术路线可行性分析；
- 输出测试用例库；
- 输出部署手册；
- 输出 v0.3 原型系统包；
- 输出任务书指标验收报告。

验收：v0.1-v0.3 功能链路完整，第三方可按部署手册复现。

## 15. 最终交付物

建议交付结构：

```text
CarFuzz_v0.3_Prototype/
├── CarFuzzClient.exe
├── 使用说明.md
├── 部署手册.md
├── 测试边界说明.md
├── 技术路线可行性分析报告.pdf
├── 任务书指标验收报告.pdf
├── v0.2_在线回放测试报告.pdf
├── v0.2.5_受控fuzz计划报告.pdf
├── v0.3_有限度fuzz测试报告.pdf
├── configs/
│   ├── authorization_profile.yaml
│   ├── replay_whitelist.yaml
│   └── metric_targets.yaml
├── sample_data/
├── output/
├── logs/
└── result_packages/
```

任务书层面的交付物：

- 技术路线可行性分析报告；
- 测试用例库；
- 实物原型系统；
- 部署手册；
- 自动化测试报告；
- 异常检测与问题闭环记录；
- 指标验收报告。

## 16. 验收标准

### v0.2 验收

- v0.1 全部功能保留；
- 能加载台架接口参数；
- 能加载在线回放白名单；
- 能执行低风险历史请求原样回放；
- 不发送变异 fuzz 用例；
- SafetyGuard、RateLimiter、StopCondition 生效；
- 能输出 `replay_report.pdf`。

### v0.2.5 验收

- 能建立协议解析评测集；
- 能输出任务书指标口径；
- 能生成受控 fuzz 计划；
- 能标注授权缺口和禁止项；
- 不向真实台架发送变异用例；
- 能输出 `v0.2.5_受控fuzz计划报告.pdf`。

### v0.3 验收

- `controlled_fuzz` 默认关闭；
- 授权文件、人工确认、SafetyGuard 三重门禁生效；
- 仅执行白名单内有限度 fuzz；
- RateLimiter 和 StopCondition 生效；
- 异常检测和审计日志可追溯；
- 能输出 `controlled_fuzz_report.pdf`。

### 任务书正式验收

- 多协议解析能力可评测；
- 自动化测试执行成功率可统计；
- 异常检测召回率可计算；
- 72 小时稳定性测试有明确环境、脚本、日志和报告；
- 部署手册可指导第三方复现部署和测试。
