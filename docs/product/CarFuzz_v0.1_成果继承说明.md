# CarFuzz v0.1 成果继承说明

## 1. 结论

CarFuzz v0.1 不废弃。v0.1 是后续 v0.2、v0.2.5、v0.3 的稳定基础模块，后续版本应在保持 v0.1 已通过功能不被破坏的前提下新增能力。

v0.1 的定位从“内部试测版本”升级为最终系统中的基础能力层：

```text
离线分析基础模块
种子生成基础模块
候选用例生成基础模块
内置模拟器回归模块
PDF 报告基础模块
```

## 2. v0.1 已完成能力

| 模块 | 已完成能力 | 后续继承方式 |
| --- | --- | --- |
| CSV 导入 / 内置样例数据 | 读取甲方 CSV 格式和内置样例数据 | 作为 v0.2-v0.3 数据入口之一 |
| 数据校验 | 校验字段、协议枚举、hex、CAN ID、UDS service 等 | 作为在线回放前的数据质量检查 |
| 协议统计 | 输出协议分布、服务统计、高价值入口 | 作为 fuzz plan 和指标报告输入 |
| 种子生成 | 复用 fuzz_seed_gen 生成 seeds、templates、interactions、message_catalog | 作为 v0.2.5/v0.3 种子库基础 |
| 候选用例生成 | 输出 `candidate_testcases`，全部 `not_executed` | 作为 v0.2.5 fuzz plan 的来源 |
| 内置 UDS UDP 模拟器 fuzz | 验证 fuzz 执行链路 | 作为 v0.2-v0.3 回归测试入口 |
| PDF 报告 | 输出甲方可读本地报告 | 作为后续 replay / controlled fuzz 报告模板基础 |
| result.zip | 打包 PDF、候选用例、种子、privacy_feedback、summary | 作为后续结果包形态基础 |

## 3. 后续版本中的角色

### 3.1 v0.2

v0.2 新增在线回放，但不做 fuzz。v0.1 的离线导入、校验、协议统计和种子分析结果用于筛选低风险历史请求，并为在线回放白名单提供参考。

v0.2 不应把 `candidate_testcases` 直接发送到真实总线。在线回放只能使用授权白名单内的历史请求原样回放。

### 3.2 v0.2.5

v0.2.5 建立指标评测和受控 fuzz 计划。v0.1 生成的 high_value_entries、seeds、candidate_testcases 可作为 fuzz plan 输入，但输出仍然是计划，不是真实执行结果。

### 3.3 v0.3

v0.3 才进入有限度受控 fuzz。即使进入 v0.3，v0.1 模块仍然承担离线预处理、种子生成、候选用例生成、模拟器回归和报告基础能力。

所有真实发送必须经过 `authorization_profile.yaml`、人工确认、SafetyGuard、RateLimiter、StopCondition，不能从 v0.1 候选用例直接发送。

## 4. 不允许的继承方式

- 不允许把 v0.1 的 `candidate_testcases` 改名为 `executed_testcases`；
- 不允许把 v0.1 的候选用例描述成真实 ECU 执行结果；
- 不允许把 v0.1 UI 的 dry-run 模式加回来；
- 不允许新增真实 ECU / CAN / DoIP / SOME/IP 发送入口到 v0.1 UI；
- 不允许为了 v0.2-v0.3 一次性大规模搬迁 v0.1 已稳定代码；
- 不允许破坏 v0.1 已经通过的打包、PDF 报告和 result.zip 流程。

## 5. 回归要求

后续每次修改都应执行：

```bash
python -m compileall -q src tests scripts
python -m unittest discover -s tests -v
```

涉及 UI、报告、打包或模拟器链路的修改，还应额外做 v0.1 本地流程回归，确认：

- 页面没有 dry-run 字样；
- 页面没有真实 ECU / 真实 CAN / 真实 DoIP 发送入口；
- 内置样例数据可加载；
- 数据校验、协议分析、种子生成、候选用例生成可执行；
- 内置 UDS UDP 模拟器 fuzz 可执行；
- PDF 报告和 result.zip 可生成；
- `privacy_feedback.json` 不包含 payload。
