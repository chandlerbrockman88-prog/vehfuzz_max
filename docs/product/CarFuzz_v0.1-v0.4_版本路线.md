# CarFuzz v0.1-v0.4 版本路线

## 产品定位

CarFuzz 的目标产品形态是 **CarFuzz 本地私有化台架测试客户端**。

面向甲方交付时，用户不需要理解 Python 环境、源码目录、命令行脚本、模拟器启动细节或 vehfuzz 配置结构，而是通过本地客户端完成：

```text
台架数据导入
-> 协议分析
-> 种子生成
-> 候选用例生成
-> 模拟器 fuzz 演示
-> 在线回放
-> 受控 fuzz
-> 报告导出
```

## 总体架构

项目分为三层：

- `fuzz_seed_gen`：底层协议资产生产线，负责数据标准化、消息目录、请求响应关系、模板、种子和 `ProtocolKnowledgePackage`。
- `vehfuzz`：中层 fuzz 执行引擎，负责 campaign 执行、发收、oracle、统计和报告。
- `carfuzz_client`：产品层，负责甲方数据导入、校验、协议统计、候选用例、报告、脱敏反馈、安全边界、模拟器 demo 和最终客户端体验。

## v0.1：本地功能验证版

v0.1 = 离线准备 + 内置模拟器 fuzz demo。

目标是回答两个问题：

```text
1. CarFuzz 能不能处理甲方台架数据？
2. CarFuzz 有没有真实的 fuzz 执行闭环演示？
```

v0.1 不连接真实 ECU，不发送真实 CAN/DoIP/SOME/IP 报文，不做真实在线 fuzz。

核心能力：

- CSV 数据导入和数据校验。
- CAN/UDS/DoIP/SOME/IP/UNKNOWN 协议统计分析。
- 复用 `fuzz_seed_gen` 生成 `ProtocolKnowledgePackage`。
- 生成 `candidate_testcases`，全部标记为 `not_executed`。
- 导出离线报告和脱敏反馈。
- 封装内置 UDS UDP simulator + vehfuzz demo。
- 展示 cases、tx、rx、errors、anomalies。

## v0.2：在线回放验证版

v0.2 优先做 UDS over CAN/ISO-TP 在线回放，不直接 fuzz。

目标是验证系统可以连接甲方台架，发送历史请求，接收真实响应，并记录反馈。

流程：

```text
v0.1 历史请求
-> 配置 CAN/ISO-TP 参数
-> 筛选低风险请求
-> 连接台架
-> 原样回放
-> 接收响应或 timeout
-> 生成 replay_report
```

v0.2 不做随机变异，不做真实 fuzz。

## v0.3：受控在线 fuzz 版

v0.3 开始进入真实台架 fuzz，但必须受控。

默认允许低风险服务，例如：

- `0x10 DiagnosticSessionControl`
- `0x22 ReadDataByIdentifier`
- `0x3E TesterPresent`
- 甲方确认安全的只读 DID

默认禁止高风险服务，例如：

- `0x11 ECUReset`
- `0x14 ClearDTC`
- `0x27 SecurityAccess key send`
- `0x2E WriteDataByIdentifier`
- 高风险 `0x31 RoutineControl`
- `0x34/0x36/0x37` 下载传输相关服务

目标是证明 CarFuzz 可以在授权和白名单限制下安全地执行低风险真实 fuzz。

## v0.4：完整反馈驱动 fuzz 版

v0.4 面向更完整的工程化 fuzz campaign。

能力包括：

- 反馈驱动调度。
- 遗传算法策略。
- 异常复现。
- DTC 前后对比。
- ECU reset/recovery。
- 长时间 campaign。
- 多 ECU 和网关场景。
- DoIP/SOME/IP 深度支持。
- 高质量报告和审计记录。

## 路线总结

```text
v0.1：本地功能验证版 = 离线准备 + 模拟器 fuzz demo
v0.2：在线回放验证版 = 真实台架通信反馈验证
v0.3：受控在线 fuzz 版 = 白名单低风险真实 fuzz
v0.4：完整反馈驱动 fuzz 版 = 工业级 fuzz campaign 系统
```
