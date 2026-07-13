# 受控 fuzz 授权表

用途：限定 v0.3 `controlled_fuzz` 的白名单范围。没有该表和 `authorization_profile.yaml` 不得执行真实受控 fuzz。

安全边界：

- v0.3 `controlled_fuzz` 默认关闭。
- 所有真实受控 fuzz 必须经过 `authorization_profile.yaml`、人工确认、SafetyGuard、RateLimiter、StopCondition。
- 禁止绕过安全策略直接发送 payload。
- 默认禁止 ECUReset、ClearDTC、WriteData、RoutineControl 高风险例程、刷写相关服务、SecurityAccess key 发送等高风险操作。

| 目标 ECU | 允许 fuzz 服务 | 允许 DID / Method | 允许 mutation 类型 | 最大用例数 | 限速 | 禁止项 | StopCondition | 异常处理方式 | 是否需要人工确认 | 审批人 | 有效期 | 备注 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |  |  |  | 是 |  |  |  |

填写说明：

- “是否需要人工确认”在 v0.3 中必须为“是”。
- “允许 mutation 类型”建议只填写 boundary_value、single_field_mutation、known_did_value_variation 等低风险类型。
- “禁止项”应明确高风险服务、随机 payload、超长 payload、安全解锁、刷写和状态改变类操作。
- 授权表确认后，应转换为 `authorization_profile.yaml` 并随测试报告归档。
