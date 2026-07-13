# Fixtures

这里存放第一组在没有真实整车数据时使用的开发夹具。

当前先提供一份 `demo_trace.jsonl`，覆盖：

1. `CAN` 周期消息
2. `UDS over CAN` 请求/响应
3. `SOME/IP` 请求/响应
4. `DoIP` 请求/响应

它的目的不是精确模拟某个 OEM 的真实协议，而是驱动以下开发能力：

1. 规范化输入
2. 消息目录生成
3. 请求-响应候选发现
4. 模板线索推断
5. 种子提取
6. `ProtocolKnowledgePackage` 打包
