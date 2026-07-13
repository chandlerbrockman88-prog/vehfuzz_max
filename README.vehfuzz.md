# VehFuzz

VehFuzz 是一个面向车载协议场景的黑盒模糊测试平台。项目当前保留两条顶层链路：

- `run`：在线黑盒 fuzz 主链
- `discover`：被动监听与离线流量分析链路

`run` 负责真实执行测试输入、接收响应、记录行为、做异常判定，并在运行过程中持续沉淀模板和证据；`discover` 负责监听已有流量、解析消息、关联请求响应、生成协议分析结果和模板。本文档中的五层架构描述对象是 `run`；`discover` 在后文单独说明。

## 1. 当前项目状态

当前项目已经打通 `run` 主链，主线能力围绕真实黑盒场景组织：

- 输入来自外部接口与协议种子
- 反馈来自响应内容、负响应码、时延、错误、掉线和状态变化
- 输出包括事件、测试用例、重放记录、逆向结果、证据和结论

当前完成度最高、验证最充分的主链是 **UDS 在线黑盒 fuzz 链路**。这一条链路已经完成：

- 协议感知变异
- 状态序列组织
- 黑盒反馈驱动
- 运行期协议逆向与模板更新
- 结果落盘与报告生成

当前本地验证环境采用 **UDS UDP 模拟目标**。这套环境重点验证 UDS 服务语义、状态机推进和黑盒反馈闭环。真实 CAN、ISO-TP、DoIP、网关与多 ECU 环境的联调工作在后续阶段继续推进。

## 2. 快速开始

### 2.1 安装依赖

VehFuzz 直接通过 `scripts/vehfuzz.py` 启动，脚本会自动注入 `src/` 路径。

```bash
pip install -r requirements.txt
```

### 2.2 查看版本

```bash
python scripts/vehfuzz.py --version
```

### 2.3 预览默认 `run` 配置

仓库根目录下的 `configs/` 默认示例面向 **UDS over ISO-TP / SocketCAN** 场景。

```bash
python scripts/vehfuzz.py run --config-dir configs --runs-dir runs --dry-run
```

### 2.4 本地快速验证：UDS UDP 模拟器

先启动模拟器：

```bash
python scripts/simulators/uds_udp_simulator.py --host 127.0.0.1 --port 17001
```

再执行 `basic` 基线：

```bash
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-basic --runs-dir runs
```

执行 `genetic` 基线：

```bash
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-genetic --runs-dir runs
```

只创建运行目录和配置快照：

```bash
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-genetic --runs-dir runs --no-exec
```

导出 JUnit XML：

```bash
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-genetic --runs-dir runs --output-junit results.xml
```

### 2.5 `discover` 示例

在线被动监听：

```bash
python scripts/vehfuzz.py discover --adapter-type socketcan --channel can0 --protocol raw --duration 30
```

离线流量分析：

```bash
python scripts/vehfuzz.py discover --mode offline --adapter-type pcap_replay --adapter-path path/to/input.pcapng --protocol raw --duration 30
```

## 3. 顶层目录

```text
vehfuzz/
├─ configs/                    默认配置与各协议基线配置
├─ runs/                       常规运行产物目录
├─ runs_validation/            验证阶段保存的典型运行结果
├─ scripts/
│  ├─ vehfuzz.py               CLI 启动脚本
│  └─ simulators/
│     └─ uds_udp_simulator.py  UDS UDP 模拟目标
├─ src/vehfuzz/
│  ├─ cli/                     顶层命令入口
│  ├─ core/                    run 主链核心实现
│  ├─ plugins/                 适配器 / 协议 / oracle 插件
│  ├─ protocols/               协议解析与辅助实现
│  ├─ analysis/                指标、逆向分析、ML 检测
│  ├─ output/                  产物落盘与报告
│  └─ runners/                 discover / boofuzz 运行器
└─ README.md
```

## 4. `run` 模式的五层架构

### 4.1 总体说明

`run` 模式按五层理解：

1. 硬件接口层
2. 协议适配层
3. 模糊测试引擎层
4. 监控与判定层
5. 应用与结果层

这个分层是整体架构分层。实际代码里，每一层内部还会继续细分。例如引擎层内部继续分成策略、调度、执行器、运行时记录；监控与判定层内部继续分成 oracle、metrics、monitor。

### 4.2 第一层：硬件接口层

职责：

- 打开与关闭具体接口
- 发送原始消息
- 接收原始消息
- 屏蔽底层链路差异

主要代码：

- `src/vehfuzz/plugins/adapters/`
- `src/vehfuzz/adapters/pool.py`

当前内置接口覆盖：

- `socketcan`
- `isotp`
- `udp`
- `tcp`
- `doip`
- `serial`
- `bluetooth`
- `wifi`
- `usb`
- `cellular`
- `gnss`
- `pcap_replay`

这一层把不同现场链路统一成一致的发送、接收和资源管理接口。

### 4.3 第二层：协议适配层

职责：

- 按协议类型创建协议对象
- 将种子与变异结果组装成可发送消息
- 解析响应为结构化字段
- 提供协议语义摘要，供上层进行黑盒反馈与异常判定

主要代码：

- `src/vehfuzz/core/plugins.py`
- `src/vehfuzz/plugins/protocols/`
- `src/vehfuzz/protocols/parsers/`
- `src/vehfuzz/core/blackbox_runtime.py`

协议适配层包含两个核心部分：

- 协议插件：负责构造请求消息
- 协议解析器：负责提取服务号、子功能、负响应码、逻辑地址、消息类型等结构信息

`run` 主链使用这层输出的结构化响应语义建立黑盒反馈模型。

### 4.4 第三层：模糊测试引擎层

职责：

- 选择输入
- 生成变异
- 决定执行顺序
- 执行请求与接收响应
- 把执行过程沉淀为事件、统计与重放记录

主要代码：

- `src/vehfuzz/core/strategies/basic.py`
- `src/vehfuzz/core/strategies/genetic.py`
- `src/vehfuzz/core/genetic.py`
- `src/vehfuzz/core/mutators/`
- `src/vehfuzz/core/scheduler.py`
- `src/vehfuzz/core/executor.py`
- `src/vehfuzz/core/strategy_runtime.py`

这一层内部继续分成四部分：

#### 4.4.1 策略层

当前支持两类策略：

- `basic`
  - 基于种子和变异器逐步生成测试输入
- `genetic`
  - 基于种群、适应度、反馈和进化过程生成测试输入

#### 4.4.2 调度层

当前支持：

- `sequential`
- `parallel`

调度层负责控制用例执行顺序和并发方式。

#### 4.4.3 执行器层

执行器负责把一条测试真正送到目标端，包括：

- 调用协议对象生成发送消息
- 调用 adapter 发送和接收
- 处理超时、错误和正常响应
- 返回统一结构的执行结果

#### 4.4.4 运行时记录层

运行时记录层负责生成：

- `events.jsonl`
- `testcases.jsonl`
- replay session
- metrics / monitor 更新

### 4.5 第四层：监控与判定层

职责：

- 汇总运行状态
- 判定异常
- 保存证据和结论

主要代码：

- `src/vehfuzz/plugins/oracles/`
- `src/vehfuzz/analysis/metrics.py`
- `src/vehfuzz/output/monitor.py`

这层当前重点由 Oracle 驱动。Oracle 主要依据以下信号进行判定：

- 超时
- 协议错误
- 负响应码
- 响应时延异常
- 连接中断或异常返回
- 统计行为异常

### 4.6 第五层：应用与结果层

职责：

- 接收命令
- 读取配置
- 组织一次完整运行
- 落盘产物
- 输出报告

主要代码：

- `src/vehfuzz/cli/main.py`
- `src/vehfuzz/cli/run_command.py`
- `src/vehfuzz/core/campaign_runner.py`
- `src/vehfuzz/core/blackbox_results.py`
- `src/vehfuzz/output/runtime_reports.py`
- `src/vehfuzz/output/artifacts.py`
- `src/vehfuzz/output/junit_xml.py`

## 5. `run` 主链的实际执行流程

`run` 主链的代码调用关系可以概括为：

1. CLI 读取 `config-dir`
2. 合并 `target / campaign / oracle / seeds / protocol_template`
3. `campaign_runner` 创建协议、适配器池、oracle、metrics、monitor、replay
4. 根据 `backend` 进入具体执行后端
5. 若 `backend=vehfuzz`，根据 `strategy` 进入 `basic` 或 `genetic`
6. 策略层生成用例，调度层安排顺序，执行器完成收发
7. 响应进入协议解析、黑盒反馈、oracle 判定和运行时逆向
8. 生成事件、测试用例、证据、结论、模板和总结报告

## 6. `run` 支持的后端与引擎

### 6.1 `backend: vehfuzz`

这是项目自研在线主链。当前支持：

- `strategy: basic`
- `strategy: genetic`

运行期协议逆向与模板回灌能力挂接在这条主链上，`basic` 和 `genetic` 都能使用这套能力。

### 6.2 `backend: boofuzz`

这是外接 `boofuzz` 的兼容执行后端。VehFuzz 负责：

- 调起外部 boofuzz 脚本
- 回收 `CSV / stdout / stderr`
- 统一结果产物格式

当前这条链路侧重外部执行器编排和结果回收。运行期协议逆向与模板回灌当前挂接在 `vehfuzz` 自研主链上。

## 7. UDS 主链

### 7.1 当前覆盖的核心服务

当前重点覆盖的 UDS 服务包括：

- `0x10 DiagnosticSessionControl`
- `0x27 SecurityAccess`
- `0x22 ReadDataByIdentifier`
- `0x2E WriteDataByIdentifier`
- `0x31 RoutineControl`
- `0x3E TesterPresent`

这些服务构成了会话控制、权限控制、数据访问、例程执行和会话保活的核心诊断路径。

### 7.2 种子与请求示例

当前 UDS 种子可以非常简化，例如：

- `10 01`
- `10 03`
- `22 F1 90`
- `27 01`
- `3E 00`

含义示例：

- `10 03`：进入扩展会话
- `27 01`：请求安全访问种子
- `22 F1 90`：读取 DID `F190`
- `3E 00`：发送 TesterPresent 保持当前会话

这类字节串表示 **UDS 服务层 payload**。在真实车载链路中，它们还会继续挂接到 ISO-TP、CAN 或 DoIP 之上。

### 7.3 变异粒度

当前 UDS 主链的变异粒度覆盖：

- SID 级
- SubFunction 级
- DID / Routine ID 级
- 数据负载级
- 序列级与状态级

例如：

- `10 03 -> 10 02`：会话类型变异
- `27 01 -> 27 03`：安全访问级别变异
- `22 F1 90 -> 22 F1 99`：DID 目标变异
- `2E F1 99 12 34 -> 2E F1 99 FF FF`：写入数据变异

### 7.4 状态推进能力

UDS 主链具备显式状态推进能力，重点覆盖：

- 会话切换
- 安全访问 seed/key 过程
- TesterPresent 保活
- 读 / 写 / 例程控制的前后继请求跟进

典型序列示例：

```text
10 03 -> 27 01 -> 27 02 <key> -> 22 F1 99
10 03 -> 27 01 -> 27 02 <key> -> 2E F1 99 12 34 -> 31 01 02 03
```

这类序列体现了 UDS 场景中的核心事实：同一个服务是否可执行，取决于当前会话、安全级别、前置步骤和时序条件。

### 7.5 黑盒反馈

UDS 主链当前使用的核心观测项包括：

- 响应类型
- NRC
- 响应时延
- 请求 / 响应分组
- 状态转移命中情况
- 超时与错误

这些观测项会进入反馈环路，驱动后续候选选择、优先级调整、序列恢复和模板更新。

### 7.6 运行期逆向

运行期逆向模块会持续从执行结果中提取：

- `request_profiles`
- `response_rules`
- `preconditions`
- `transition_hints`
- `sequence_templates`

这些结果会重新写回后续执行流程，提升状态探索效率和输入组织质量。

### 7.7 UDS UDP 模拟器的作用

当前本地验证环境采用 `scripts/simulators/uds_udp_simulator.py`。它的下层承载模型是：

- `udp adapter` 发送一条 UDP 数据报
- 模拟器将这条 UDP 数据报整体视为一条完整 UDS 请求 payload
- 模拟器返回一条完整 UDS 响应 payload

模拟器内部维护按客户端区分的诊断状态，包括：

- 当前会话
- 已解锁安全级别
- 待完成的 seed/key 过程
- 安全访问失败计数与锁定时间
- 例程运行状态
- 受保护 DID 的读写状态

因此，这套环境已经能够验证：

- UDS 服务语义
- 会话与权限状态机
- 状态序列推进
- 黑盒反馈建模
- 运行期模板更新闭环

### 7.8 真实 UDS 链路与当前验证环境的关系

真实环境里的 UDS 常见链路包括：

- `UDS -> ISO-TP -> CAN / CAN FD`
- `UDS -> DoIP -> TCP/IP -> Ethernet`

当前 UDP 模拟环境重点验证 **UDS 服务层和黑盒反馈层**；后续台架阶段继续覆盖：

- ISO-TP 分帧与流控
- CAN ID 与 DoIP 逻辑地址
- 网关转发
- 多 ECU 并发场景
- 总线负载与现场链路时序

## 8. 配置体系

一次 `run` 典型由以下文件组成：

- `target.yaml`：目标与适配器
- `campaign.yaml`：执行后端、策略、协议、调度、种子、模板
- `oracle.yaml`：异常判定配置
- `seeds.hex`：初始种子
- `protocol_template.json`：可选的初始模板

### 8.1 `target.yaml`

示例：

```yaml
target:
  name: uds-target
  type: ecu
  adapter:
    type: isotp
    channel: can0
    interface: socketcan
    tx_id: 0x7E0
    rx_id: 0x7E8
    is_extended: false
    fd: false
```

### 8.2 `campaign.yaml`

示例：

```yaml
campaign:
  name: uds-basic-isotp
  backend: vehfuzz
  strategy: basic
  protocol: uds
  mode: online
  cases: 200
  rx_timeout_s: 0.2
  require_rx: true
  schedule:
    mode: sequential
    max_parallel: 1
  seed:
    type: hex
    path: seeds.hex
  mutators:
    - type: uds
    - type: interesting
    - type: havoc
      max_ops: 4
```

### 8.3 `oracle.yaml`

示例：

```yaml
oracle:
  type: full
  config: {}
```

### 8.4 `seeds.hex`

示例：

```text
1001
1003
220190
2701
3E00
```

### 8.5 `protocol_template.json`

模板可由已有配置提供，也可由运行期逆向动态生成和更新。模板中常见的信息包括：

- 字段布局
- 响应规则
- 前置条件
- 序列模板
- 状态转移提示
- 请求画像与可变异范围

## 9. 产物说明

一次 `run` 结束后，典型目录结构如下：

```text
runs/<run_id>/
├─ manifest.json
├─ report.md
├─ configs/
│  └─ ...
└─ artifacts/
   ├─ summary.json
   ├─ events.jsonl
   ├─ testcases.jsonl
   ├─ evidences.jsonl
   ├─ findings.json
   ├─ replay/
   │  └─ <session>.json
   └─ reverse/
      ├─ analysis.json
      ├─ protocol_template.json
      └─ active_protocol_template.json
```

各产物作用如下：

- `manifest.json`
  - 本次运行的元信息
- `report.md`
  - 面向人工阅读的汇总报告
- `summary.json`
  - 面向程序与脚本消费的汇总结果
- `events.jsonl`
  - 原始事件流
- `testcases.jsonl`
  - 结构化测试用例与执行结果
- `evidences.jsonl`
  - 证据记录
- `findings.json`
  - 异常与发现汇总
- `replay/*.json`
  - 重放会话
- `reverse/*.json`
  - 运行期逆向分析和模板结果

若 `backend=boofuzz`，还会额外生成：

- `artifacts/boofuzz.csv`
- `artifacts/boofuzz.stdout.log`
- `artifacts/boofuzz.stderr.log`

## 10. `discover` 模式

### 10.1 定位

`discover` 是独立于 `run` 的协议分析链路。它负责：

- 在线被动监听
- 离线流量回放
- 协议字段分析
- 请求 / 响应关联
- 消息聚类
- 模板生成

### 10.2 输入方式

`discover` 当前有两种输入方式：

- 在线监听：从现场接口持续接收流量
- 离线分析：从 `pcap_replay` 等文件输入读取流量

### 10.3 输出结果

`discover` 当前生成的核心产物包括：

- `artifacts/events.jsonl`
- `artifacts/reverse/analysis.json`
- `artifacts/reverse/protocol_template.json`
- `artifacts/summary.json`
- `report.md`

### 10.4 与 `run` 的关系

`discover` 负责 **被动协议逆向**：从已有流量中提取消息分组、字段边界、关联关系和模板线索。

`run` 主链中的运行期逆向负责 **主动交互中的在线逆向**：在实际发包与反馈过程中提取请求画像、响应规则、前置条件和状态转移线索。

项目当前已经形成清晰分工：

- `discover`：监听 / 回放 / 离线分析
- `run`：在线测试 / 反馈建模 / 运行期模板更新

## 11. 当前内置支持范围

### 11.1 协议插件

当前内置协议覆盖：

- `raw`
- `can`
- `can_dbc`
- `uds`
- `doip`
- `someip`
- `someip_sd`
- `gbt27930`
- `bluetooth`
- `wifi`
- `nmea / gnss`

### 11.2 适配器插件

当前内置适配器覆盖：

- `socketcan`
- `isotp`
- `udp`
- `tcp`
- `doip`
- `serial`
- `bluetooth`
- `wifi`
- `usb`
- `cellular`
- `gnss`
- `pcap_replay`

### 11.3 Oracle

当前内置 oracle 覆盖：

- `basic`
- `anomaly`
- `crash_classifier`
- `ml`
- `composite`
- `full`

## 12. 当前重点与后续方向

当前项目重点聚焦在以下方向：

- 完善 `run` 主链在真实黑盒场景下的执行能力
- 持续提升 UDS 主链的状态探索和反馈驱动能力
- 将运行期逆向结果更稳定地转化为高质量模板
- 推进真实 CAN / ISO-TP / DoIP / 网关环境联调
- 扩展多 ECU、多链路、网关转发和复杂状态场景
- 继续增强在线主动逆向能力与协议感知变异质量

## 13. 入口文件

- CLI 启动脚本：`scripts/vehfuzz.py`
- `run` 命令入口：`src/vehfuzz/cli/run_command.py`
- `discover` 命令入口：`src/vehfuzz/cli/discover_command.py`
- `run` 主编排：`src/vehfuzz/core/campaign_runner.py`
- UDS UDP 模拟器：`scripts/simulators/uds_udp_simulator.py`

