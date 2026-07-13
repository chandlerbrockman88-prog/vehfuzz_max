# CarFuzz 操作手册

> **最后验证**: 2026-07-05 · commit `14a8e96`
> **覆盖范围**: `src/{fuzz_seed_gen, vehfuzz, carfuzz_ui, carfuzz_client}` sibling 包 + `scripts/` 工具脚本
> 改动代码时请同步刷新本手册对应章节,并更新顶端的"最后验证"日期与 commit。

---

## 0. 维护本手册

本手册是项目的**单一操作真源**。原则:

1. 改了行为 → 同步改文档(本手册 + `CLAUDE.md` + 涉及到的 README)。
2. 文档里的所有命令都必须**在当前 commit 下可直接复制粘贴执行**。改了 CLI 选项就改这里。
3. 顶端 `最后验证` 日期 = 你最近一次在本机把全部命令跑过一遍的日期;`commit` 字段 = 那次跑通时的 `git rev-parse --short HEAD`。
4. 新增功能(新协议、新 oracle、新 UI section 等)在对应章节加一节。不要新增独立 `*.md`,避免文档碎片化(`README.vehfuzz.md` 是历史遗留,新内容进本手册)。

快速自查(每次改代码后 ≤ 5 分钟):

```bash
# 1) 测试全过
python3 -m unittest discover -s tests -v

# 2) UI 启得起来(浏览器开 :8501 即可,不必点完整个流程)
./scripts/carfuzz-ui.sh

# 3) 静态 import 不挂(改了 carfuzz_ui 必跑)
PYTHONPATH=src python3 -c "import carfuzz_ui.app"
```

---

## 1. 项目概览

CarFuzz 是车载协议黑盒模糊测试平台,monorepo 里有**三个 sibling 包**:

| 包 | 角色 | 入口 |
|---|---|---|
| `src/fuzz_seed_gen/` | 协议资产生产线:`.jsonl` 流量样本 → `ProtocolKnowledgePackage`(规范化记录 / 消息目录 / 请求响应候选 / 字段模板 / 种子库) | `python3 -m fuzz_seed_gen.cli` 或 console script `fuzz-seed-gen` |
| `src/vehfuzz/` | 黑盒 fuzz 引擎:`run`(在线主链)+ `discover`(被动监听 / 离线分析) | `python3 scripts/vehfuzz.py` 或 console script `vehfuzz` |
| `src/carfuzz_ui/` | 本地 Streamlit 演示控制台,把上面两步串起来做分步演示 | `./scripts/carfuzz-ui.sh` |

**打通方式**:`fuzz_seed_gen` 产出 `ProtocolKnowledgePackage`,`vehfuzz` 通过两条桥消费它(见 §6)。两个 src 包**不互相 import**——所有跨包数据交换走文件系统(`outputs/<name>/Pkg/`)。

---

## 2. 环境准备

| 项 | 要求 |
|---|---|
| Python | ≥ 3.11(`requires-python` 全包统一) |
| 系统 | Linux(项目验证环境;模拟器用 UDP socket,macOS 应该也能跑) |
| 可选系统包 | 真要跑 SocketCAN / ISO-TP 时需要 Linux can 内核模块;演示用模拟器不需要 |

### 安装

```bash
# 基础(fuzz_seed_gen + vehfuzz 全部依赖)
python3 -m pip install -e .

# 加上 pytest(单测用)
python3 -m pip install -e .[test]

# 加上 streamlit(运行 UI)
python3 -m pip install -e .[ui]

# 一次装齐
python3 -m pip install -e .[test,ui]
```

> `requirements.txt` 是 vehfuzz 的历史依赖清单,内容与 `pyproject.toml` 主依赖同步。新增依赖优先改 `pyproject.toml`。

### 入口脚本(不安装也能跑)

`scripts/vehfuzz.py` 和 `scripts/carfuzz-ui.sh` 都会自动把 `src/` 注入 `PYTHONPATH`,从干净 checkout 直接用就行。`tests/__init__.py` 也做同样的事。

---

## 3. 快速开始(60 秒)

最短路径:启动 UI,用 bundled 小样本走完整流程。

```bash
# 1) 装 UI 依赖(只装一次)
python3 -m pip install -e .[ui]

# 2) 启动
./scripts/carfuzz-ui.sh
#    -> 浏览器自动开 http://localhost:8501
```

在 UI 里:**Step 1 选 demo → Step 2 ▶ 运行 build-package → Step 3 ▶ 物化 config-dir → Step 4 ▶ 开始 Fuzz**。约 3 秒后看到 `cases=40, tx/rx=95/95, errors=0` 即全流程跑通。

不想用 UI、想直接验环境的话:

```bash
python3 -m unittest discover -s tests -v       # 应输出 OK,~ 20 个用例
python3 -m fuzz_seed_gen.cli demo --out outputs/demo_run
python3 scripts/vehfuzz.py run --config-dir configs --runs-dir runs --dry-run
```

---

## 3.1 CarFuzz Client v0.1 — 本地功能验证客户端

CarFuzz Client v0.1 的入口是:

```bash
python scripts/start_carfuzz_client.py
```

v0.1 页面覆盖 CSV 导入/内置样例数据、数据校验、协议统计、种子生成、`candidate_testcases` 候选用例生成、内置 UDS UDP 模拟器 fuzz 演示和报告导出。模拟器 fuzz 只连接 `127.0.0.1` 的内置 UDS UDP 模拟器;v0.1 不连接真实 ECU,不发送真实 CAN / DoIP / SOME/IP 报文。

报告导出以 PDF 为主,主要产物:

```text
carfuzz_v0.1_report.pdf
offline_report.md
offline_report.html
seeds.csv
candidate_testcases.csv
candidate_testcases.jsonl
privacy_feedback.json
sim_fuzz_summary.json
result.zip
```

`result.zip` 面向交付,包含 `carfuzz_v0.1_report.pdf`、`candidate_testcases.csv`、`candidate_testcases.jsonl`、`seeds.csv`、`privacy_feedback.json` 和 `sim_fuzz_summary.json`;`offline_report.md/html` 保留为本地调试产物,不作为 zip 主内容。

`privacy_feedback.json` 只包含摘要指标,不得包含 `payload_hex` / `raw_bytes_hex` / `data_hex`。PDF 是本地正式报告,可以包含本地分析所需的 payload 摘要。

---

## 4. fuzz_seed_gen — 种子生产

### 4.1 命令

```bash
# bundled demo(用 fixtures/demo_trace.jsonl,24 records)
python3 -m fuzz_seed_gen.cli demo --out outputs/demo_run

# bundled 大样本(fixtures/demo_trace_large.jsonl,110 records)
python3 -m fuzz_seed_gen.cli build-package \
    --input fixtures/demo_trace_large.jsonl \
    --sample-id demo_trace_large \
    --out outputs/demo_run_large

# 校验自己的 jsonl 是否符合契约(错误终止,警告继续)
python3 -m fuzz_seed_gen.cli validate --input path/to/sample.jsonl

# 只做规范化,产物是单个 normalized.jsonl
python3 -m fuzz_seed_gen.cli normalize \
    --input path/to/sample.jsonl \
    --sample-id <id> \
    --out outputs/<name>/normalized.jsonl

# 桥接到 vehfuzz(见 §6.1)
python3 -m fuzz_seed_gen.cli export-vehfuzz-config \
    --package outputs/demo_run/ProtocolKnowledgePackage_v0.1 \
    --protocol uds \
    --out configs/generated/demo_run-uds
```

公用旋钮(`demo` / `build-package` / `export-vehfuzz-config` 均支持):

| 参数 | 默认 | 含义 |
|---|---|---|
| `--interaction-window-ms` | 500.0 | 请求/响应时间窗(毫秒)。窗内的 req-resp 才会被配对 |
| `--max-interaction-examples` | 3 | 每对类保留几条示例 |
| `--seed-strategy` | `representative` | 种子选法:`representative` / `first_n_unique` / `all_unique` |
| `--max-seeds-per-class` | 3 | 每个消息类最多导出几条 |

### 4.2 输入 jsonl 契约

每行一个对象,关键字段(详见 `src/fuzz_seed_gen/normalization.py::validate_raw_rows`):

```json
{
  "timestamp": 0.100,
  "protocol": "UDS",
  "transport": "CAN",
  "channel": "can0",
  "direction": "tester_to_ecu",
  "frame_id": "0x7E0",
  "service_hint": "0x10",
  "conversation_id": "uds_conv_001",
  "payload_hex": "1003",
  "source_type": "sim",
  "source_file": "demo_trace.jsonl",
  "vehicle_model": "mock_platform",
  "capture_batch": "demo_batch"
}
```

- `direction` 取值:请求方向用 `tester_to_ecu` / `client_to_server` / `request` / `tx`;响应方向用 `ecu_to_tester` / `server_to_client` / `response` / `rx`。
- `payload_hex` 必须是偶数长度的十六进制字符串。
- `frame_id` 对纯 IP 协议(SOMEIP / DoIP)可填 `null`。

### 4.3 产物 ProtocolKnowledgePackage

`--out <dir>` 下生成 `ProtocolKnowledgePackage_v0.1/`:

```
ProtocolKnowledgePackage_v0.1/
├── manifest.json           # 元信息(records, classes, seeds, run_config 等)
├── ANALYSIS.md             # 给人看的分析摘要
├── CHANGELOG.md            # 包格式版本变更
├── run_config.json         # 本次 PipelineConfig
├── message_catalog.csv     # 消息类目录
├── seeds/
│   ├── seed_index.csv      # ★ 桥接器读这个(seed_id/class/grade/payload_hex)
│   ├── seed_preview.md
│   └── <seed_id>.{bin,txt} # 二进制 payload + 文本预览
├── templates/
│   └── <class_id>.json     # ★ 桥接器读 protocol / direction 做过滤
├── interactions/
│   └── *.json              # 请求/响应候选关系
└── sequence/
    └── *.md                # 序列线索
```

### 4.4 常见问题

- **`input validation failed`**: 先跑 `validate` 子命令看具体错位,通常是 `payload_hex` 长度奇数或 `direction` 取值不在白名单。
- **种子全是同一个 payload**: 检查 `--seed-strategy`;`representative` 会按代表性挑首/中/尾,需要样本里有差异化数据才能挑出多条。

---

## 5. vehfuzz — 在线 fuzz 引擎

### 5.1 `run` 主链

```bash
# 默认 ISO-TP / SocketCAN 配置(只能 dry-run,真跑需要 can0 接口)
python3 scripts/vehfuzz.py run --config-dir configs --runs-dir runs --dry-run

# 本地 UDP 模拟器(推荐先跑这个验证环境)
# 终端 1:起模拟器
python3 scripts/simulators/uds_udp_simulator.py --host 127.0.0.1 --port 17001
# 终端 2:basic 策略
python3 scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-basic   --runs-dir runs
# 或 genetic 策略
python3 scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-genetic --runs-dir runs

# 其他模式
python3 scripts/vehfuzz.py run --config-dir <dir> --runs-dir runs --no-exec       # 只建目录,不发包
python3 scripts/vehfuzz.py run --config-dir <dir> --runs-dir runs --output-junit results.xml
python3 scripts/vehfuzz.py run --config-dir <dir> --runs-dir runs --ci            # 退出码 0/1/2
python3 scripts/vehfuzz.py run --config-dir <dir> --runs-dir runs --run-id my_001 # 指定 run_id
```

### 5.2 `discover` 链路

```bash
# 在线被动监听
python3 scripts/vehfuzz.py discover --adapter-type socketcan --channel can0 --protocol raw --duration 30

# 离线 pcap 回放分析
python3 scripts/vehfuzz.py discover --mode offline --adapter-type pcap_replay \
    --adapter-path path/to/input.pcapng --protocol raw

# 调聚类/字段分析参数
python3 scripts/vehfuzz.py discover --adapter-type socketcan --channel can0 --protocol raw --duration 60 \
    --min-samples 5 --max-field-len 8 --constant-threshold 0.95 --similarity-threshold 0.6 \
    --max-clusters 50 --max-latency 1.0
```

### 5.3 配置目录(`--config-dir`)

必须包含:

| 文件 | 作用 |
|---|---|
| `target.yaml` | 目标 + adapter(传输层) |
| `campaign.yaml` | `backend` / `strategy` / `protocol` / `cases` / `schedule` / `seed` / `mutators` / (可选)`template` |
| `oracle.yaml` | oracle 类型 |
| `seeds.hex` | 初始种子,一行一条 hex(`seed.type=hex` 时) |
| `protocol_template.json` *(可选)* | 预置模板;运行期逆向可扩展 / 替换 |

仓库自带的:

- `configs/` — 默认 ISO-TP / SocketCAN
- `configs/baselines/{can,doip,someip,uds}-{basic,genetic}` — 各协议 × 策略基线
- `configs/baselines/uds-udp-sim-{basic,genetic}` — 配套 UDP 模拟器

支持的 `backend / strategy`:

- `backend: vehfuzz` — 自研引擎,`strategy ∈ {basic, genetic}`,运行期协议逆向 + 模板回灌**只在这条链上**
- `backend: boofuzz` — 外接 boofuzz,只做结果回收

支持的 `seed.type`:

```yaml
seed:
  type: hex             # 默认,seeds.hex 一行一条
  # type: inline_hex    # 内联 list (seed.values: [...])
  # type: candump | pcap | pcapng | asc | blf | csv | nmea | rinex | canalyzat0r
  # type: knowledge_package    # 直读 ProtocolKnowledgePackage,见 §6.2
  path: seeds.hex
```

支持的 oracle `type`: `basic` / `anomaly` / `crash_classifier` / `ml` / `composite` / `full`。

### 5.4 产物 `runs/<run_id>/`

```
runs/<run_id>/
├── manifest.json
├── report.md
├── config/                  # 本次使用的配置快照
└── artifacts/
    ├── summary.json         # ★ stats / strategy / protocol / oracle
    ├── events.jsonl         # 原始事件流(mutation / tx / rx / oracle)
    ├── testcases.jsonl      # 结构化用例 + 执行结果
    ├── evidences.jsonl
    ├── findings.json
    ├── replay/<sid>.json
    └── reverse/
        ├── analysis.json
        ├── protocol_template.json
        └── active_protocol_template.json
```

`backend=boofuzz` 时额外产出 `artifacts/boofuzz.{csv,stdout.log,stderr.log}`。

`runs/` 在 `.gitignore` 内,**不要提交**。

### 5.5 常见问题

- **`ModuleNotFoundError: crcmod` 之类**: 主依赖没装齐。跑 `python3 -m pip install -e .`,或单独补 `pip install crcmod python-can pyserial pycryptodomex pyusb scapy cantools boofuzz`。
- **跑起来 tx 有 rx=0**: adapter 配错(目标地址/接口不对);先 `--dry-run` 看 stack 摘要,再实跑。
- **加新协议/适配器/oracle**: 落在 `src/vehfuzz/plugins/{protocols,adapters,oracles}/`,实现 `core/plugins.py` 里对应 ABC。改 ABC 时必须 bump `ADAPTER_INTERFACE_VERSION` / `PROTOCOL_INTERFACE_VERSION` / `ORACLE_INTERFACE_VERSION`。

---

## 6. 两条桥接路径

两端 schema 不同,通过下面任一条桥落到 vehfuzz 可消费的形态。

### 6.1 静态导出(stage-1)

把 ProtocolKnowledgePackage 物化成一个完整的 vehfuzz `config-dir`。**零侵入,产物 100% 兼容现有 vehfuzz**。

```bash
python3 -m fuzz_seed_gen.cli export-vehfuzz-config \
    --package outputs/demo_run/ProtocolKnowledgePackage_v0.1 \
    --protocol uds \
    --out configs/generated/demo_run-uds \
    [--baseline-dir configs/baselines/uds-udp-sim-basic] \
    [--include-grades high,medium]
```

- 不传 `--baseline-dir` 时,自动找 `configs/baselines/<protocol>-udp-sim-basic`,找不到再回退到 `<protocol>-basic`。
- `--include-grades` 默认 `high,medium`(low 不进默认池)。
- 过滤规则: 只取**请求方向**(`tester_to_ecu` / `client_to_server` / `request` / `tx`)的种子;按 grade=high → medium → low 排序;按 payload 去重。
- 产物: `<out>/seeds.hex`、`<out>/seeds.manifest.json`、复制并改写 baseline 的 `target.yaml / campaign.yaml / oracle.yaml`。

直接跑就行:

```bash
python3 scripts/vehfuzz.py run --config-dir configs/generated/demo_run-uds --runs-dir runs
```

### 6.2 原生加载(stage-2)

让 vehfuzz **直接读** `ProtocolKnowledgePackage`,在 `campaign.yaml` 里写:

```yaml
campaign:
  protocol: uds
  seed:
    type: knowledge_package
    path: ../../outputs/demo_run/ProtocolKnowledgePackage_v0.1
    filter:
      protocol: uds          # 包内只有 1 个协议时可省;混合协议必填
      direction: request     # request | response | both,默认 request
      grades: [high, medium] # 默认值;high 排在 list 最前面
      # message_classes: [uds_req_001]   # 可选:精确白名单(覆盖 protocol/direction 过滤)
```

实现在 `src/vehfuzz/corpus/corpus.py::_load_knowledge_package`。Message.meta 上会带:`seed_id / message_class_id / grade / representativeness / reachability / source_sample_id / protocol / direction / source / package_dir / format=knowledge_package`,供后续策略 / mutator 读取。

### 6.3 怎么选

| 场景 | 推荐 |
|---|---|
| 想要一份完整 config-dir,方便交给别人 / CI / 离线传输 | **静态导出(6.1)** |
| 在 vehfuzz 工作流里频繁切换种子源、不想中转文件 | **原生加载(6.2)** |
| 想让策略层读 grade 做加权 | **原生加载(6.2)** — Message.meta 才带 grade |

> Schema 同步契约: `seeds/seed_index.csv` 和 `templates/<class>.json` 同时被 `src/fuzz_seed_gen/exporters/vehfuzz_config.py` 和 `src/vehfuzz/corpus/corpus.py::_load_knowledge_package` 解析。改 schema 时**两边一起改**,否则原生加载会静默错位。

---

## 7. carfuzz_ui — Streamlit 演示控制台

### 7.1 启动

```bash
python3 -m pip install -e .[ui]      # 第一次
./scripts/carfuzz-ui.sh              # 后续每次启动
#   → 自动开 http://localhost:8501
```

`scripts/carfuzz-ui.sh` 会注入 `PYTHONPATH=src` 并把多余的参数转发给 `streamlit run`。改端口:`./scripts/carfuzz-ui.sh --server.port 18501`。

### 7.2 4 个 Step

| Step | 干什么 | 关键产物 |
|---|---|---|
| **Step 1** 输入选择 | 4 选 1:bundled 小样本 / bundled 大样本 / 上传自有 jsonl / 已有 ProtocolKnowledgePackage(跳过 Step 2) | `st.session_state.input_jsonl_path` |
| **Step 2** 种子生产 | 调 `fuzz-seed-gen build-package`;5 个 tab 看 message_catalog / seeds / templates / interactions / ANALYSIS.md | `outputs/<sample_id>/ProtocolKnowledgePackage_v0.1/` |
| **Step 3** 桥接选种 | 选 protocol / direction / grades / baseline;实时算"过滤前 → 过滤后"+"剔除分布";可切静态导出 / 原生加载 | `configs/generated/<sample_id>-<protocol>/` |
| **Step 4** 在线 fuzz | 选目标(模拟器 / 自填) → 运行 vehfuzz;5 个 tab 看 report.md / 用例 / 事件 / findings / 运行后模板 | `runs/<run_id>/` |

**分步驱动**:每步末尾 `[下一步 →]` 才会解锁下一步(`st.session_state.unlocked_step`)。

**Sidebar**:面包屑 + 最近 10 个 run 历史 + 手动控制模拟器 + `[🔄 重置 demo]`。

### 7.3 模拟器生命周期

Step 4 进入时 `simulator.ensure_simulator()` 自动起 `scripts/simulators/uds_udp_simulator.py`(host=127.0.0.1, port=17001),Popen 存进 `st.session_state._simulator_proc`;UI 进程退出时 `atexit` 杀掉。

侧栏的 `▶ 起模拟器 / ■ 停模拟器` 用来在演示中手动控制(比如"故意停掉看 vehfuzz 报错"的剧情)。

如果发现 17001 已经被外部进程占着,会**跳过自动起进程**并显示 `external` 状态。这样不会和别的已有模拟器打架。

### 7.4 常见问题

- **localhost:8501 打不开**: 看终端报错;一般是 streamlit 没装(`pip install -e .[ui]`)或端口被占(换 `--server.port`)。
- **Step 4 跑出来 rx=0**: 检查侧栏模拟器状态;`external` 说明端口被另一个进程占住了,可能是上次 demo 没退干净 → `pkill -f uds_udp_simulator`。
- **重跑同一个 sample_id 想清干净**: `[🔄 重置 demo]` 只清 session_state,**不**删 `outputs/` / `configs/generated/` / `runs/`(防止误删历史)。要清就手动 `rm -rf outputs/<id> configs/generated/<id>-*`。

---

## 8. 测试

```bash
# 全量
python3 -m unittest discover -s tests -v

# 单文件
python3 -m unittest tests.test_pipeline -v
python3 -m unittest tests.test_exporters -v
python3 -m unittest tests.test_corpus_knowledge_package -v

# 单用例
python3 -m unittest tests.test_pipeline.DemoPipelineTests.test_demo_pipeline_writes_expected_artifacts
```

当前覆盖:

- `tests/test_algorithms.py` — pipeline 配置 / 种子选法
- `tests/test_normalization.py` — 输入契约校验
- `tests/test_pipeline.py` — 端到端流水线
- `tests/test_exporters.py` — 桥接器(静态导出)
- `tests/test_corpus_knowledge_package.py` — vehfuzz 原生 knowledge_package loader

`vehfuzz` 自身的 campaign 引擎和 `carfuzz_ui` 没有 unittest,靠 live smoke:
- vehfuzz: `configs/baselines/uds-udp-sim-basic` + bundled simulator(§5.1)
- UI: `streamlit.testing.v1.AppTest` 程序化点击 4 步(参考 §0 自查脚本)

---

## 9. 产物目录速查

| 路径 | 谁写的 | gitignored? |
|---|---|---|
| `outputs/<sample_id>/ProtocolKnowledgePackage_v0.1/` | `fuzz-seed-gen build-package / demo` | ✅ |
| `configs/generated/` | `fuzz-seed-gen export-vehfuzz-config`、UI Step 3 | ✅ |
| `runs/<run_id>/` | `vehfuzz run / discover`、UI Step 4 | ✅ |
| `.cache/carfuzz_ui_uploads/` | UI Step 1 上传 | ✅(`.cache/`) |
| `document/` | 调研材料,本地 only | ✅ |
| `planning/` | 计划文档 | ❌(进 git) |

---

## 10. 故障排查 cheatsheet

| 症状 | 大概率原因 | 解法 |
|---|---|---|
| `ModuleNotFoundError: crcmod` / `python-can` / 类似 | 主依赖没装 | `python3 -m pip install -e .` |
| `streamlit: command not found` | UI 依赖没装 | `python3 -m pip install -e .[ui]` |
| `Address already in use` (端口 17001) | 上次模拟器没退 | `pkill -f uds_udp_simulator` |
| `Address already in use` (端口 8501) | streamlit 没退 | `pkill -f "streamlit.*carfuzz_ui"` 或 `./scripts/carfuzz-ui.sh --server.port 18501` |
| `vehfuzz run` 写了 manifest 但没 `artifacts/` | adapter 连不上目标 | 看 `runs/<id>/config/target.yaml`;ISO-TP 配置在没 can0 的环境下也会写 manifest 然后失败 |
| `git push` 报 `GH007 ... publish a private email` | GitHub 邮箱隐私保护 | 去 https://github.com/settings/emails 关掉那项;或本地换 `<id>+<login>@users.noreply.github.com` |
| `input validation failed` | jsonl 字段不符契约 | 先 `fuzz-seed-gen validate --input <file>` 看具体哪一行哪个字段 |
| UI Step 4 rx 全 0 | baseline 选错(SocketCAN 在没 can0 的机器上) | Step 3 重选 baseline = `uds-udp-sim-basic`(默认就是这个) |

---

## 11. 后续要做(roadmap)

短期(已立项):

- **Stage 2.5**:让 genetic 策略读 `Message.meta["grade"]`,把 high 种子作为初始种群的高适应度起点。
- **UI 一键模式**:顶部 toggle 已有占位,实现"按一下顺序跑完 Step 2 → 4"。
- **UI 实时事件流**:Step 4 跑期间 tail `events.jsonl` 到滚动面板(目前是跑完一次性展示)。

中期:

- **模板 schema 打通**(stage-3):`fuzz_seed_gen/templates/<class>.json` 转成 vehfuzz 的 `protocol_template.json` 字段集,让 vehfuzz 一开始就有结构性提示而不必从零累计统计。
- **UI 模板 diff**:Step 4 加两栏并排,左边 fuzz_seed_gen 的 templates,右边 reverse/active_protocol_template,可视化运行期逆向带来的增量。
- **下载 zip**:`shutil.make_archive(runs/<id>)` + `st.download_button`,演示后一键带走。

长期:

- 真实 CAN / ISO-TP / DoIP 现场联调。
- 多 ECU、网关转发、并发场景。

---

## 附录 A. 相关文件索引

| 想看 | 看哪 |
|---|---|
| 项目宏观说明 | `README.md`(目录布局 + 模块定位) |
| vehfuzz 完整设计(五层架构、UDS 主链等) | `README.vehfuzz.md` |
| 给 Claude Code 的项目摘要 | `CLAUDE.md` |
| 第一组方案 / 周报 / PPT | `planning/` |
| 调研材料 / 论文 / 强标(本地 only) | `document/` |
