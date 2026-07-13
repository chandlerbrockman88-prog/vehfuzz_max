# 第一组负责人上手手册 + 行动路线图

> 面向：第一组（种子生成 / 离线协议逆向）新任负责人
> 写于：2026-06-03 ｜ 依据：任务书、师兄 `planning/` 全套规划、一手源码核实
> 读完预期：5 分钟看懂项目、知道现在卡在哪、本周到中期验收该干什么

---

## 一、5 分钟看懂这个项目

### 1.1 项目是什么

《车载网络通信多协议模糊测试技术研究》——湖南大学 × 江汽集团（江淮汽车 JAC）联合项目。
- 周期：18 个月（2026.1 – 2027.6），经费 118 万。
- 目标：做一套覆盖 `CAN/CAN FD`、车载以太网（`SOME/IP`、`DoIP`、`UDS`）、`Bluetooth`、`Wi-Fi`、`GNSS` 的自动化模糊测试平台。
- 量化指标（任务书）：协议解析准确率 ≥ 90%、用例执行成功率 ≥ 90%、异常检测召回率 ≥ 85%、连续运行 72h 无故障。

### 1.2 为什么分两组（导师的要求）

导师要求把项目拆成两条可并行的流水线，对应代码库里的两个独立 Python 包：

| | 第一组（你） | 第二组 |
|---|---|---|
| 名字 | 种子生成 / 离线协议逆向 | 黑盒模糊测试引擎 |
| 代码包 | `src/fuzz_seed_gen/` | `src/vehfuzz/` |
| 使命 | 把**原始流量**加工成**可测试的结构化资产** | 拿这些资产去**在线打 ECU**、找漏洞 |
| 产出 | `ProtocolKnowledgePackage`（协议知识包） | 测试报告、漏洞、运行期协议逆向结果 |
| 一句话 | **离线产料** | **在线吃料** |

**关键设计：两个包不互相 import**（见 `CLAUDE.md`）。它们只通过文件交换——也就是第一组产出的 `ProtocolKnowledgePackage` 目录。这样两组才能真正并行、各自演进。

### 1.3 第一组到底产出什么——`ProtocolKnowledgePackage`

这是第一组唯一对外的「交付形式」。它是一个版本化目录，刚才用 demo 跑出来的真实结构如下：

```
ProtocolKnowledgePackage_v0.1/
├── manifest.json          # 元信息：记录数/消息类数/交互数/模板数/种子数/协议清单/运行参数
├── message_catalog.csv    # 消息目录：每类消息的编号、长度、方向、频次
├── templates/             # 字段模板（每个消息类一个 .json）
│   └── uds_req_001.json   #   含 selector / fixed_offsets / variable_offsets /
│                          #   length_field_candidates / counter_field_candidates /
│                          #   response_candidates / sequence_preconditions / confidence / evidence
├── seeds/
│   ├── seed_index.csv     # 种子索引：seed_id/message_class_id/payload_hex/grade/
│   │                      #   representativeness/reachability/source_sample_id …
│   ├── <seed_id>.bin      # 二进制种子
│   └── <seed_id>.txt      # 文本预览
├── interactions/
│   └── interaction_map.json   # 请求-响应候选关系
├── ANALYSIS.md            # 人读的分析摘要
├── run_config.json        # 本次流水线参数
└── CHANGELOG.md           # 版本变更
```

> 实测 demo 产物（`outputs/demo_run`）：**24 条记录 → 11 个消息类 → 5 组请求响应 → 11 份模板 → 23 个种子**，协议 CAN/UDS/SOME-IP/DoIP。

### 1.4 第一组的料怎么被第二组吃掉——两条集成桥

两组的衔接已经实现，有两条腿（细节见 `CLAUDE.md` / `MANUAL.md` §6）：

- **静态导出（Stage-1）**：`fuzz-seed-gen export-vehfuzz-config` 把知识包过滤、排序，物化成一个 vehfuzz 能直接用的 `config-dir`（`seeds.hex` 按 grade=high→medium 排序 + 复制基线 target/campaign/oracle）。
- **原生加载（Stage-2）**：第二组在 `campaign.yaml` 里写 `seed.type: knowledge_package`，`vehfuzz` 直接读知识包目录，按 `seed.filter.{protocol, direction, grades, message_classes}` 过滤。

你只要记住：**第一组保证 `seed_index.csv` 和 `templates/<class>.json` 这两个 schema 稳定**，第二组就能吃。这个 schema 在两处被解析（`exporters/vehfuzz_config.py` 和 `corpus/corpus.py::_load_knowledge_package`），**改 schema 必须两边同步改**，否则第二组会静默错位。

---

## 二、现状盘点：好消息和坏消息

### 2.1 好消息——代码其实已经做完了

师兄留下的不是半成品。第一组的整条流水线**已经实现并能跑通**：

`normalization`（规范化）→ `catalog`（消息目录）→ `interactions`（请求响应配对）→ `templates`（字段模板）→ `seeds`（种子分级）→ `package`（打包）。

我已亲手验证（2026-06-03）：
- `python -m fuzz_seed_gen.cli demo` 一次跑通，产出完整知识包。
- 数据校验 `validate` 正反例都符合预期（合法样本 0 error；缺 `timestamp` 直接 fail）。
- 单元测试 10 个全过（`tests/`，stdlib unittest）。

### 2.2 坏消息——真正的瓶颈是「没有真实数据」

师兄方案里反复强调的核心矛盾（`first_group_execution_plan.md` §1.4、§7）：

> 流水线已就绪，但**甲方的真实整车/台架数据还没进仓库**。现在只能用 demo/mock 数据验证「流程正确」，无法验证「真实语义精度」。

师兄当时的 8 周计划（2026-04-13 ~ 06-05）已接近尾声，**设计节点 5/30 刚过**，下一个硬节点是**中期验收 2026-08-30**。

**所以你接手后的头号任务，不是写代码，而是把真实数据要过来**——这正是本周江汽汇报的目的。

### 2.3 亲手跑一遍（强烈建议第一天就做，10 分钟熟悉全链路）

```bash
# 本仓库 src/ 未做 editable 安装时，先把 src 加进 PYTHONPATH（Windows bash）
export PYTHONPATH="e:/vehfuzz/src"

# ① 跑通第一组的 demo（看你将来要交付什么）
python -m fuzz_seed_gen.cli demo --out outputs/demo_run
#   → 看 outputs/demo_run/ProtocolKnowledgePackage_v0.1/ 里的 manifest.json / seed_index.csv / templates/

# ② 校验一个样本是否合规（将来甲方数据进来就用它把关）
python -m fuzz_seed_gen.cli validate --input fixtures/demo_trace.jsonl

# ③ （可选，了解第二组怎么吃料）启动模拟器 + 跑一次在线 fuzz
python scripts/simulators/uds_udp_simulator.py --host 127.0.0.1 --port 17001   # 终端1
python scripts/vehfuzz.py run --config-dir configs/baselines/uds-udp-sim-basic --runs-dir runs  # 终端2
```

> `scripts/vehfuzz.py` 和 `tests/` 会自己把 `src/` 注入 path，可不装直接跑；但 `python -m fuzz_seed_gen.cli` 需要上面的 `PYTHONPATH`，或执行 `pip install -e .`。

---

## 三、行动路线图（按真实时间锚定）

### 本周（最高优先级）：完成江汽汇报，把数据要过来

汇报主题＝**讲清我们交付的「形式」+ 希望甲方提供的「数据格式/样本」**。材料已备好（见同目录 `jac_report_2026-06/`）：
- `jac_report_ppt.md` — 逐页 PPT 大纲
- `jac_report_speech.md` — 逐页讲稿
- `jac_data_request.md` — 数据需求清单（可单独发给甲方数据对接人）

本周要拿到的 3 个结果：
1. 甲方确认能按我们的 JSONL 格式（或约定一个映射）交付数据，给出**首批数据时间**。
2. 明确**采集环境、协议范围、是否含 DBC、网络拓扑、脱敏授权**。
3. 双方各指定一名**数据接口人**，约定样本批次交付节奏。

### 数据到位后：让流水线真正产出有价值的资产

1. 真实样本按 `data_spec` 入库（先做 `CAN/CAN FD + UDS + SOME/IP + DoIP` 四条主线）。
2. 跑流水线 → 出 `ProtocolKnowledgePackage v0.1`（消息目录、模板、种子）。
3. 与第二组联调 `handoff_v1`：第二组用 Stage-1/Stage-2 任一条桥消费，发现「模板不可执行/种子不可达」回流给你修订。
4. 建立每周固定的**接口评审**（师兄建议周四），知识包版本化迭代。

### 备战中期验收（2026-08-30）

师兄定的最低状态（`first_group_detailed_development_plan.md` §12.3）：
- 重点协议模板稳定；每类消息 ≥ 3 个高价值种子；
- 序列/状态线索可用于序列级 fuzz；
- 交接包至少迭代到 `v0.2`；
- 关键交互 ≥ 10 条可追踪映射。

---

## 四、专利策略（任务书外要求的 2 项）

导师要求项目额外产出 2 项专利。结合两组分工，**建议按组各认领 1 项**，正好对应两组各自最硬的技术创新：

### 专利方向 A（第一组主导）
**「无 DBC 先验条件下的车载多协议流量→可测试结构资产自动化生产方法」**
核心权利要求点（均已在 `src/fuzz_seed_gen/` 落地，有代码支撑）：
- 多协议流量统一规范化 + 来源可追溯（`source_sample_id` 贯穿到每个种子）；
- 基于时间窗 + 方向 + `conversation_id`/`service_hint`/`channel` 选择子的请求-响应自动配对（`interactions.py`）；
- 固定/可变/长度/计数字段候选的自动提取与置信度标注（`templates.py`）；
- **种子三维质量分级**（代表性 representativeness × 可达性 reachability × 稳定性，输出 grade=high/medium/low）——这是区别于通用 fuzzer 的差异化点。

### 专利方向 B（第二组主导）
**「黑盒响应反馈驱动的遗传变异 + 运行期协议逆向模板回灌方法」**
核心点（在 `src/vehfuzz/core/` 落地）：
- 不依赖源码/DBC/调试器，仅凭响应类型/NRC/时延/状态转移构造 fitness 信号驱动种群进化（`core/genetic.py`）；
- 运行期持续从响应逆向出 request_profiles/response_rules/preconditions 并回灌模板（`core/reverse_runtime.py`、`reverse_analysis.py`）。

### ⚠️ 专利/论文的硬约束（任务书原文）

> 知识产权由双方**共同所有**；任意一方在论文发表/专利申请前，应**提前 30 个工作日**书面知会另一方并提供内容，对方 10 个工作日内回复（逾期视为无异议），且需通过**数据安全与出口管制合规审查**。

**行动含义**：本周汇报时就应口头确认江汽对「成果公开发表/专利署名」的态度，并把专利计划纳入双方沟通，避免后期 30 工作日的流程拖到节点之后才启动。

---

## 五、一页纸速记

- 你管第一组＝`src/fuzz_seed_gen/`＝**离线产料**，交付物是 `ProtocolKnowledgePackage`。
- 代码已就绪，**瓶颈是没真实数据** → 本周汇报的全部目的就是把数据要过来。
- 数据要求的硬底线：每行 JSONL 必须有 `timestamp` + `protocol` + `payload_hex`；强烈希望加 `direction` 和 `frame_id`/`service_hint`。
- 下一个硬节点：**中期验收 8/30**。
- 别忘了：2 项专利按组各 1 项，发表前要提前 30 工作日知会甲方。
- 别碰的红线：两个 `src/` 包不互相 import；改知识包 schema 要两处同步。
