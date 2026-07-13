# CarFuzz
// 修改-bygugugaga
CarFuzz 是一个面向车载协议的模糊测试平台,由两个并列的子项目组成,分别承担"种子生产"和"在线执行"两个阶段:

- **`fuzz_seed_gen`** (第一组):协议资产生产线 —— 从规范化样本到 `ProtocolKnowledgePackage`,在没有真实整车数据的阶段先依靠数据契约、mock 夹具和协议仿真生成 fuzz 种子库。
- **`vehfuzz`** (第二组):黑盒 fuzz 引擎 —— 提供 `run`(在线黑盒 fuzz 主链)与 `discover`(被动监听与离线流量分析)两条顶层链路,内含 UDS/DoIP/SomeIP/CAN 等协议适配、变异策略、运行期协议逆向与报告生成。

> **完整操作步骤、配置说明、桥接方式、故障排查** 见 [`MANUAL.md`](MANUAL.md)。本文件只放最简概览。

## 目录结构

```text
.
├── pyproject.toml           # 统一构建配置,声明 fuzz_seed_gen / vehfuzz / carfuzz_ui 三个包
├── requirements.txt         # vehfuzz 历史依赖清单(与 pyproject 同步)
├── README.md                # 本文件(简介)
├── MANUAL.md                # 完整操作手册(增改代码请同步更新)
├── README.vehfuzz.md        # vehfuzz 详细文档(原 vehfuzz/README.md)
├── CLAUDE.md                # 给 Claude Code 的仓库摘要
├── src/
│   ├── fuzz_seed_gen/       # 第一组:种子生成流水线
│   ├── vehfuzz/             # 第二组:黑盒 fuzz 引擎
│   └── carfuzz_ui/          # 第三组:Streamlit 演示控制台
├── configs/                 # vehfuzz 配置与基线(baselines/*),generated/ 进 gitignore
├── scripts/                 # vehfuzz / UI 入口脚本与协议模拟器
├── tests/                   # 单元/集成测试
├── fixtures/                # mock / smoke / demo 数据
├── planning/                # 第一组方案与实施文档
└── document/                # 调研、论文、汇报、规范等非代码资料
```

## 快速开始

### 安装

```bash
python3 -m pip install -e .
```

可选测试依赖:

```bash
python3 -m pip install -e .[test]
```

### 第一组:运行 fuzz_seed_gen demo

```bash
python3 -m fuzz_seed_gen.cli demo --out outputs/demo_run
```

详细命令(`build-package`、`validate` 等)见 `src/fuzz_seed_gen/cli.py` 与 `planning/`。

### 第二组:运行 vehfuzz

```bash
python scripts/vehfuzz.py --version
python scripts/vehfuzz.py run --config-dir configs --runs-dir runs --dry-run
```

UDS UDP 本地验证、各协议基线与 `discover` 链路详见 `README.vehfuzz.md`。

### 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## 模块定位

| 模块 | 角色 | 核心交付 |
|------|------|----------|
| `fuzz_seed_gen` | 协议资产生产线 | 规范化样本、消息目录、请求-响应候选关系、字段粗模板、种子库、`ProtocolKnowledgePackage` |
| `vehfuzz` | 黑盒 fuzz 引擎 | `run` 主链(协议感知变异、状态序列、黑盒反馈、运行期逆向、报告)+ `discover` 离线分析链路 |
| `carfuzz_ui` | 本地 Streamlit 演示控制台 | 4 步分步驱动:输入 → 种子生产 → 桥接选种 → 在线 fuzz |

两个工程链路通过 `ProtocolKnowledgePackage` 衔接(详见 `MANUAL.md` §6):

- 静态导出:`fuzz-seed-gen export-vehfuzz-config` 物化成 vehfuzz 可消费的 `config-dir`
- 原生加载:在 `campaign.yaml` 里写 `seed.type: knowledge_package`,vehfuzz 直接读包

## 资料

非代码材料(调研报告、论文、汇报 PPT、强标规范、周报)统一放在 `document/`,不进入构建路径。
