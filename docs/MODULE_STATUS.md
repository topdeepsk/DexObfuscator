# DexObfuscator 模块状态跟踪表

状态图例：`PENDING`（待开始） | `IN_PROGRESS`（进行中） | `IMPLEMENTED`（已实现） | `TESTED`（已测试通过） | `BLOCKED`（受阻） | `UNSUPPORTED`（不支持）

| 模块 | 包名 | 阶段 | 状态 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `dex-core` | `io.github.topdeepsk.dexobfuscator.core` | 阶段 1 | `TESTED` | 配置、诊断、中文日志、确定性随机源、原子写工具全部实现并通过单元测试 |
| `dex-frontend` | `io.github.topdeepsk.dexobfuscator.frontend` | 阶段 2 | `TESTED` | 单/多 DEX 加载、版本检测、跨 DEX 引用索引、`ScopeFilter`、原样往返写出全部通过测试 |
| `dex-ir` | `io.github.topdeepsk.dexobfuscator.ir` | 阶段 3 | `TESTED` | 全量 Opcode 语义模型、低级 IR（含 `FusedInvoke`）、高级表达式求值与等价校验、CFG 与 DOT/JSON 导出全部通过测试 |
| `dex-analysis` | `io.github.topdeepsk.dexobfuscator.analysis` | 阶段 4-5 | `TESTED` | 异常/锁分析、复用 `dexlib2` 的类型分析 + IR 不动点类型推理、通用数据流、活性/干涉图、Def-Use/Use-Def、常量传播、支配树/后支配树/CDG、SCC/自然循环、SSA 构建/校验/消除、`WebSplitter`、CHA/解析器/调用图全部通过测试 |
| `dex-backend` | `io.github.topdeepsk.dexobfuscator.backend` | 阶段 6 | `TESTED` | 保留布局与 Linear Scan 寄存器分配、指令合法化（4-bit/8-bit/长跳板）、Payload 末尾对齐、异常表合并、MultiDex 自动分包与原子写出全部通过测试 |
| `dex-verifier` | `io.github.topdeepsk.dexobfuscator.verifier` | 阶段 7 | `TESTED` | 13 项独立静态验证器与 Windows `scripts/verify-dex.ps1` 全部实现并通过测试 |
| `dex-transform` | `io.github.topdeepsk.dexobfuscator.transform` | 阶段 8-9 | `PENDING` | 待实现：Pass 框架与沙箱回滚、`primitives` 数学原语库、`SyntheticInjector` 与 9 大真实混淆 Pass |
| `dex-cli` | `io.github.topdeepsk.dexobfuscator.cli` | 阶段 10 | `PENDING` | 待实现：Picocli 命令行入口（8 个子命令）、中文报告生成与 Fat JAR (`DexObfuscator.jar`) |
| `dex-tests` | `io.github.topdeepsk.dexobfuscator.tests` | 阶段 10-11 | `PENDING` | 待实现：50 场景测试套件、`TestDexFactory`、9 大 Pass 独立与全开流水线测试、差分语义校验与 CLI 端到端测试 |
