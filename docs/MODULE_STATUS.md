# DexObfuscator 模块状态跟踪表

状态图例：`PENDING`（待开始） | `IN_PROGRESS`（进行中） | `IMPLEMENTED`（已实现） | `TESTED`（已测试通过） | `BLOCKED`（受阻） | `UNSUPPORTED`（不支持）

| 模块 | 包名 | 阶段 | 状态 | 说明 |
| :--- | :--- | :--- | :--- | :--- |
| `dex-core` | `io.github.topdeepsk.dexobfuscator.core` | 阶段 1 | `TESTED` | 配置、诊断、中文日志、确定性随机源、原子写工具全部实现并通过单元测试（5 项） |
| `dex-frontend` | `io.github.topdeepsk.dexobfuscator.frontend` | 阶段 2 | `TESTED` | 单/多 DEX 加载、版本检测、跨 DEX 引用索引、`ScopeFilter`、原样往返写出全部通过测试（2 项） |
| `dex-ir` | `io.github.topdeepsk.dexobfuscator.ir` | 阶段 3 | `TESTED` | 全量 Opcode 语义模型、低级 IR（含 `FusedInvoke`）、高级表达式求值与等价校验、CFG 与 DOT/JSON 导出全部通过测试（3 项） |
| `dex-analysis` | `io.github.topdeepsk.dexobfuscator.analysis` | 阶段 4-5 | `TESTED` | 异常/锁分析、复用 `dexlib2` 的类型分析 + IR 不动点类型推理、通用数据流、活性/干涉图、Def-Use/Use-Def、常量传播、支配树/后支配树/CDG、SCC/自然循环、SSA 构建/校验/消除、`WebSplitter`、CHA/解析器/调用图全部通过测试（3 项） |
| `dex-backend` | `io.github.topdeepsk.dexobfuscator.backend` | 阶段 6 | `TESTED` | 保留布局与 Linear Scan 寄存器分配（>255 寄存器自动切换压缩）、指令合法化、Payload 末尾对齐、无体方法参数调试名安全剥离、MultiDex 自动分包与原子写出全部通过测试（3 项） |
| `dex-verifier` | `io.github.topdeepsk.dexobfuscator.verifier` | 阶段 7 | `TESTED` | 13 项独立静态验证器与 Windows `scripts/verify-dex.ps1` 全部实现并通过测试（2 项） |
| `dex-transform` | `io.github.topdeepsk.dexobfuscator.transform` | 阶段 8-9 | `TESTED` | 统一 Pass 框架与方法级沙箱回滚、`MbaEngine`/`OpaquePredicateGen`/`AffineCodec`/`CryptoPrimitives`、`SyntheticInjector` 与全部 9 大真实混淆 Pass（10 个执行单元）全部实现并通过测试（3 项单元测试 + 集成测试） |
| `dex-cli` | `io.github.topdeepsk.dexobfuscator.cli` | 阶段 10 | `TESTED` | Picocli 命令行入口（8 个子命令 + `transform` 别名）、简体中文报告生成（`report.json`/`report.txt`/`errors.log`/`coverage.json`）与独立可执行 Fat JAR (`dex-cli/build/libs/DexObfuscator.jar`) 全部通过端到端实测 |
| `dex-tests` | `io.github.topdeepsk.dexobfuscator.tests` | 阶段 10-11 | `TESTED` | `TestDexFactory` 50 类 Dalvik 场景、MultiDex 溢出分包、9 大 Pass 独立变形与联合全开测试、沙箱失败回滚、差分语义位精确验证与 CLI 端到端测试全部通过（7 项） |
