# DexObfuscator 开发进度跟踪

## 一、当前总体进度
- **总体状态**：**阶段 1 ~ 阶段 11 全部完成**，全量构建、28 项 JUnit 5 测试、CLI 全部 8 个子命令、可执行 Fat JAR（`dex-cli/build/libs/DexObfuscator.jar`）以及外部 `dexdump` + 已连接 Android 设备 ART `dex2oat` 校验均已通过。
- **实际使用核心依赖**：`com.android.tools.smali:smali-dexlib2:3.0.10`、Picocli `4.7.6`、Gson `2.11.0`、SLF4J + Logback `1.5.12`、JUnit `5.11.4`、Gradle Wrapper `9.6.0`、Java 17 目标字节码（`options.release.set(17)`）。

## 二、全阶段完成清单（阶段 1 ~ 11）
1. **阶段 1 `dex-core`**（`TESTED`）：`ObfuscationConfig`、`ObfuscationConfigLoader`、`DiagnosticCollector`/`DiagnosticItem`/`DiagnosticSeverity`、`DeterministicRandom`、`DexTypeUtils`、`AtomicFileWriter`、`ChineseLogger`、异常体系与 `logback.xml`。
2. **阶段 2 `dex-frontend`**（`TESTED`）：`DexLoader`、`MultiDexLoader`、`DexApplication`、`DexUnit`、`DexClassInfo`、`DexMethodInfo`、`DexFieldInfo`、`DexVersionInfo`、`DexReferenceIndex`、`ScopeFilter`、`DexRoundTripWriter`。
3. **阶段 3 `dex-ir`**（`TESTED`）：全量 `InstructionClassifier`/`InstructionSemantics`/`InstructionDecoder`、低级 IR（含 `FusedInvoke`、`TryRegion`、`ArrayPayloadData`、`SwitchCaseEntry`）、高级表达式求值与等价校验、CFG 与 DOT/JSON 导出、`IRBuilder`。
4. **阶段 4-5 `dex-analysis`**（`TESTED`）：异常/同步锁分析、复用 `dexlib2` 与 IR 不动点的双层类型分析、通用数据流框架、活性/干涉图、Def-Use/Use-Def、常量传播、支配树/后支配树/CDG、SCC/自然循环、SSA 构建/校验/消除、`WebSplitter`、CHA/解析器/调用图。
5. **阶段 6 `dex-backend`**（`TESTED`）：保留布局与 Linear Scan 寄存器分配（并在虚拟寄存器总数超过 255 时自动切换线性扫描压缩）、`InstructionLegalizer`、`PayloadLayout`、`TryCatchEmitter`、`DebugInfoEmitter`、`MethodEmitter`（无方法体 `abstract`/`native` 方法自动剥离参数调试名防生成空 `code_item`）、`DexEmitter` 与 `MultiDexSplitter`/`MultiDexWriter`。
6. **阶段 7 `dex-verifier`**（`TESTED`）：13 项独立静态校验器（结构、指令、CFG、寄存器、类型、异常、锁、引用、调用、构造方法、SSA、方法与整包校验）及 `scripts/verify-dex.ps1`。
7. **阶段 8 `dex-transform` 基础设施**（`TESTED`）：
   - 统一 Pass 框架：`Pass`（`ApplicationPass`/`ClassPass`/`MethodPass`）、`PassManager`（`MethodIR.deepCopy()` 方法级沙箱 + 注入式 `MethodSandboxValidator` + `CFGValidator` 兜底 + 失败自动回滚）、`PassContext`、`PassConfiguration`、`PassResult`、`PassStatistics`、`AnalysisManager`、`PreservedAnalyses`。
   - 数学与密码原语：`MbaEngine`（模 $2^{32}$/$2^{64}$ 线性与多项式 MBA 恒等式）、`OpaquePredicateGen`（溢出安全数学恒真/恒假谓词 + 合成静态字段动态谓词）、`AffineCodec`（扩展欧几里得乘法逆元）、`CryptoPrimitives`（滚动异或/字节混淆加解密）。
   - 合成代码注入器：`SyntheticInjector`（运行时字符串解密类、重写 `fillInStackTrace()` 返回 `this` 的无栈单例异常类、中心跳板分发类、动态状态字段、`minSdk >= 26` `BootstrapMethod`/`CallSite` 支持）。
8. **阶段 9 全部 9 大语义保持混淆 Pass**（`TESTED`）：
   - 按严格依赖顺序注册 10 个执行单元：`MethodSplittingPass`、`MethodMergingPass`、`MethodCallObfuscationPass`、`DataFlowObfuscationPass`、`MbaObfuscationPass`、`InstructionSubstitutionPass`、`OpaquePredicatePass`、`ControlFlowFlatteningPass`、`ExceptionControlFlowPass`、`RegisterObfuscationPass`（末置执行），由 `ObfuscationPipelineFactory` 统一装配。
9. **阶段 10 `dex-cli` 与 `dex-tests`**（`TESTED`）：
   - `dex-cli`：`DexObfuscatorCli` 全部 8 个简体中文子命令（`analyze`、`verify`、`roundtrip`、`obfuscate`/`transform`、`dump-ir`、`dump-cfg`、`dump-ssa`、`list-passes`）、`ChineseReportWriter`（`report.json`、`report.txt`、`errors.log`、`coverage.json`）、独立可执行 Fat JAR（`dex-cli/build/libs/DexObfuscator.jar`）。
   - `dex-tests`：`TestDexFactory`（覆盖 50 类 Dalvik 场景）、`DalvikFiftyScenariosTest`、`ObfuscationPassesIntegrationTest`（9 大 Pass 逐项独立变形验证、9 项全开联合流水线、沙箱失败回滚、边界输入差分语义位精确校验）、`CliEndToEndTest`。
10. **阶段 11 全量构建、实测验证与交付文档**（`TESTED`）：
    - 编写根目录简体中文 `README.md`，同步更新 `docs/` 全部文档；
    - 完成 `.\gradlew.bat clean test build`、`java -jar dex-cli\build\libs\DexObfuscator.jar` 全子命令实测、`scripts/verify-dex.ps1`（`dexdump` + 设备端 ART `dex2oat`）实测与零 `TODO`/空实现代码审计。

## 常用构建命令（Windows PowerShell）
```powershell
.\gradlew.bat clean test build
.\gradlew.bat :dex-cli:fatJar
powershell -ExecutionPolicy Bypass -File scripts\verify-dex.ps1 -DexPath <目标.dex>
```
