# DexObfuscator 开发进度跟踪（跨会话交接文档）

## 一、当前总体进度
- **已完成阶段**：阶段 1 ~ 阶段 7（全部基础架构、前端、IR、静态分析引擎、后端与独立验证器已完成并通过编译与 JUnit 5 测试）
- **下一待执行阶段**：**阶段 8（`dex-transform` 基础设施）**
- **实际使用核心依赖**：`com.android.tools.smali:smali-dexlib2:3.0.10`、Gradle `9.6.0`（Wrapper 已生成）、Java 17 目标字节码（`options.release.set(17)`）

## 二、已完成模块清单（阶段 1 ~ 7）
1. **工程脚手架与文档**：
   - 根目录 `settings.gradle.kts`、`build.gradle.kts`、`gradle.properties`、`gradlew` / `gradlew.bat`、`.gitignore`、`AGENTS.md`（权威工程与代码规范手册）、`config/obfuscator-config.example.json`、`scripts/verify-dex.ps1`。
   - `docs/` 目录下维护全部计划/进度/架构/模块状态/已知限制/测试报告文档（根目录严格仅保留 `AGENTS.md`，待阶段 11 补充 `README.md`）。
2. **阶段 1 `dex-core`**（`TESTED`）：`ObfuscationConfig`、`ObfuscationConfigLoader`、`DiagnosticCollector`/`DiagnosticItem`/`DiagnosticSeverity`、`DeterministicRandom`、`DexTypeUtils`、`AtomicFileWriter`、`ChineseLogger`、异常体系与 `logback.xml`。
3. **阶段 2 `dex-frontend`**（`TESTED`）：`DexLoader`、`MultiDexLoader`、`DexApplication`、`DexUnit`、`DexClassInfo`、`DexMethodInfo`、`DexFieldInfo`、`DexVersionInfo`、`DexReferenceIndex`、`ScopeFilter`、`DexRoundTripWriter`。
4. **阶段 3 `dex-ir`**（`TESTED`）：`InstructionClassifier`（含 Opcode 覆盖率报告）、`InstructionSemantics`、`InstructionDecoder`、`InstructionFormatInfo`、`OpcodeInfo`、`RegisterAccess`、`InstructionEffect`；`ApplicationIR`/`ClassIR`/`MethodIR`/`BasicBlock`/`InstructionIR`/`FusedInvoke`/`TryRegion`/`CatchHandler`/`ArrayPayloadData`/`SwitchCaseEntry`/`DebugPosition`；高级表达式模型（`Expression` 家族、`ArithmeticSemantics`、`ExpressionEvaluator`、`ExpressionEquivalenceChecker`）；`ControlFlowGraph`/`ControlFlowGraphBuilder`/`CFGValidator`/`CFGExporter`（DOT + JSON）；`IRBuilder`。
5. **阶段 4-5 `dex-analysis`**（`TESTED`）：
   - `ExceptionAnalyzer`、`MonitorAnalyzer`、`DataFlowProblem`、`DataFlowSolver`；
   - `TypeAnalyzer`（优先复用 `dexlib2` `MethodAnalyzer`/`ClassPath`/`RegisterType`，并内置 IR 不动点类型推理）、`TypeState`、`TypeMerger`、`TypeEnvironment`、`TypeAnalysisResult`；
   - `DominatorTree`、`DominanceFrontier`、`PostDominatorTree`、`ControlDependenceGraph`；
   - `StronglyConnectedComponents`、`NaturalLoop`、`LoopNestTree`、`LoopAnalyzer`；
   - `LivenessAnalyzer`（含 `LiveInterval` 与 `InterferenceGraph`）、`ReachingDefinitions`、`DefUseAnalysis`、`UseDefAnalysis`、`ConstantPropagation`；
   - `PhiNode`、`SSAForm`、`SSAConstructor`、`SSAValidator`、`ParallelCopyResolver`、`SSADestructor`、`WebSplitter`；
   - `ClassHierarchy`、`MethodResolver`、`FieldResolver`、`AccessChecker`、`CallGraph`。
6. **阶段 6 `dex-backend`**（`TESTED`）：`PreserveLayoutAllocator`、`LinearScanAllocator`、`ParameterLayout`、`WideRegisterPair`、`RegisterConstraint`、`InstructionLegalizer`（支持 4-bit/8-bit 越界升级与低位中转槽、长跳转跳板）、`BranchLayout`、`PayloadLayout`、`InstructionSelector`、`TryCatchEmitter`、`DebugInfoEmitter`、`MethodEmitter`、`DexEmitter`、`DexReferenceCounter`、`DexPartition`、`MultiDexApplication`、`MultiDexSplitter`、`MultiDexWriter`、`DexOutputWriter`。
7. **阶段 7 `dex-verifier`**（`TESTED`）：`VerificationResult`、`DexVerifier`、`MethodVerifier`、`IRVerifier`、`SSAVerifier`、`InstructionVerifier`、`ControlFlowVerifier`、`RegisterVerifier`、`TypeVerifier`、`ExceptionVerifier`、`MonitorVerifier`、`ReferenceVerifier`、`InvokeVerifier`、`ConstructorVerifier` 以及 `scripts/verify-dex.ps1`。

## 三、接下来待完成任务（供下一位 AI 代理续接）

> 续接前请务必先阅读根目录 `AGENTS.md`（硬性红线：全部注释/日志/文档简体中文、根目录仅放 `README.md` 与 `AGENTS.md`、严禁 `TODO`/空实现、严格遵守 8 条 Dalvik 不变量、严禁循环依赖）。

### 阶段 8：`dex-transform` 基础设施
- 注意依赖方向：`dex-transform` 依赖 `dex-core`、`dex-frontend`、`dex-ir`、`dex-analysis`（**不要让 `dex-transform` 直接依赖 `dex-verifier` 造成潜在架构混乱，或定义 `MethodSandboxValidator` 函数式接口由 `dex-cli` / `dex-tests` 注入 `IRVerifier::verifyMethod`**，并内置 `CFGValidator` 兜底）。
- 实现统一 Pass 框架：`Pass`（`ApplicationPass` / `ClassPass` / `MethodPass`）、`PassManager`（方法级深拷贝 `MethodIR.deepCopy()` 沙箱执行 + 验证失败自动回滚并记录中文诊断）、`PassContext`、`PassConfiguration`、`PassResult`、`PassStatistics`、`AnalysisManager`、`PreservedAnalyses`。
- 实现 `primitives` 数学原语库：
  - `MbaEngine`（模 $2^{32}$ / $2^{64}$ 多变体线性与多项式 MBA 恒等式展开，支持递归深度 + 边界等价单元测试）；
  - `OpaquePredicateGen`（模 $2^{32}$/$2^{64}$ 溢出安全恒真/恒假谓词 + 合成静态字段动态谓词）；
  - `AffineCodec`（扩展欧几里得计算奇数模 $2^{32}$/$2^{64}$ 乘法逆元，编码 $x' = ax + b$ 与解码）；
  - `CryptoPrimitives`（滚动异或/字节混淆加解密原语）。
- 实现 `synth/SyntheticInjector`：向 `ApplicationIR` 注入辅助合成类与方法（字符串运行时解密类、重写 `fillInStackTrace()` 返回 `this` 的无栈自定义单例异常类、中心跳板分发类、以及 `minSdk >= 26` 时的 `BootstrapMethod`/`CallSite` 支持）。

### 阶段 9：全部 9 大真实语义保持混淆 Pass（按依赖顺序注册）
1. `MethodSplittingPass` & `MethodMergingPass`（SESE 子图抽取为 `private static` 辅助方法；同类中兼容 `static`/`private` 方法合并为 `packed-switch` 分发方法并同步更新调用点）
2. `MethodCallObfuscationPass`（API 21+ 跳板分发模式 + 加密反射代理模式 + `minSdk >= 26` `invoke-custom` 模式）
3. `DataFlowObfuscationPass`（字符串加密 + 整型/长整型常量拆分 + 基于 `DefUseAnalysis`/`TypeAnalyzer` 的局部纯 `int` 仿射变量编码）
4. `MbaObfuscationPass`（仅作用于严格确认为纯 `int`/`long` 的算术/位运算指令，结合 `LoopAnalyzer` 对深层热点循环自动降级）
5. `InstructionSubstitutionPass`（类型安全的窥孔替换，严禁把 `ZERO`/`NULL` 误改写为整型运算）
6. `OpaquePredicatePass`（注入恒真/恒假不透明谓词与类型合法的不可达干扰块）
7. `ControlFlowFlatteningPass`（前置运行 `WebSplitter`、避开 `<init>` 未初始化区段、引入状态变量与 `packed-switch`/`sparse-switch` 主分发器、随机打乱基本块、在进入分发器前为跨分发器存活的虚拟寄存器插入符合 Dalvik 类型的安全默认初始化值）
8. `ExceptionControlFlowPass`（结合 `LoopAnalyzer` 避开高频循环、注入单例无栈异常 `throw` + 精准 `TryRegion`/`CatchHandler` 路由，严守 `move-exception` 首指令、`FusedInvoke` 与同步锁平衡）
9. `RegisterObfuscationPass`（固定最后执行：非参数局部寄存器确定性洗牌保留参数末尾与宽对连续性、死槽位无害干扰写入与安全块边界寄存器搬移）

### 阶段 10：`dex-cli` 与 `dex-tests` 50 场景综合测试
- 实现 `dex-cli`（Picocli）：子命令 `analyze`、`verify`、`roundtrip`、`obfuscate`（别名 `transform`）、`dump-ir`、`dump-cfg`、`dump-ssa`、`list-passes`；输出简体中文报告 `report.json`、`report.txt`、`errors.log`、`coverage.json`；验证 `:dex-cli:fatJar` 生成 `dex-cli/build/libs/DexObfuscator.jar`。
- 实现 `dex-tests`：`TestDexFactory` + 覆盖全部 50 类场景的综合测试套件 + 9 大 Pass 逐项独立验证测试（断言确实发生了混淆变形且通过验证）+ 9 项全开联合测试 + 沙箱失败回滚测试 + 差分语义测试 + CLI 端到端测试。

### 阶段 11：全量构建、审计与交付
- 编写根目录 `README.md`（简体中文使用说明与 PowerShell/CMD 运行示例）。
- 运行 `.\gradlew.bat clean test build` 并全部通过；使用 `DexObfuscator.jar` 实测 `roundtrip`、`verify`、`analyze`、`obfuscate`；运行本机 `scripts/verify-dex.ps1`（本机 `D:\Android\Sdk\build-tools\36.0.0\dexdump.exe` 可用）并如实更新 `docs/TEST_REPORT.md` 与 `docs/KNOWN_LIMITATIONS.md`。
- 核查零 `TODO`/空实现、全简体中文注释日志、根目录仅含 `README.md` 与 `AGENTS.md`。

## 常用构建命令（Windows PowerShell）
```powershell
.\gradlew.bat test --console=plain
.\gradlew.bat clean test build
.\gradlew.bat :dex-cli:fatJar
```
