# DexObfuscator 工程与代码规则手册（AGENTS.md）

本文件是 `DexObfuscator` 项目的工程与代码规则权威说明，适用于所有参与开发、重构、审查以及跨会话续接的 AI 代理与工程师。开展任何代码编写、模块修改、构建或文档维护前，必须优先阅读并严格遵循本手册的全部约定。

---

## 一、语言与命名规范（硬性红线）

1. **简体中文强制约束**：
   - 所有代码注释（类级/方法级 JavaDoc、关键算法说明、复杂数据结构说明、Dalvik 字节码不变量说明、行内注释）必须使用规范的简体中文。
   - 所有控制台日志、文件日志（`errors.log`）、诊断信息、异常上下文消息、CLI 帮助文案（`--help`）、`README.md`、`AGENTS.md` 及 `docs/` 下的全部文档必须使用简体中文。
2. **英文使用边界**：
   - 仅在必要代码引用时保留英文，包括类名、方法名、字段名、包名、Dalvik Opcode（如 `invoke-virtual`、`move-result`）、DEX 格式术语、配置键名、命令行子命令与参数名、以及 JVM 异常堆栈。
3. **源代码标识符规范**：
   - 根包名统一为 `io.github.topdeepsk.dexobfuscator`。
   - 类名、接口名、方法名、枚举值与变量名必须采用符合 Java 惯例的清晰英文命名（UpperCamelCase / lowerCamelCase / UPPER_SNAKE_CASE），严禁拼音命名或无意义缩写。

---

## 二、工程结构、模块职责与文档目录隔离

### 2.1 文档存放隔离规则（严格执行）
- **项目根目录仅允许存放 `README.md` 与 `AGENTS.md` 两个 Markdown 文档**。
- **其余所有项目文档必须统一维护在 `docs/` 目录下**，包括但不限于 `PROJECT_PLAN.md`、`PROGRESS.md`、`ARCHITECTURE.md`、`MODULE_STATUS.md`、`KNOWN_LIMITATIONS.md`、`TEST_REPORT.md` 及使用手册/设计说明。禁止在根目录散落其他文档文件。

### 2.2 Gradle Kotlin DSL 多模块职责与单向无环依赖
严禁任何形式的模块间循环依赖，依赖方向严格单向无环：

```text
dex-core
  ↑
dex-frontend
  ↑
dex-ir
  ↑
dex-analysis
  ↑          ↑
dex-transform  dex-backend
                 ↑
             dex-verifier
  ↑ (全部业务模块汇聚)
dex-cli / dex-tests
```

各模块职责边界：
- `dex-core`（`io.github.topdeepsk.dexobfuscator.core`）：公共配置模型、诊断系统、中文日志辅助、确定性随机源、异常体系与通用工具。
- `dex-frontend`（`io.github.topdeepsk.dexobfuscator.frontend`）：`dexlib2` 适配层、单/多 DEX 加载、版本识别、跨 DEX 引用索引、作用域过滤（`ScopeFilter`）与原样往返写出。
- `dex-ir`（`io.github.topdeepsk.dexobfuscator.ir`）：Dalvik 统一指令语义模型、低级指令 IR（含 `FusedInvoke` 受保护调用对）、高级表达式树与语义求值、控制流图（CFG）及 DOT/JSON 导出。
- `dex-analysis`（`io.github.topdeepsk.dexobfuscator.analysis`）：支配树与后支配树、自然循环与强连通分量、复用 `dexlib2` 的类型分析、通用数据流求解器、活性分析、Def-Use/Use-Def、SSA 构建/消除与 `WebSplitter`、异常与同步锁分析、CHA 与调用图。
- `dex-transform`（`io.github.topdeepsk.dexobfuscator.transform`）：统一 Pass 框架与沙箱回滚、`primitives` 数学/密码原语库、`SyntheticInjector` 合成注入器、9 大语义保持混淆 Pass。
- `dex-backend`（`io.github.topdeepsk.dexobfuscator.backend`）：Linear Scan / 保留布局寄存器分配器、Dalvik 指令合法化、DEX 发射器与 MultiDex 65535 容量自动分包器。
- `dex-verifier`（`io.github.topdeepsk.dexobfuscator.verifier`）：独立静态验证器（结构、指令、CFG、寄存器、类型、异常、同步锁、引用、调用、构造方法、IR 与 SSA）。
- `dex-cli`（`io.github.topdeepsk.dexobfuscator.cli`）：命令行入口、JSON 配置解析、中文报告生成与可执行 Fat JAR（`DexObfuscator.jar`）打包。
- `dex-tests`（`io.github.topdeepsk.dexobfuscator.tests`）：单元测试、往返测试、9 大 Pass 独立与联合测试、50 场景测试套件与差分语义校验。

---

## 三、技术栈与依赖红线

1. **Java 与编码**：严格采用 Java 17 语言规范（`options.release.set(17)`），所有源码、资源与日志统一 UTF-8 编码。
2. **构建工具**：Gradle Kotlin DSL（`.kts`）与项目自带 Gradle Wrapper（`gradlew` / `gradlew.bat`），仓库仅允许 `google()` 与 `mavenCentral()`。
3. **核心 DEX 引擎**：Google `com.android.tools.smali:smali-dexlib2`（`3.0.x` 实际可解析版本；严禁使用旧版 `org.jf.dexlib2`）。
4. **违禁依赖红线**：严禁引入 `dex2jar`、`ASM`、`Soot` / `SootUp`、`WALA`、`BCEL`、旧版 `org.jf.dexlib2` 或任何商业混淆 SDK。所有 IR、CFG、数据流、SSA、原语、寄存器分配、合法化与验证器必须自主实现。
5. **严禁凭空编造 API**：调用任何 `smali-dexlib2` 类与方法前，必须核对实际依赖中的类签名并通过真实编译。
6. **Android API 兼容性原则**：
   - 默认产出兼容 Android API 21（Android 5.0，DEX 035）及以上的合法 DEX。
   - 输入中包含 API 26+ / DEX 038+ 特性（如 `invoke-custom`、`invoke-polymorphic`）时，绝不强制非法降级，必须保留对应版本信息并在诊断报告中明确说明兼容性限制。
   - `invoke-custom` 混淆模式仅在 `minSdk >= 26` 时启用。

---

## 四、Dalvik 字节码硬性不变量（防 ART `VerifyError`）

任何 IR 改写、混淆 Pass、寄存器重映射与后端发射都必须无条件遵守以下 8 条不变量：

1. **参数寄存器末尾对齐**：方法参数 `p0..pN`（非静态方法包含 `this`）必须严格位于寄存器帧末尾区间 `[registerCount - insSize, registerCount - 1]`，顺序与类型不可破坏。
2. **宽寄存器连续配对**：`long` 与 `double` 始终占据连续双寄存器 `(v, v+1)`，禁止在变换、洗牌或分配时拆散配对或覆写高半寄存器。
3. **零值与空引用区分（`ZERO` vs `NULL`）**：`const/4 vX, 0` 在 Dalvik 中同时可表示 `0`、`false` 或对象 `null`；在类型分析未严格确认该槽位为纯基本整型前，禁止替换为整型算术指令（如 `xor-int`）。
4. **`invoke-*` 与 `move-result*` 原子绑定**：`invoke-*` / `filled-new-array*` 与紧随其后的 `move-result*` 在 IR 中以受保护结构绑定，二者之间严禁插入任何指令、跳转目标标签或 `TryRegion` 边界。
5. **`move-exception` 首指令约束**：凡消费异常对象的 `catch` 入口基本块，其第一条可执行指令必须是 `move-exception`；所有插桩、虚假分支或状态赋值只能位于其后。
6. **未初始化对象保护（`<init>`）**：构造方法 `<init>` 在调用 `super.<init>` 或 `this.<init>` 完成对象初始化之前的指令区间，严禁方法拆分、控制流平坦化或任何破坏未初始化寄存器跟踪的重排。
7. **寄存器范围与跳转合法化**：超出 4-bit（`>15`）或 8-bit（`>255`）编码上限的寄存器必须自动升级为 `/from16`、`/16`、`/range` 或引入安全低位中转槽；超界 `goto` 与 `if-*` 必须自动升级为 `goto/16`、`goto/32` 或条件反转长跳板。
8. **Payload 独立 4 字节对齐**：`packed-switch-payload`、`sparse-switch-payload` 与 `fill-array-data-payload` 绝不得混入可执行基本块，须由后端统一在方法代码末尾按 4 字节边界（2 code units 对齐，必要时补 `nop`）发射，且跳转偏移以对应 `switch` 指令地址为基准计算。

---

## 五、代码实现与工程质量纪律

1. **面向接口与模块化**：核心抽象采用清晰接口，避免将大量不相关逻辑堆砌在单个超大文件中。
2. **不可变配置与确定性输出**：配置对象不可变；所有随机决策统一经由 `DeterministicRandom` 与显式 `seed` 派生，保证相同输入与配置输出完全一致、可复现。
3. **只读输入与原子输出**：输入 DEX 文件严格只读，绝不原地覆写；输出必须先写入同目录临时文件，通过验证后再原子替换目标文件。
4. **中文异常上下文与零静默吞错**：捕获异常时必须附带明确简体中文上下文（如类名、方法签名、指令偏移、失败阶段），严禁无条件吞异常，严禁静默输出损坏的 DEX。
5. **Pass 沙箱回滚**：每个方法级 Pass 必须在 `MethodIR` 深拷贝上运行，执行完毕立刻接受验证器检查；验证失败时记录完整中文错误诊断并自动回滚到该 Pass 之前的合法状态。
6. **禁止敷衍实现**：
   - 严禁遗留 `TODO`、占位空方法、硬编码伪结果或“只分析不改写”的假混淆 Pass。
   - 严禁通过删除、注释或 `@Disabled` 忽略失败测试来换取构建通过。
   - 严禁把自研静态验证通过混同于 Android ART 真机校验通过。

---

## 六、构建、验证与跨会话协作流程

### 6.1 标准构建与测试命令（Windows PowerShell）
- 全量清理、测试与打包：`.\gradlew.bat clean test build`
- 单独运行测试：`.\gradlew.bat test`
- 单独打包可执行 Fat JAR：`.\gradlew.bat :dex-cli:fatJar`
- 本机 Android 工具辅助验证：`powershell -ExecutionPolicy Bypass -File scripts/verify-dex.ps1 -DexPath <目标dex路径>`

### 6.2 跨会话续接纪律
1. 续接任务时，必须先阅读根目录 `AGENTS.md` 以及 `docs/PROGRESS.md`、`docs/MODULE_STATUS.md`、`docs/ARCHITECTURE.md`。
2. 保留全部既有有效实现，禁止重复初始化工程或覆盖已完成模块。
3. 每完成一个阶段并验证编译/测试通过后，必须同步更新 `docs/PROGRESS.md`、`docs/MODULE_STATUS.md`（使用统一状态码：`PENDING` / `IN_PROGRESS` / `IMPLEMENTED` / `TESTED` / `BLOCKED` / `UNSUPPORTED`），并在全量测试后如实更新 `docs/TEST_REPORT.md` 与 `docs/KNOWN_LIMITATIONS.md`。
