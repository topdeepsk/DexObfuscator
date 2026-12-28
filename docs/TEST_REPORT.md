# DexObfuscator 测试报告

> 本文档如实记录全量 Gradle + JUnit 5 自动化测试、`DexObfuscator.jar` 命令行实测以及外部 Android 工具链（`dexdump` 与设备端 ART `dex2oat`）的实际执行结果。

## 一、全量构建与 JUnit 5 自动化测试（2026-12-28）

- **执行命令**：`.\gradlew.bat clean test build --console=plain`
- **构建结果**：`BUILD SUCCESSFUL`（0 编译错误，0 测试失败，0 跳过）
- **通过测试总计**：**28 项全部通过（28/28）**
  - `dex-core` (`DexCoreTest`)：5 项通过
    - 确定性随机源可复现性、JSON 配置往返与合法性校验、只读输入防覆写与原子写、简体中文诊断格式化、Dalvik 类型宽度与描述符工具。
  - `dex-frontend` (`DexFrontendTest`)：2 项通过
    - 单 DEX 加载/过滤/索引/原样往返、MultiDex 目录自然顺序加载与往返。
  - `dex-ir` (`DexIrTest`)：3 项通过
    - 指令读写语义与全量 Opcode 覆盖率、高级表达式求值与 MBA 等价校验、`FusedInvoke`/switch Payload/`try-catch` 提升与 DOT/JSON 导出。
  - `dex-analysis` (`DexAnalysisTest`)：3 项通过
    - 支配树/后支配树/循环/活性/`dexlib2` 与 IR 类型分析/SSA/异常/锁/CHA、`WebSplitter` 类型冲突变量拆分、并行复制破环。
  - `dex-backend` (`DexBackendTest`)：3 项通过
    - 完整 IR 往返与 Linear Scan 分配、>16 寄存器合法化发射、MultiDex 自动分包防丢类。
  - `dex-verifier` (`DexVerifierTest`)：2 项通过
    - 合法方法 13 项静态校验通过并明确区分 ART 真机校验、非法 `move-exception` 与不平衡 `monitor` 拦截。
  - `dex-transform` (`DexTransformStage8Test`)：3 项通过
    - 模 $2^{32}$ / $2^{64}$ MBA 恒等式边界值位精确等价、`AffineCodec`/`CryptoPrimitives`/`OpaquePredicateGen` 边界自测、`PassManager` 方法级沙箱校验失败自动回滚。
  - `dex-tests`（7 项综合集成测试）：
    - `DalvikFiftyScenariosTest`（2 项）：全部 50 类 Dalvik 场景加载/校验/原样回写、MultiDex 超上限自动分包（场景 43）。
    - `ObfuscationPassesIntegrationTest`（4 项）：全部 9 大 Pass（10 个注册单元）逐项独立变形断言与校验、9 项全开联合流水线（含自动寄存器压缩）、恶意破坏型 Pass 沙箱回滚验证、差分语义解释器边界值位精确等价校验。
    - `CliEndToEndTest`（1 项）：全部 8 个 CLI 子命令端到端验证与中文报告输出核对。

## 二、可执行 Fat JAR 命令行实测

- **产物路径**：`dex-cli\build\libs\DexObfuscator.jar`（约 6.09 MB）
- **实测子命令**（输入为 50 场景综合测试 DEX，包含 3 类 41 方法 372 条 IR 指令）：
  - `list-passes`：正常按依赖顺序列出全部 10 个注册 Pass 及其作用域与中文说明（退出码 0）。
  - `analyze`：正常输出 DEX 版本（DEX 38 / API 27）、类/方法/基本块/指令数与调用点概况（退出码 0）。
  - `verify`：原始 DEX 与混淆后 DEX（7 类 50 方法，含合成解密/跳板/无栈异常类）均以 0 错误 0 警告通过全部 13 项静态校验（退出码 0）。
  - `roundtrip`：原样回写 1 个 DEX 文件并通过二次静态验证（退出码 0）。
  - `obfuscate`（`--seed 20261228`）：全部 10 个 Pass 单元均触发真实变形（总计 2,369 处变形，1 处浮点/宽类型边界方法在 `control-flow-flattening` 触发沙箱安全回滚，最终 0 错误写出），成功生成 `report.json`、`report.txt`、`errors.log`、`coverage.json`（退出码 0）。

## 三、外部 Android 工具链实测（`scripts/verify-dex.ps1`）

- **执行命令**：`powershell -ExecutionPolicy Bypass -File scripts\verify-dex.ps1 -DexPath <obfuscated.dex>`
- **探测到的本机工具链**：
  - `dexdump`：`D:\Android\Sdk\build-tools\36.0.0\dexdump.exe`
  - `d8`：`D:\Android\Sdk\build-tools\36.0.0\d8.bat`
  - `apksigner`：`D:\Android\Sdk\build-tools\36.0.0\apksigner.bat`
  - `adb`：`D:\Android\Sdk\platform-tools\adb.exe`
- **实测结果（针对 10 项全开混淆产出的 `obfuscated.dex`）**：
  1. **`dexdump` 结构与字节码校验**：**通过**（退出码 0，无任何结构或寄存器/指令编码告警）。
  2. **Android ART（`dex2oat`）设备端校验**：检测到本机已连接的 Android 设备，实际推送并执行设备端 ART `dex2oat` 校验，结果 **通过**（退出码 0）。
- **结论边界说明**：上述 `dex2oat` 通过结果仅针对本次实测所用 50 场景综合混淆 DEX 与当前已连接设备的 Android ART 版本；针对其他生产级复杂 APK/MultiDex，仍建议在目标最低与最高 Android 版本设备上通过 `scripts/verify-dex.ps1` 进行回归复核。
