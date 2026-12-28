# DexObfuscator 已知限制与兼容性说明

本文档如实记录工具的边界条件、高版本 API 指令处理策略、各混淆 Pass 的保守边界以及外部验证范围。

## 一、Android API 与 DEX 版本兼容性
1. **默认最低兼容版本**：默认产出兼容 Android API 21（DEX 035）的字节码；当输入 DEX 本身版本高于 `minSdk`（如 DEX 038 / API 26+）时，保留原输入版本以避免非法降级。
2. **高 API 指令保守保留**：当输入 DEX 包含 `invoke-custom`、`invoke-polymorphic`（DEX 038+ / Android API 26+）等特性时，工具保持指令原样并通过分析/验证报告明确标注兼容性要求。
3. **`invoke-custom` 混淆模式**：仅在配置 `minSdk >= 26` 时启用；当 `minSdk < 26` 时自动回退至跳板分发（`TRAMPOLINE`）或加密反射代理（`REFLECTION`）模式。
4. **无方法体方法参数调试名约束**：`smali-dexlib2` 的 `DexPool` 在为 `abstract`/`native` 方法写入非空参数名时会隐式生成 `registers_size = 0` 的非法空 `code_item`；`MethodEmitter` 已对无方法体方法自动剥离参数调试名以确保 `dexdump` 与 ART 校验合法。

## 二、静态分析与混淆 Pass 保守边界
1. **外部缺失类（Missing ClassPath）**：当未提供对应版本的 `android.jar` 或第三方依赖 DEX 时，类型分析与 CHA 对外部未解析类型采用保守策略，不臆断继承关系或具体基本类型。
2. **`ZERO`/`NULL` 语义保护**：`MbaObfuscationPass`、`InstructionSubstitutionPass` 与 `DataFlowObfuscationPass` 仅对经过 `TypeAnalyzer` 严格确认为纯 `int`/`long` 的寄存器执行算术变换，绝不将可能为 `NULL` 引用的 `const 0` 改写为整型算术。
3. **受保护区段与方法**：
   - `<init>` 构造方法在未完成 `super.<init>`/`this.<init>` 前的未初始化区段不做控制流平坦化、异常控制流注入或破坏性结构拆分。
   - `abstract` / `native` 方法及带有保留注解（如 `@Keep`）或命中排除规则的方法自动跳过。
   - 含 `monitor-enter`/`monitor-exit` 的同步方法默认跳过 `ExceptionControlFlowPass`，以保证异常路径下锁平衡绝对不被破坏。
   - 深层热点循环自动对 MBA、不透明谓词与异常控制流执行降级或跳过，避免明显运行时性能回退。
4. **方法级沙箱回滚**：极少数存在复杂宽寄存器/浮点多路径类型汇聚的方法在控制流平坦化后若触发 `IRVerifier` 静态类型告警，框架会自动回滚该单方法至变换前版本并在 `errors.log` 中留痕，不会中断整包混淆或产出非法 DEX。
5. **寄存器槽位上限**：当多 Pass 叠加使单方法虚拟寄存器数超过 255 时，`MethodEmitter` 会自动切换至 `LinearScanAllocator` 压缩局部寄存器槽位以兼容 8-bit Dalvik 指令编码；但若单方法同时活跃变量本身超过 Dalvik 指令格式硬上限，仍会通过沙箱验证回滚保护。

## 三、验证范围说明
- 自研 `dex-verifier` 提供 13 项全面静态校验，但静态校验本身**不等价于** Android 真实设备 ART `dex2oat` 运行时校验。
- 生产发布前，建议始终结合 `scripts/verify-dex.ps1` 在目标 Android 版本设备或模拟器上完成 `dexdump` 与 `dex2oat` 实测复核。
