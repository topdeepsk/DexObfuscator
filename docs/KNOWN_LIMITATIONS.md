# DexObfuscator 已知限制与兼容性说明

本文档如实记录工具的边界条件、高版本 API 指令处理策略与外部环境依赖限制。

## 一、Android API 与 DEX 版本兼容性
1. **默认最低兼容版本**：默认产出兼容 Android API 21（DEX 035）的字节码。
2. **高 API 指令保守保留**：当输入 DEX 包含 `invoke-custom`、`invoke-polymorphic`（DEX 038+ / Android API 26+）或更高 DEX 版本特性时，工具不会执行非法降级，而是保留原 DEX API 版本并在分析/验证报告中显式提示兼容性要求。
3. **`invoke-custom` 混淆模式**：仅在配置 `minSdk >= 26` 时启用；当 `minSdk < 26` 时自动回退到跳板分发或反射代理模式，避免在低版本 Android 上产生不合法 DEX。

## 二、静态分析保守边界
1. **外部缺失类（Missing ClassPath）**：当未提供对应版本的 `android.jar` 或第三方依赖 DEX 时，类型分析与 CHA 对外部未解析类型采用保守合并策略，不臆断继承关系或具体基本类型。
2. **反射、JNI 与动态代理**：对 `java.lang.reflect.*`、`Class.forName`、`native` 方法与标注保护注解的方法采取保守跳过或保留签名的策略。
3. **不可优化/受保护区段**：`<init>` 构造方法未完成 `super.<init>`/`this.<init>` 前的指令区段、以及 `abstract` / `native` 方法不做破坏性结构变换。

## 三、验证范围说明
- 自研 `dex-verifier` 提供全面静态结构、指令、CFG、寄存器、类型、异常、锁与引用校验，但**不等价于** Android 真实设备 ART `dex2oat` 运行时校验。
- 是否执行过本机 `dexdump` / `adb dex2oat` 校验将在 `docs/TEST_REPORT.md` 中如实记录，绝不伪造结果。
