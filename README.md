# DexObfuscator

基于 Java 17 与 Google `com.android.tools.smali:smali-dexlib2:3.0.10` 构建的多模块原生 Android DEX 字节码静态分析与语义保持混淆器（根包名 `io.github.topdeepsk.dexobfuscator`）。

## 一、核心特性

- **原生 Dalvik 字节码全流水线**：直接解析与生成 DEX / MultiDex，不依赖 `dex2jar`、`ASM`、`Soot`、`WALA`、`BCEL` 等第三方 JVM 转换链路。
- **完整静态分析引擎（`dex-analysis`）**：支持支配树、后支配树、控制依赖图（CDG）、自然循环与循环嵌套树、活性分析与干涉图、Def-Use/Use-Def、常量传播、SSA 构建/校验/消除、`WebSplitter`、异常与同步锁分析、复用 `dexlib2` 的类型分析与 IR 不动点类型推理、类层次分析（CHA）与调用图。
- **9 大语义保持混淆 Pass（共 10 个注册执行单元）**：
  1. `method-splitting`：安全区 SESE 计算子段抽取为 `private static` 辅助方法。
  2. `method-merging`：同类中兼容 `private static` 方法合并为 `packed-switch` 分发方法并同步更新调用点。
  3. `method-call-obfuscation`：支持跳板分发（API 21+）、加密反射代理与 `invoke-custom`（`minSdk >= 26`）三种调用隐藏模式。
  4. `data-flow-obfuscation`：字符串运行时加密解密、整型/长整型常量拆分与局部闭合纯 `int` 变量仿射编码（$x' = ax + b \pmod{2^{32}}$）。
  5. `mba-obfuscation`：模 $2^{32}$ / $2^{64}$ 线性与多项式混合布尔算术（MBA）恒等式展开，热点深层循环自动降级。
  6. `instruction-substitution`：严格区分 `ZERO`/`NULL` 的类型安全窥孔等价替换。
  7. `opaque-predicate`：模 $2^{32}$/$2^{64}$ 溢出安全恒真/恒假谓词与类型合法的不可达干扰块。
  8. `control-flow-flattening`：前置 `WebSplitter`、避开 `<init>` 未初始化区段、状态机 `packed-switch`/`sparse-switch` 主分发器、乱序块布局与跨分发器类型安全默认初始化。
  9. `exception-control-flow`：避开循环与同步锁区域、注入无栈单例异常 `throw` 与精准 `TryRegion`/`CatchHandler` 路由。
  10. `register-obfuscation`（末置执行）：非参数局部寄存器确定性洗牌（严守参数末尾对齐与宽寄存器连续配对）、死槽位无害干扰写入与安全块边界等价搬移。
- **方法级沙箱回滚与 13 项静态校验**：每个 Pass 在 `MethodIR.deepCopy()` 沙箱上执行，通过注入的 `IRVerifier` 与兜底 `CFGValidator` 实时校验；任何单方法校验失败均记录详细简体中文诊断并自动回滚至合法版本。
- **自动寄存器压缩与 MultiDex 分包**：虚拟寄存器超过 255 时自动切换线性扫描压缩，超出 65536 引用上限时自动分包为 `classes.dex`、`classes2.dex`...，绝不静默丢类。

## 二、环境要求与构建命令

- **环境要求**：JDK 17+（项目内置 Gradle Wrapper `9.6.0`，无需手动安装 Gradle）。
- **Windows PowerShell 全量构建与测试**：

```powershell
.\gradlew.bat clean test build
```

- **单独打包可执行 Fat JAR**（输出路径：`dex-cli\build\libs\DexObfuscator.jar`）：

```powershell
.\gradlew.bat :dex-cli:fatJar
```

## 三、命令行使用示例（`DexObfuscator.jar`）

### 1. 查看帮助与已注册混淆 Pass

**Windows PowerShell / CMD**：
```powershell
java -jar dex-cli\build\libs\DexObfuscator.jar --help
java -jar dex-cli\build\libs\DexObfuscator.jar list-passes
```

### 2. 静态分析输入 DEX 或 MultiDex 目录

```powershell
java -jar dex-cli\build\libs\DexObfuscator.jar analyze -i path\to\classes.dex
```

### 3. 执行 13 项静态不变量校验

```powershell
java -jar dex-cli\build\libs\DexObfuscator.jar verify -i path\to\classes.dex --check-ssa
```

### 4. 零混淆 DEX -> IR -> DEX 原样回写校验

```powershell
java -jar dex-cli\build\libs\DexObfuscator.jar roundtrip -i path\to\classes.dex -o out\roundtrip.dex
```

### 5. 执行混淆并导出简体中文报告

**Windows PowerShell**：
```powershell
java -jar dex-cli\build\libs\DexObfuscator.jar obfuscate `
  -i path\to\classes.dex `
  -o out\obfuscated.dex `
  -c config\obfuscator-config.example.json `
  -r out\report `
  --seed 20261228 `
  --min-sdk 21
```

**Windows CMD**：
```cmd
java -jar dex-cli\build\libs\DexObfuscator.jar obfuscate ^
  -i path\to\classes.dex ^
  -o out\obfuscated.dex ^
  -c config\obfuscator-config.example.json ^
  -r out\report ^
  --seed 20261228 ^
  --min-sdk 21
```

> 说明：`transform` 为 `obfuscate` 的等价子命令别名。执行完成后，报告目录将生成 `report.json`、`report.txt`、`errors.log` 与 `coverage.json`。

### 6. 导出方法 IR / CFG（DOT + JSON）/ SSA 调试视图

```powershell
java -jar dex-cli\build\libs\DexObfuscator.jar dump-ir -i path\to\classes.dex -m "calcInt"
java -jar dex-cli\build\libs\DexObfuscator.jar dump-cfg -i path\to\classes.dex -m "calcInt" -o out\cfg
java -jar dex-cli\build\libs\DexObfuscator.jar dump-ssa -i path\to\classes.dex -m "calcInt"
```

### 7. 外部 Android 工具链复核（`dexdump` 与设备端 ART `dex2oat`）

```powershell
powershell -ExecutionPolicy Bypass -File scripts\verify-dex.ps1 -DexPath out\obfuscated.dex
```

## 四、项目文档索引

项目根目录仅保留 `README.md` 与 `AGENTS.md`，其余架构、进度、测试报告与限制文档均位于 `docs/` 目录：

- `AGENTS.md`：工程规范、依赖红线与 8 条 Dalvik 字节码硬性不变量手册
- `docs/ARCHITECTURE.md`：九模块分层架构与流水线不变量说明
- `docs/MODULE_STATUS.md`：各模块实现与测试状态跟踪表
- `docs/PROGRESS.md`：阶段 1 ~ 11 开发里程碑记录
- `docs/TEST_REPORT.md`：全量 JUnit 5、CLI 端到端与 `verify-dex.ps1` 实测报告
- `docs/KNOWN_LIMITATIONS.md`：API 兼容性、静态分析保守边界与验证范围说明
