# DexObfuscator 项目总计划

## 一、项目目标
构建独立、基于 Java 17 与 Google `smali-dexlib2` 的 Android DEX 字节码静态分析、语义保持混淆、代码保护与重新生成工具，面向 Android API 21+（兼容并保留 API 26+ 高版本特性），支持单 DEX 与 MultiDex 处理。

## 二、模块架构与单向无环依赖

```text
dex-core ← dex-frontend ← dex-ir ← dex-analysis ← dex-transform
                                         ↑
                                    dex-backend ← dex-verifier
                                                       ↑
                                             dex-cli / dex-tests
```

- `dex-core`：配置、诊断、中文日志、确定性随机源、基础异常与工具
- `dex-frontend`：`dexlib2` 适配层、单/多 DEX 加载、引用索引、`ScopeFilter`、原样往返写出
- `dex-ir`：统一 Dalvik 指令语义模型、低级指令 IR（含 `FusedInvoke`）、表达式树与求值器、CFG 与 DOT/JSON 导出
- `dex-analysis`：异常/锁分析、复用 `dexlib2` 的类型分析、通用数据流、活性/Def-Use、支配树/循环、SSA/`WebSplitter`、CHA/调用图
- `dex-transform`：统一 Pass 框架与沙箱回滚、混淆原语库（MBA/不透明谓词/仿射编解码/密码原语）、`SyntheticInjector`、9 大混淆 Pass
- `dex-backend`：Linear Scan / 保留布局寄存器分配、指令合法化、DEX 发射器、MultiDex 自动分包
- `dex-verifier`：13 项独立静态验证器与 Windows 验证脚本 `scripts/verify-dex.ps1`
- `dex-cli`：命令行入口、JSON 配置管理、中文报告生成与独立 Fat JAR（`DexObfuscator.jar`）
- `dex-tests`：单元测试、往返测试、9 大 Pass 独立与联合测试、50 场景测试套件与差分语义测试

## 三、11 阶段执行路线
1. **阶段 1**：Gradle Kotlin DSL 多模块工程、Wrapper、依赖验证、`dex-core`、`AGENTS.md` 与 `docs/` 初始化
2. **阶段 2**：`dex-frontend` 与无变换 Identity Round-Trip 测试
3. **阶段 3**：`dex-ir`（指令语义、低级 IR、表达式树、CFG 与导出）
4. **阶段 4**：`dex-analysis` 第一部分（异常分析、同步锁分析、类型分析、通用数据流）
5. **阶段 5**：`dex-analysis` 第二部分（活性、Def-Use、支配树、循环、SSA、`WebSplitter`、CHA 与调用图）
6. **阶段 6**：`dex-backend`（寄存器分配、合法化、DEX 发射、MultiDex 分包）与完整 IR 往返测试
7. **阶段 7**：`dex-verifier`（全套独立静态验证器）与 `scripts/verify-dex.ps1`
8. **阶段 8**：`dex-transform` 基础设施（PassManager、沙箱回滚、原语库、`SyntheticInjector`）
9. **阶段 9**：按依赖顺序实现全部 9 大真实混淆 Pass
10. **阶段 10**：`dex-cli`（Fat JAR、全部子命令、中文报告、示例配置）与 50 场景综合测试套件
11. **阶段 11**：全量 `.\gradlew.bat clean test build`、代码/语言/文档合规审计与最终交付验收
