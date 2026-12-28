# DexObfuscator 测试报告

> 如实记录当前已完成阶段的实际 Gradle + JUnit 5 测试结果。

## 阶段 1 ~ 阶段 7 阶段性测试结果（2026-12-28）

- **执行命令**：`.\gradlew.bat test --console=plain`
- **构建结果**：`BUILD SUCCESSFUL`（0 编译错误，0 测试失败，0 跳过）
- **通过测试明细（共 18 项）**：
  - `dex-core` (`DexCoreTest`)：5 项通过（确定性随机源、类型工具、JSON 配置往返与校验、中文诊断日志、只读输入防覆写与原子写）
  - `dex-frontend` (`DexFrontendTest`)：2 项通过（单 DEX 加载/过滤/索引/原样往返、MultiDex 目录自然顺序加载与往返）
  - `dex-ir` (`DexIrTest`)：3 项通过（指令读写语义与覆盖率、表达式求值与 MBA 等价校验、FusedInvoke/switch Payload/try-catch 提升与 DOT/JSON 导出）
  - `dex-analysis` (`DexAnalysisTest`)：3 项通过（支配树/后支配树/循环/活性/dexlib2 与 IR 类型分析/SSA/异常/锁/CHA、WebSplitter 拆分、并行复制破环）
  - `dex-backend` (`DexBackendTest`)：3 项通过（完整 IR 往返与 Linear Scan 分配、>16 寄存器合法化发射、MultiDex 自动分包防丢类）
  - `dex-verifier` (`DexVerifierTest`)：2 项通过（合法方法静态校验通过并明确区分 ART 真机校验、非法 move-exception 与不平衡 monitor 拦截）

## 待完成测试项（阶段 8 ~ 11）
- `dex-transform` 原语数学等价测试与 9 大混淆 Pass 独立/联合/回滚测试
- `dex-tests` 50 类场景综合测试套件与差分语义校验
- `dex-cli` 端到端命令行与 Fat JAR 测试
- 外部 Android 工具 `scripts/verify-dex.ps1`（`dexdump` / `adb dex2oat`）实测结果记录（当前尚未执行 ART 真机验证）
