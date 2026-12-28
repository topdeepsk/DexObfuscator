# DexObfuscator 核心架构与不变量设计

## 一、整体处理流水线

```text
输入 DEX / MultiDex
  │
  ▼ [dex-frontend] DexLoader / MultiDexLoader / DexReferenceIndex / ScopeFilter
DexApplication（只读内存视图）
  │
  ▼ [dex-ir] InstructionDecoder / IRBuilder / ControlFlowGraphBuilder
ApplicationIR → ClassIR → MethodIR（含 BasicBlock、FusedInvoke、TryRegion、表达式模型）
  │
  ▼ [dex-analysis] DominatorTree / LoopAnalyzer / TypeAnalyzer / Liveness / SSA / WebSplitter / CHA / CallGraph
分析结果缓存（由 AnalysisManager 统一按变更失效管理）
  │
  ▼ [dex-transform] PassManager（方法深拷贝沙箱 + 验证失败自动回滚）
  ├─ 1. MethodSplittingPass / MethodMergingPass
  ├─ 2. MethodCallObfuscationPass
  ├─ 3. DataFlowObfuscationPass（字符串加密 / 常量拆分 / 仿射变量编码）
  ├─ 4. MbaObfuscationPass
  ├─ 5. InstructionSubstitutionPass
  ├─ 6. OpaquePredicatePass
  ├─ 7. ControlFlowFlatteningPass（前置 WebSplitter + 汇合点类型安全初始化）
  ├─ 8. ExceptionControlFlowPass（静态无栈单例异常）
  └─ 9. RegisterObfuscationPass（固定最后执行）
  │
  ▼ [dex-backend] RegisterAllocator → InstructionLegalizer → MethodEmitter / DexEmitter → MultiDexSplitter → DexOutputWriter
临时输出 DEX（原子替换前先执行独立验证）
  │
  ▼ [dex-verifier] DexVerifier（13 项静态不变量全面校验）
合法输出 DEX / MultiDex + 中文报告（report.json / report.txt / errors.log / coverage.json）
```

## 二、核心设计原则与不变量
1. **双层 IR 模型**：低级指令级 IR 完整保真 Dalvik 语义与源码/偏移溯源；高级表达式树支撑 MBA、常量拆分、仿射编解码与语义等价差分验证。
2. **受保护调用绑定（`FusedInvoke`）**：将 `invoke-*` / `filled-new-array*` 与紧随的 `move-result*` 封装为不可分割语义单元，杜绝中间插桩或异常切分。
3. **类型分析双保险**：优先复用 Google `smali-dexlib2` 的 `MethodAnalyzer` / `RegisterType` / `ClassPath` 获取原始精确类型状态，同时在 IR 改写后支持基于 CFG 的不动点类型推理与保守合并。
4. **作用域分离（`WebSplitter`）**：在控制流平坦化等大粒度重排前，将复用同一寄存器槽位但生命周期不重叠、类型不同的变量拆分为独立虚拟寄存器，从根源消除汇合点 `VerifyError`。
5. **强制沙箱回滚**：方法级 Pass 在 `MethodIR.deepCopy()` 上执行，并通过验证器校验后才提交，异常或验证失败自动回滚并记录中文诊断。
6. **MultiDex 容量防溢出**：实时统计 `method_ids`、`field_ids`、`type_ids`、`string_ids`，超 65535 时按类依赖安全拆分为 `classes.dex`、`classes2.dex`...，绝不丢弃类或方法。
