package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.WebSplitter;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 阶段 9 Pass 7：控制流平坦化混淆（ControlFlowFlatteningPass）。
 * 1. 前置运行 WebSplitter 分离同槽不同类型寄存器；
 * 2. 自动避开 &lt;init&gt; 未初始化区段与异常 try/catch 保护块，确保 ART 字节码验证通过；
 * 3. 引入状态变量与 packed-switch / sparse-switch 主分发器；
 * 4. 确定性打乱被平坦化基本块的物理顺序；
 * 5. 在进入主分发器前，为跨分发器存活但仅在部分路径初始化的虚拟寄存器插入符合 Dalvik 类型的安全默认初始化值。
 */
public final class ControlFlowFlatteningPass implements MethodPass {

    public static final String PASS_NAME = "control-flow-flattening";

    @Override
    public String getName() {
        return PASS_NAME;
    }

    @Override
    public String getDescription() {
        return "控制流平坦化：前置 WebSplitter，构建状态机主分发器、乱序块布局与跨分发器类型安全默认初始化";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getControlFlowFlattening());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR method, PassContext context) {
        ObfuscationConfig.PassOption opt = context.getConfig().getPasses().getControlFlowFlattening();
        DeterministicRandom rng = context.deriveRandom(PASS_NAME, method.getSignature());

        // 构造方法含未初始化 this 语义，且含 try-catch 或已有 switch 的方法跳过平坦化以防破坏精确异常范围
        if (method.isConstructor() || !method.getTryRegions().isEmpty()) {
            return PassResult.unchanged();
        }
        if (method.getBasicBlocks().size() < 2 || !rng.chance(opt.getProbability())) {
            return PassResult.unchanged();
        }
        // 含 monitor 指令或已含 switch 的方法跳过，避免破坏锁平衡或重复分发器膨胀
        for (BasicBlock b : method.getBasicBlocks()) {
            for (InstructionIR ins : b.getInstructions()) {
                Opcode op = ins.getOpcode();
                if (op == Opcode.MONITOR_ENTER || op == Opcode.MONITOR_EXIT
                        || op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
                    return PassResult.unchanged();
                }
            }
        }

        // 1. 前置运行 WebSplitter 分离多类型共用寄存器槽
        WebSplitter.split(method);
        context.getAnalysisManager().invalidateMethod(method, PreservedAnalyses.none());

        // 2. 分析类型与活跃性
        TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(method);
        LivenessAnalyzer.LivenessResult liveness = context.getAnalysisManager().getLiveness(method);
        if (typeRes.hasConflicts()) {
            return PassResult.unchanged();
        }

        List<BasicBlock> originalBlocks = new ArrayList<>(method.getBasicBlocks());
        if (originalBlocks.size() < 2) {
            return PassResult.unchanged();
        }

        // 记录原始 fall-through 关系（物理顺序下一块）
        Map<Integer, Integer> fallThroughMap = new HashMap<>();
        for (int i = 0; i < originalBlocks.size() - 1; i++) {
            fallThroughMap.put(originalBlocks.get(i).getId(), originalBlocks.get(i + 1).getId());
        }

        BasicBlock entryBlock = originalBlocks.get(0);
        // 决定参与平坦化的块集合：全部原始块（入口块由新创建的序言块引导进入分发器）
        boolean useSparse = "SPARSE".equalsIgnoreCase(opt.getMode())
                || (!"PACKED".equalsIgnoreCase(opt.getMode()) && rng.nextBoolean());

        // 3. 为每个原始块分配唯一状态编号
        Map<Integer, Integer> blockToState = new LinkedHashMap<>();
        Set<Integer> usedStates = new HashSet<>();
        int baseState = rng.nextInt(100) + 1;
        for (int i = 0; i < originalBlocks.size(); i++) {
            int stateVal;
            if (!useSparse) {
                stateVal = baseState + i;
            } else {
                do {
                    stateVal = rng.nextInt(100000) - 50000;
                } while (!usedStates.add(stateVal));
            }
            blockToState.put(originalBlocks.get(i).getId(), stateVal);
        }

        // 5. 严格验证 ART 分发器类型汇合安全性：
        // (a) 若任意指令（含 FusedInvoke）覆写了参数寄存器，放弃平坦化（防止入口参数类型与覆写后类型在分发器合流成 Object/Conflict）
        for (BasicBlock b : originalBlocks) {
            for (InstructionIR ins : b.getInstructions()) {
                if (ins.getOpcodeInfo().setsRegisterA() && !ins.getRegisters().isEmpty()) {
                    int dst = ins.getRegisters().get(0);
                    if (method.isParameterRegister(dst)
                            || (ins.getOpcodeInfo().isRegisterAWide() && method.isParameterRegister(dst + 1))) {
                        return PassResult.unchanged();
                    }
                }
                if (ins.hasFusedMoveResult()) {
                    int mr = ins.getFusedMoveResult().getResultRegister();
                    if (method.isParameterRegister(mr)
                            || (ins.getFusedMoveResult().getMoveResultOpcode() == Opcode.MOVE_RESULT_WIDE
                            && method.isParameterRegister(mr + 1))) {
                        return PassResult.unchanged();
                    }
                }
            }
        }

        // (b) 收集所有在任意平坦化块入口活跃的非参数局部寄存器，并检查跨分发器类型一致性
        Map<Integer, TypeState> regsNeedingInit = new LinkedHashMap<>();
        for (BasicBlock b : originalBlocks) {
            BitSet liveIn = liveness.getBlockLiveIn(b.getId());
            TypeEnvironment blockInEnv = typeRes.getBlockIn(b.getId());
            TypeEnvironment blockOutEnv = typeRes.getBlockOut(b.getId());
            if (liveIn == null || blockInEnv == null) {
                continue;
            }
            // 任何块入口或出口携带未初始化对象引用（new-instance 未 <init>）时绝不平坦化
            for (int r = 0; r < blockInEnv.size(); r++) {
                TypeState s = blockInEnv.get(r);
                if (s != null && s.isUninitialized()) {
                    return PassResult.unchanged();
                }
            }
            if (blockOutEnv != null) {
                for (int r = 0; r < blockOutEnv.size(); r++) {
                    TypeState s = blockOutEnv.get(r);
                    if (s != null && s.isUninitialized()) {
                        return PassResult.unchanged();
                    }
                }
            }
            for (int r = liveIn.nextSetBit(0); r >= 0; r = liveIn.nextSetBit(r + 1)) {
                if (method.isParameterRegister(r)) {
                    continue; // 参数寄存器已在方法入口初始化且前文已确认绝不被覆写
                }
                TypeState st = blockInEnv.get(r);
                if (st == null || st.getKind() == TypeState.Kind.UNKNOWN || st.getKind() == TypeState.Kind.CONFLICT) {
                    return PassResult.unchanged(); // 活跃寄存器类型不明确，放弃平坦化以防 ART 报错
                }
                if (st.getKind() == TypeState.Kind.LONG_HI || st.getKind() == TypeState.Kind.DOUBLE_HI) {
                    continue;
                }
                TypeState existing = regsNeedingInit.get(r);
                if (existing == null) {
                    regsNeedingInit.put(r, st);
                } else {
                    TypeState merged = mergeStrictForDispatcher(existing, st);
                    if (merged == null) {
                        return PassResult.unchanged();
                    }
                    regsNeedingInit.put(r, merged);
                }
            }
        }

        // (c) 关键 ART 校验规则：每个会跳回 dispatcher 的原始块出口（blockOut）都会与 dispatcher 合流，
        //     即使某局部寄存器在该块出口已死，若该块曾将其覆写为不兼容类型（如 int 污染 Reference，或不同具体类合流成 Object），
        //     ART 静态验证器仍会将其合流进 dispatcher 并污染后续块的寄存器类型！必须逐块校验 blockOut 兼容性。
        for (BasicBlock b : originalBlocks) {
            if (!transitionsToDispatcher(b, fallThroughMap, blockToState)) {
                continue;
            }
            TypeEnvironment outEnv = typeRes.getBlockOut(b.getId());
            if (outEnv == null) {
                continue;
            }
            for (Map.Entry<Integer, TypeState> entry : regsNeedingInit.entrySet()) {
                int r = entry.getKey();
                TypeState required = entry.getValue();
                if (r >= outEnv.size()) {
                    continue;
                }
                TypeState outSt = outEnv.get(r);
                if (outSt == null || outSt.getKind() == TypeState.Kind.UNKNOWN
                        || outSt.getKind() == TypeState.Kind.ZERO
                        || outSt.getKind() == TypeState.Kind.NULL) {
                    continue;
                }
                if (mergeStrictForDispatcher(required, outSt) == null) {
                    return PassResult.unchanged();
                }
            }
        }

        // 4. 所有安全校验均通过后，再分配状态寄存器与创建序言/分发器/兜底块
        int stateReg = method.allocateVirtualRegister(false);

        BasicBlock prologue = method.createBasicBlock();
        prologue.setEntry(true);
        entryBlock.setEntry(false);

        BasicBlock dispatcher = method.createBasicBlock();
        BasicBlock fallback = method.createBasicBlock();

        for (Map.Entry<Integer, TypeState> entry : regsNeedingInit.entrySet()) {
            int reg = entry.getKey();
            TypeState st = entry.getValue();
            if (isWideLowState(st)) {
                prologue.addInstruction(InstructionIR.constWide(reg, 0L));
            } else {
                // const/4 v, 0 在 Dalvik 中同时合法初始化 ZERO（32位基本类型）与 NULL（任意引用类型）
                prologue.addInstruction(InstructionIR.constInt(reg, 0));
            }
        }
        prologue.addInstruction(InstructionIR.constInt(stateReg, blockToState.get(entryBlock.getId())));
        prologue.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));

        // 6. 构造主分发器 switch 指令
        InstructionIR switchInstr = InstructionIR.simple(
                useSparse ? Opcode.SPARSE_SWITCH : Opcode.PACKED_SWITCH, stateReg
        );
        List<SwitchCaseEntry> cases = new ArrayList<>();
        for (BasicBlock b : originalBlocks) {
            cases.add(new SwitchCaseEntry(blockToState.get(b.getId()), b.getId()));
        }
        cases.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));
        switchInstr.getSwitchCases().addAll(cases);
        dispatcher.addInstruction(switchInstr);
        // switch 默认 fall-through 到 fallback（循环回到 dispatcher，不会终止异常）
        fallback.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));

        // 7. 改写每个原始块的终结转移：改为更新 stateReg 并跳回 dispatcher
        List<BasicBlock> extraBridgeBlocks = new ArrayList<>();
        Map<Integer, BasicBlock> fallThroughBridgeMap = new HashMap<>();
        for (BasicBlock b : originalBlocks) {
            List<InstructionIR> instrs = b.getInstructions();
            if (instrs.isEmpty()) {
                Integer ft = fallThroughMap.get(b.getId());
                if (ft != null && blockToState.containsKey(ft)) {
                    instrs.add(InstructionIR.constInt(stateReg, blockToState.get(ft)));
                    instrs.add(InstructionIR.gotoBlock(dispatcher.getId()));
                }
                continue;
            }
            InstructionIR last = instrs.get(instrs.size() - 1);
            Opcode lastOp = last.getOpcode();

            if (lastOp == Opcode.GOTO || lastOp == Opcode.GOTO_16 || lastOp == Opcode.GOTO_32) {
                int targetId = last.getBranchTargetBlockId();
                Integer targetState = blockToState.get(targetId);
                if (targetState != null) {
                    instrs.remove(instrs.size() - 1);
                    instrs.add(InstructionIR.constInt(stateReg, targetState));
                    instrs.add(InstructionIR.gotoBlock(dispatcher.getId()));
                }
            } else if (last.getOpcodeInfo().getCategory() == InstructionCategory.CONDITIONAL_BRANCH) {
                int trueTargetId = last.getBranchTargetBlockId();
                Integer falseTargetId = fallThroughMap.get(b.getId());
                Integer trueState = blockToState.get(trueTargetId);
                Integer falseState = falseTargetId == null ? null : blockToState.get(falseTargetId);

                if (trueState != null && falseState != null) {
                    // 创建 true 桥接块：stateReg = trueState; goto dispatcher
                    BasicBlock trueBridge = method.createBasicBlock();
                    trueBridge.addInstruction(InstructionIR.constInt(stateReg, trueState));
                    trueBridge.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                    extraBridgeBlocks.add(trueBridge);

                    // 修改条件分支指向 trueBridge；fall-through 路径直接赋值 falseState 并跳回 dispatcher
                    last.setBranchTargetBlockId(trueBridge.getId());
                    BasicBlock falseBridge = method.createBasicBlock();
                    falseBridge.addInstruction(InstructionIR.constInt(stateReg, falseState));
                    falseBridge.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                    extraBridgeBlocks.add(falseBridge);
                    // 用局部映射记录该块的必邻 fall-through 桥接块
                    fallThroughBridgeMap.put(b.getId(), falseBridge);
                }
            } else if (!last.getOpcodeInfo().getEffect().isTerminator()) {
                Integer ft = fallThroughMap.get(b.getId());
                if (ft != null && blockToState.containsKey(ft)) {
                    instrs.add(InstructionIR.constInt(stateReg, blockToState.get(ft)));
                    instrs.add(InstructionIR.gotoBlock(dispatcher.getId()));
                }
            }
        }

        // 8. 确定性打乱原始块物理顺序，同时保持条件分支块与其 falseBridge 严格物理相邻
        List<BasicBlock> shuffled = new ArrayList<>(originalBlocks);
        Collections.shuffle(shuffled, new java.util.Random(rng.nextLong()));

        List<BasicBlock> finalLayout = new ArrayList<>();
        finalLayout.add(prologue);
        finalLayout.add(dispatcher);
        finalLayout.add(fallback);

        Set<BasicBlock> placed = new HashSet<>(finalLayout);
        for (BasicBlock b : shuffled) {
            finalLayout.add(b);
            placed.add(b);
            BasicBlock ftBridge = fallThroughBridgeMap.get(b.getId());
            if (ftBridge != null) {
                finalLayout.add(ftBridge);
                placed.add(ftBridge);
            }
        }
        for (BasicBlock extra : extraBridgeBlocks) {
            if (!placed.contains(extra)) {
                finalLayout.add(extra);
                placed.add(extra);
            }
        }

        method.getBasicBlocks().clear();
        method.getBasicBlocks().addAll(finalLayout);
        method.invalidateCfg();

        return PassResult.changed(
                originalBlocks.size(),
                PreservedAnalyses.none(),
                "完成控制流平坦化（" + (useSparse ? "sparse-switch" : "packed-switch")
                        + "），重排 " + originalBlocks.size() + " 个基本块"
        );
    }

    private boolean isWideLowState(TypeState st) {
        return st.getKind() == TypeState.Kind.LONG || st.getKind() == TypeState.Kind.DOUBLE;
    }

    private boolean transitionsToDispatcher(
            BasicBlock b, Map<Integer, Integer> fallThroughMap, Map<Integer, Integer> blockToState) {
        List<InstructionIR> instrs = b.getInstructions();
        if (instrs.isEmpty()) {
            Integer ft = fallThroughMap.get(b.getId());
            return ft != null && blockToState.containsKey(ft);
        }
        InstructionIR last = instrs.get(instrs.size() - 1);
        Opcode lastOp = last.getOpcode();
        if (lastOp == Opcode.GOTO || lastOp == Opcode.GOTO_16 || lastOp == Opcode.GOTO_32) {
            return blockToState.containsKey(last.getBranchTargetBlockId());
        }
        if (last.getOpcodeInfo().getCategory() == InstructionCategory.CONDITIONAL_BRANCH) {
            Integer ft = fallThroughMap.get(b.getId());
            return blockToState.containsKey(last.getBranchTargetBlockId())
                    || (ft != null && blockToState.containsKey(ft));
        }
        if (!last.getOpcodeInfo().getEffect().isTerminator()) {
            Integer ft = fallThroughMap.get(b.getId());
            return ft != null && blockToState.containsKey(ft);
        }
        return false;
    }

    private TypeState mergeStrictForDispatcher(TypeState a, TypeState b) {
        // ZERO（const/4 v, 0）可能被消费为 boolean/int/float，绝不可与 REFERENCE 在分发器合流（否则 ART 合流为 Reference 导致 move cat=1 报错）
        if (a.getKind() == TypeState.Kind.ZERO) {
            return (b.getKind() == TypeState.Kind.ZERO || b.isStrictlyPrimitiveInt() || b.getKind() == TypeState.Kind.FLOAT) ? b : null;
        }
        if (b.getKind() == TypeState.Kind.ZERO) {
            return (a.getKind() == TypeState.Kind.ZERO || a.isStrictlyPrimitiveInt() || a.getKind() == TypeState.Kind.FLOAT) ? a : null;
        }
        if (a.getKind() == TypeState.Kind.NULL) {
            return (b.getKind() == TypeState.Kind.NULL || b.getKind() == TypeState.Kind.REFERENCE) ? b : null;
        }
        if (b.getKind() == TypeState.Kind.NULL) {
            return (a.getKind() == TypeState.Kind.NULL || a.getKind() == TypeState.Kind.REFERENCE) ? a : null;
        }
        if (a.isStrictlyPrimitiveInt() && b.isStrictlyPrimitiveInt()) {
            return TypeState.INT;
        }
        if (a.getKind() != b.getKind()) {
            return null;
        }
        if (a.getKind() == TypeState.Kind.REFERENCE) {
            String da = a.getReferenceDescriptor();
            String db = b.getReferenceDescriptor();
            if (da == null || !da.equals(db)) {
                return null;
            }
        }
        return a;
    }
}
