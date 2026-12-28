package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.analysis.ssa.WebSplitter;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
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

        // 构造方法含未初始化 this 语义，跳过平坦化；含 try-catch 的方法保留 catchHandler 块不动，其余普通块正常平坦化
        if (method.isConstructor()) {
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

        // 0. 若方法体内覆写了参数寄存器，先在独立入口拷贝块中将 p0..pN 复制到全新局部寄存器并重写方法体，
        //    彻底解除参数覆写对控制流平坦化的限制（若存在触及参数的 invoke-*/range 则安全跳过）
        BasicBlock paramCopyBlock = null;
        if (hasParameterWrite(method)) {
            if (hasRangeTouchingParameter(method)) {
                return PassResult.unchanged();
            }
            paramCopyBlock = isolateParametersToLocals(method);
            if (paramCopyBlock == null) {
                return PassResult.unchanged();
            }
            context.getAnalysisManager().invalidateMethod(method, PreservedAnalyses.none());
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

        // 记录 paramCopyBlock 中已由入口拷贝初始化的局部寄存器，序言中绝不可再将其清零覆盖
        Set<Integer> paramCopiedLocals = new HashSet<>();
        if (paramCopyBlock != null) {
            for (InstructionIR ins : paramCopyBlock.getInstructions()) {
                if (ins.getOpcodeInfo().setsRegisterA() && !ins.getRegisters().isEmpty()) {
                    int dst = ins.getRegisters().get(0);
                    paramCopiedLocals.add(dst);
                    if (ins.getOpcodeInfo().isRegisterAWide()) {
                        paramCopiedLocals.add(dst + 1);
                    }
                }
            }
        }

        // 收集所有 CatchHandler 目标块 ID（连同 isCatchHandler() 标记一起保留在状态机之外，确保 move-exception 绝对合法）
        Set<Integer> catchBlockIds = new HashSet<>();
        for (io.github.topdeepsk.dexobfuscator.ir.model.TryRegion tr : method.getTryRegions()) {
            for (io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler ch : tr.getHandlers()) {
                catchBlockIds.add(ch.getHandlerBlockId());
            }
        }

        List<BasicBlock> allOrder = new ArrayList<>();
        List<BasicBlock> originalBlocks = new ArrayList<>();
        List<BasicBlock> catchBlocks = new ArrayList<>();
        for (BasicBlock b : method.getBasicBlocks()) {
            if (b != paramCopyBlock) {
                allOrder.add(b);
                if (b.isCatchHandler() || catchBlockIds.contains(b.getId())) {
                    catchBlocks.add(b);
                } else {
                    originalBlocks.add(b);
                }
            }
        }
        if (originalBlocks.size() < 2 || allOrder.isEmpty()
                || catchBlocks.contains(allOrder.get(0))) {
            return PassResult.unchanged();
        }

        // 基于完整原始物理顺序记录 fall-through 关系（包括普通块 -> catchBlock 的边界）
        Map<Integer, Integer> fallThroughMap = new HashMap<>();
        for (int i = 0; i < allOrder.size() - 1; i++) {
            fallThroughMap.put(allOrder.get(i).getId(), allOrder.get(i + 1).getId());
        }

        BasicBlock entryBlock = originalBlocks.get(0);
        int intensity = Math.max(1, opt.getIntensity());
        // 高强度下默认采用 sparse-switch 与 32 位全范围随机状态码，显著提高反编译难度
        boolean useSparse = "SPARSE".equalsIgnoreCase(opt.getMode())
                || (!"PACKED".equalsIgnoreCase(opt.getMode()) && (intensity >= 2 || rng.nextBoolean()));

        // 3. 为每个原始块分配唯一状态编号
        Map<Integer, Integer> blockToState = new LinkedHashMap<>();
        Set<Integer> usedStates = new HashSet<>();
        int baseState = rng.nextInt(100) + 1;
        for (int i = 0; i < originalBlocks.size(); i++) {
            int stateVal;
            if (!useSparse) {
                stateVal = baseState + i;
                usedStates.add(stateVal);
            } else {
                do {
                    stateVal = intensity >= 2 ? rng.nextInt() : (rng.nextInt(100000) - 50000);
                } while (!usedStates.add(stateVal));
            }
            blockToState.put(originalBlocks.get(i).getId(), stateVal);
        }

        // 5. 严格验证 ART 分发器类型汇合安全性：
        // (a) 若仍存在任意指令（含 FusedInvoke）覆写参数寄存器，放弃平坦化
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

        // 同步校验所有 catchHandler 块入口活跃寄存器类型兼容性（避开 move-exception 目标槽），确保异常边类型合流合法
        for (BasicBlock cb : catchBlocks) {
            BitSet liveIn = liveness.getBlockLiveIn(cb.getId());
            TypeEnvironment blockInEnv = typeRes.getBlockIn(cb.getId());
            if (liveIn == null || blockInEnv == null) {
                continue;
            }
            int moveExcReg = -1;
            if (!cb.getInstructions().isEmpty()
                    && cb.getInstructions().get(0).getOpcode() == Opcode.MOVE_EXCEPTION
                    && !cb.getInstructions().get(0).getRegisters().isEmpty()) {
                moveExcReg = cb.getInstructions().get(0).getRegisters().get(0);
            }
            for (int r = liveIn.nextSetBit(0); r >= 0; r = liveIn.nextSetBit(r + 1)) {
                if (r == moveExcReg || method.isParameterRegister(r)) {
                    continue;
                }
                TypeState st = blockInEnv.get(r);
                if (st == null || st.getKind() == TypeState.Kind.UNKNOWN || st.getKind() == TypeState.Kind.CONFLICT
                        || st.isUninitialized()) {
                    return PassResult.unchanged();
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

        // (c) 关键 ART 校验规则：每个会跳回 dispatcher 的块（含普通块与跳回状态机的 catchHandler 块）出口（blockOut）都会与 dispatcher 合流，
        //     即使某局部寄存器在该块出口已死，若该块曾将其覆写为不兼容类型或未初始化引用，
        //     ART 静态验证器仍会将其合流进 dispatcher 并污染后续块的寄存器类型！必须逐块校验 blockOut 兼容性。
        List<BasicBlock> dispatcherSources = new ArrayList<>(originalBlocks.size() + catchBlocks.size());
        dispatcherSources.addAll(originalBlocks);
        dispatcherSources.addAll(catchBlocks);
        for (BasicBlock b : dispatcherSources) {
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
                if (outSt == null || outSt.getKind() == TypeState.Kind.UNKNOWN) {
                    continue;
                }
                if (outSt.isUninitialized() || mergeStrictForDispatcher(required, outSt) == null) {
                    return PassResult.unchanged();
                }
                // 宽寄存器还必须校验高半槽 r+1，防止其他块用 32 位整型污染宽寄存器高半槽导致 ART 报 Long(Low)/Integer
                if (isWideLowState(required) && r + 1 < outEnv.size()) {
                    TypeState outStHi = outEnv.get(r + 1);
                    if (outStHi != null && outStHi.getKind() != TypeState.Kind.UNKNOWN) {
                        TypeState.Kind expectedHi = required.getKind() == TypeState.Kind.LONG
                                ? TypeState.Kind.LONG_HI : TypeState.Kind.DOUBLE_HI;
                        if (outStHi.getKind() != expectedHi) {
                            return PassResult.unchanged();
                        }
                    }
                }
            }
        }

        // (d) 关键 ART 校验规则：若 try 保护块内存在 new-instance 写入跨分发器存活寄存器 r（regsNeedingInit），
        //     且对应 catchHandler 会跳回 dispatcher，则 <init> 抛出异常时异常边会携带 Uninitialized(r) 进入 catchHandler
        //     并合流回 dispatcher，导致 ART 将 r 判定为 Conflict。检测到此类模式时安全跳过平坦化。
        if (!catchBlocks.isEmpty() && !method.getTryRegions().isEmpty()) {
            Set<Integer> catchToDispatcherIds = new HashSet<>();
            for (BasicBlock cb : catchBlocks) {
                if (transitionsToDispatcher(cb, fallThroughMap, blockToState)) {
                    catchToDispatcherIds.add(cb.getId());
                }
            }
            if (!catchToDispatcherIds.isEmpty()) {
                Map<Integer, BasicBlock> blockById = new HashMap<>();
                for (BasicBlock b : allOrder) {
                    blockById.put(b.getId(), b);
                }
                for (io.github.topdeepsk.dexobfuscator.ir.model.TryRegion tr : method.getTryRegions()) {
                    boolean handlerJumpsToDisp = false;
                    for (io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler ch : tr.getHandlers()) {
                        if (catchToDispatcherIds.contains(ch.getHandlerBlockId())) {
                            handlerJumpsToDisp = true;
                            break;
                        }
                    }
                    if (!handlerJumpsToDisp) {
                        continue;
                    }
                    for (int protId : tr.getProtectedBlockIds()) {
                        BasicBlock pb = blockById.get(protId);
                        if (pb == null) {
                            continue;
                        }
                        for (InstructionIR ins : pb.getInstructions()) {
                            if (ins.getOpcode() == Opcode.NEW_INSTANCE && !ins.getRegisters().isEmpty()) {
                                int dst = ins.getRegisters().get(0);
                                if (regsNeedingInit.containsKey(dst)) {
                                    return PassResult.unchanged();
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. 所有安全校验均通过后，再分配状态寄存器与动态迁移密钥寄存器，创建序言/分发器/兜底块
        int stateReg = method.allocateVirtualRegister(false);
        int keyReg = method.allocateVirtualRegister(false);
        boolean dynamicStateUpdate = intensity >= 2;
        int nestedThreshold = context.isSyntheticSelfObfuscationMode() ? 9 : 4;
        boolean nestedDispatch = intensity >= 2 && originalBlocks.size() >= nestedThreshold;
        int outerReg = nestedDispatch ? method.allocateVirtualRegister(false) : -1;
        boolean coupleStateHub = nestedDispatch && !context.isSyntheticSelfObfuscationMode();
        io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector.StateFieldSpec hubField =
                coupleStateHub ? context.getSyntheticInjector().pickRandomStateField(rng) : null;

        BasicBlock prologue;
        if (paramCopyBlock != null) {
            prologue = paramCopyBlock;
            prologue.setEntry(true);
            entryBlock.setEntry(false);
            // 移除 paramCopyBlock 末尾临时指向 entryBlock 的 goto（若有）
            List<InstructionIR> pInstrs = prologue.getInstructions();
            if (!pInstrs.isEmpty() && pInstrs.get(pInstrs.size() - 1).getOpcode() == Opcode.GOTO) {
                pInstrs.remove(pInstrs.size() - 1);
            }
        } else {
            prologue = method.createBasicBlock();
            prologue.setEntry(true);
            entryBlock.setEntry(false);
        }

        BasicBlock dispatcher = method.createBasicBlock();
        BasicBlock fallback = method.createBasicBlock();

        for (Map.Entry<Integer, TypeState> entry : regsNeedingInit.entrySet()) {
            int reg = entry.getKey();
            if (paramCopiedLocals.contains(reg)) {
                continue; // 已由参数拷贝指令精确初始化，绝不可清零覆盖
            }
            TypeState st = entry.getValue();
            if (isWideLowState(st)) {
                prologue.addInstruction(InstructionIR.constWide(reg, 0L));
            } else {
                // const/4 v, 0 在 Dalvik 中同时合法初始化 ZERO（32位基本类型）与 NULL（任意引用类型）
                prologue.addInstruction(InstructionIR.constInt(reg, 0));
            }
        }
        if (dynamicStateUpdate) {
            prologue.addInstruction(InstructionIR.constInt(keyReg, 0));
        }

        // 5. 若启用双层嵌套分发器，按组划分基本块并构建 Level 1（外层）+ Level 2（子分发器）+ 虚假子分发器
        Map<Integer, Integer> blockToOuterState = new HashMap<>();
        List<BasicBlock> extraDispatcherBlocks = new ArrayList<>();
        Map<Integer, BasicBlock> fallThroughBridgeMap = new HashMap<>();
        List<BasicBlock> decoyCaseBlocks = new ArrayList<>();

        if (nestedDispatch) {
            int numGroups = Math.min(4, Math.max(2, (originalBlocks.size() + 2) / 3));
            int[] groupOuterKeys = new int[numGroups];
            Set<Integer> usedOuterKeys = new HashSet<>();
            List<List<BasicBlock>> groups = new ArrayList<>(numGroups);
            for (int g = 0; g < numGroups; g++) {
                int ok;
                do {
                    ok = rng.nextInt();
                } while (!usedOuterKeys.add(ok));
                groupOuterKeys[g] = ok;
                groups.add(new ArrayList<>());
            }
            for (int i = 0; i < originalBlocks.size(); i++) {
                int g = i % numGroups;
                BasicBlock b = originalBlocks.get(i);
                groups.get(g).add(b);
                blockToOuterState.put(b.getId(), groupOuterKeys[g]);
            }

            // 序言写入 StateHub 真值（合成类自混淆模式跳过 StateHub 写入），初始化外层与内层双状态寄存器
            if (hubField != null) {
                prologue.addInstruction(InstructionIR.constInt(keyReg, hubField.trueValue()));
                prologue.addInstruction(InstructionIR.withReference(Opcode.SPUT, hubField.field(), keyReg));
            }
            prologue.addInstruction(InstructionIR.constInt(outerReg, blockToOuterState.get(entryBlock.getId())));
            prologue.addInstruction(InstructionIR.constInt(stateReg, blockToState.get(entryBlock.getId())));

            FieldReference stateField = context.getSyntheticInjector().ensureOpaqueStateField();
            FieldReference sinkField = context.getSyntheticInjector().ensureOpaqueSinkField();
            int entryOuter = blockToOuterState.get(entryBlock.getId());
            int entryInner = blockToState.get(entryBlock.getId());

            List<SwitchCaseEntry> outerCases = new ArrayList<>();
            for (int g = 0; g < numGroups; g++) {
                BasicBlock subDisp = method.createBasicBlock();
                BasicBlock subFallback = method.createBasicBlock();
                subFallback.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));

                InstructionIR subSwitch = InstructionIR.simple(Opcode.SPARSE_SWITCH, stateReg);
                List<SwitchCaseEntry> subCases = new ArrayList<>();
                for (BasicBlock b : groups.get(g)) {
                    subCases.add(new SwitchCaseEntry(blockToState.get(b.getId()), b.getId()));
                }
                // 每个真实子分发器附带 1 个带副作用的诱饵 case
                int decoyKey;
                do {
                    decoyKey = rng.nextInt();
                } while (!usedStates.add(decoyKey));
                BasicBlock decoyBlock = buildDecoyCaseBlock(
                        method, stateReg, outerReg, keyReg, hubField,
                        decoyKey, groupOuterKeys[g], entryInner, entryOuter,
                        stateField, sinkField, context, rng
                );
                decoyBlock.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                subCases.add(new SwitchCaseEntry(decoyKey, decoyBlock.getId()));
                decoyCaseBlocks.add(decoyBlock);

                subCases.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));
                subSwitch.getSwitchCases().addAll(subCases);
                subDisp.addInstruction(subSwitch);

                outerCases.add(new SwitchCaseEntry(groupOuterKeys[g], subDisp.getId()));
                extraDispatcherBlocks.add(subDisp);
                fallThroughBridgeMap.put(subDisp.getId(), subFallback);
            }

            // 额外注入 1~2 个完全虚假的 Level 2 子分发器，干扰静态控制流还原
            int decoySubCount = Math.min(2, intensity - 1);
            for (int ds = 0; ds < decoySubCount; ds++) {
                int decoyOuterKey;
                do {
                    decoyOuterKey = rng.nextInt();
                } while (!usedOuterKeys.add(decoyOuterKey));

                BasicBlock decoySubDisp = method.createBasicBlock();
                BasicBlock decoySubFallback = method.createBasicBlock();
                decoySubFallback.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));

                InstructionIR decoySubSwitch = InstructionIR.simple(Opcode.SPARSE_SWITCH, stateReg);
                List<SwitchCaseEntry> dCases = new ArrayList<>();
                for (int c = 0; c < 2; c++) {
                    int dk;
                    do {
                        dk = rng.nextInt();
                    } while (!usedStates.add(dk));
                    BasicBlock db = buildDecoyCaseBlock(
                            method, stateReg, outerReg, keyReg, hubField,
                            dk, decoyOuterKey, entryInner, entryOuter,
                            stateField, sinkField, context, rng
                    );
                    db.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                    dCases.add(new SwitchCaseEntry(dk, db.getId()));
                    decoyCaseBlocks.add(db);
                }
                dCases.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));
                decoySubSwitch.getSwitchCases().addAll(dCases);
                decoySubDisp.addInstruction(decoySubSwitch);

                outerCases.add(new SwitchCaseEntry(decoyOuterKey, decoySubDisp.getId()));
                extraDispatcherBlocks.add(decoySubDisp);
                fallThroughBridgeMap.put(decoySubDisp.getId(), decoySubFallback);
            }

            outerCases.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));
            InstructionIR outerSwitch = InstructionIR.simple(Opcode.SPARSE_SWITCH, outerReg);
            outerSwitch.getSwitchCases().addAll(outerCases);
            dispatcher.addInstruction(outerSwitch);
            fallback.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));

            // V8 反反编译：序言末尾注入恒假不透明谓词侧门边 ((S0 * (S0 + 1)) & 1 != 0) 指向首个子分发器，
            // 使双层状态机 SCC 具有 2 个外部入口（不可约控制流图 Irreducible CFG），运行时 100% 直落至 dispatcher
            if (!extraDispatcherBlocks.isEmpty()) {
                int opTmp = method.allocateVirtualRegister(false);
                int opOne = method.allocateVirtualRegister(false);
                prologue.addInstruction(InstructionIR.withReference(Opcode.SGET, stateField, keyReg));
                prologue.addInstruction(InstructionIR.constInt(opOne, 1));
                prologue.addInstruction(InstructionIR.simple(Opcode.ADD_INT, opTmp, keyReg, opOne));
                prologue.addInstruction(InstructionIR.simple(Opcode.MUL_INT, keyReg, keyReg, opTmp));
                prologue.addInstruction(InstructionIR.simple(Opcode.AND_INT, keyReg, keyReg, opOne));
                prologue.addInstruction(InstructionIR.branchIf(Opcode.IF_NEZ, extraDispatcherBlocks.get(0).getId(), keyReg));
            } else {
                prologue.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
            }
        } else {
            prologue.addInstruction(InstructionIR.constInt(stateReg, blockToState.get(entryBlock.getId())));
            // V8 反反编译：单层模式高强度下同样注入不可约侧门边，指向 originalBlocks.get(1)（恒假直落至 dispatcher）
            if (intensity >= 2 && originalBlocks.size() >= 2) {
                FieldReference sideStateField = context.getSyntheticInjector().ensureOpaqueStateField();
                int opTmp = method.allocateVirtualRegister(false);
                int opOne = method.allocateVirtualRegister(false);
                prologue.addInstruction(InstructionIR.withReference(Opcode.SGET, sideStateField, keyReg));
                prologue.addInstruction(InstructionIR.constInt(opOne, 1));
                prologue.addInstruction(InstructionIR.simple(Opcode.ADD_INT, opTmp, keyReg, opOne));
                prologue.addInstruction(InstructionIR.simple(Opcode.MUL_INT, keyReg, keyReg, opTmp));
                prologue.addInstruction(InstructionIR.simple(Opcode.AND_INT, keyReg, keyReg, opOne));
                prologue.addInstruction(InstructionIR.branchIf(Opcode.IF_NEZ, originalBlocks.get(1).getId(), keyReg));
            } else {
                prologue.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
            }

            // 6. 单层主分发器 switch 指令（小方法或低强度模式）
            InstructionIR switchInstr = InstructionIR.simple(
                    useSparse ? Opcode.SPARSE_SWITCH : Opcode.PACKED_SWITCH, stateReg
            );
            List<SwitchCaseEntry> cases = new ArrayList<>();
            for (BasicBlock b : originalBlocks) {
                cases.add(new SwitchCaseEntry(blockToState.get(b.getId()), b.getId()));
            }

            if (intensity >= 2) {
                FieldReference stateField = context.getSyntheticInjector().ensureOpaqueStateField();
                FieldReference sinkField = context.getSyntheticInjector().ensureOpaqueSinkField();
                int decoyCount = Math.min(4, intensity + 1);
                int entryState = blockToState.get(entryBlock.getId());
                int nextPackedKey = baseState + originalBlocks.size();
                for (int d = 0; d < decoyCount; d++) {
                    int decoyKey;
                    if (!useSparse) {
                        decoyKey = nextPackedKey++;
                        usedStates.add(decoyKey);
                    } else {
                        do {
                            decoyKey = rng.nextInt();
                        } while (!usedStates.add(decoyKey));
                    }
                    BasicBlock decoyBlock = buildDecoyCaseBlock(
                            method, stateReg, -1, keyReg, null,
                            decoyKey, 0, entryState, 0,
                            stateField, sinkField, context, rng
                    );
                    decoyBlock.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                    cases.add(new SwitchCaseEntry(decoyKey, decoyBlock.getId()));
                    decoyCaseBlocks.add(decoyBlock);
                }
            }

            cases.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));
            switchInstr.getSwitchCases().addAll(cases);
            dispatcher.addInstruction(switchInstr);
            // switch 默认 fall-through 到 fallback（循环回到 dispatcher，不会终止异常）
            fallback.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
        }

        // 7. 改写每个原始块的终结转移：动态更新内层/外层状态（双层模式下外层与 StateHub 耦合）并跳回主分发器
        List<BasicBlock> extraBridgeBlocks = new ArrayList<>();
        for (BasicBlock b : originalBlocks) {
            int curState = blockToState.get(b.getId());
            int curOuter = nestedDispatch ? blockToOuterState.get(b.getId()) : 0;
            List<InstructionIR> instrs = b.getInstructions();
            if (instrs.isEmpty()) {
                Integer ft = fallThroughMap.get(b.getId());
                if (ft != null) {
                    if (blockToState.containsKey(ft)) {
                        emitFullStateTransition(
                                instrs, stateReg, outerReg, keyReg, hubField,
                                curState, blockToState.get(ft),
                                curOuter, nestedDispatch ? blockToOuterState.get(ft) : 0,
                                dynamicStateUpdate, rng
                        );
                        instrs.add(InstructionIR.gotoBlock(dispatcher.getId()));
                    } else {
                        // 目标块位于状态机外（如无 move-exception 的 catchHandler 块），必须显式 goto 防止乱序后错误直落
                        instrs.add(InstructionIR.gotoBlock(ft));
                    }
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
                    emitFullStateTransition(
                            instrs, stateReg, outerReg, keyReg, hubField,
                            curState, targetState,
                            curOuter, nestedDispatch ? blockToOuterState.get(targetId) : 0,
                            dynamicStateUpdate, rng
                    );
                    instrs.add(InstructionIR.gotoBlock(dispatcher.getId()));
                }
            } else if (last.getOpcodeInfo().getCategory() == InstructionCategory.CONDITIONAL_BRANCH) {
                int trueTargetId = last.getBranchTargetBlockId();
                Integer falseTargetId = fallThroughMap.get(b.getId());
                Integer trueState = blockToState.get(trueTargetId);
                Integer falseState = falseTargetId == null ? null : blockToState.get(falseTargetId);

                if (trueState != null) {
                    // 创建 true 桥接块：动态更新双状态 -> trueTarget; goto dispatcher
                    BasicBlock trueBridge = method.createBasicBlock();
                    emitFullStateTransition(
                            trueBridge.getInstructions(), stateReg, outerReg, keyReg, hubField,
                            curState, trueState,
                            curOuter, nestedDispatch ? blockToOuterState.get(trueTargetId) : 0,
                            dynamicStateUpdate, rng
                    );
                    trueBridge.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                    extraBridgeBlocks.add(trueBridge);
                    last.setBranchTargetBlockId(trueBridge.getId());
                }
                if (falseTargetId != null) {
                    BasicBlock falseBridge = method.createBasicBlock();
                    if (falseState != null) {
                        emitFullStateTransition(
                                falseBridge.getInstructions(), stateReg, outerReg, keyReg, hubField,
                                curState, falseState,
                                curOuter, nestedDispatch ? blockToOuterState.get(falseTargetId) : 0,
                                dynamicStateUpdate, rng
                        );
                        falseBridge.addInstruction(InstructionIR.gotoBlock(dispatcher.getId()));
                    } else {
                        // 直落目标位于状态机外（如 catchHandler 块），显式 goto 保持控制流等价
                        falseBridge.addInstruction(InstructionIR.gotoBlock(falseTargetId));
                    }
                    extraBridgeBlocks.add(falseBridge);
                    // 用局部映射记录该块的必邻 fall-through 桥接块
                    fallThroughBridgeMap.put(b.getId(), falseBridge);
                }
            } else if (!last.getOpcodeInfo().getEffect().isTerminator()) {
                Integer ft = fallThroughMap.get(b.getId());
                if (ft != null) {
                    if (blockToState.containsKey(ft)) {
                        emitFullStateTransition(
                                instrs, stateReg, outerReg, keyReg, hubField,
                                curState, blockToState.get(ft),
                                curOuter, nestedDispatch ? blockToOuterState.get(ft) : 0,
                                dynamicStateUpdate, rng
                        );
                        instrs.add(InstructionIR.gotoBlock(dispatcher.getId()));
                    } else {
                        // 直落目标为状态机外的 catchHandler 块（如 Kotlin WhenMappings 空 catch），必须显式 goto 防止乱序后直落进无关块死循环
                        instrs.add(InstructionIR.gotoBlock(ft));
                    }
                }
            }
        }

        // 7b. 处理保留在状态机外的 catchHandler 块的出边：
        //     若 catchBlock 原本顺序直落或跳转到被平坦化的普通块，必须显式写入目标状态（直接赋值，不用差分）并跳回 dispatcher，
        //     防止布局重排后前一个 catchBlock 错误直落进下一个含 move-exception 的 catchBlock 触发 ART invalid use of move-exception。
        for (BasicBlock cb : catchBlocks) {
            List<InstructionIR> cInstrs = cb.getInstructions();
            if (cInstrs.isEmpty()) {
                Integer ft = fallThroughMap.get(cb.getId());
                if (ft != null) {
                    if (blockToState.containsKey(ft)) {
                        emitDirectStateGoto(cInstrs, stateReg, outerReg, blockToState.get(ft),
                                nestedDispatch ? blockToOuterState.get(ft) : 0, dispatcher.getId());
                    } else {
                        cInstrs.add(InstructionIR.gotoBlock(ft));
                    }
                }
                continue;
            }
            InstructionIR cLast = cInstrs.get(cInstrs.size() - 1);
            Opcode cOp = cLast.getOpcode();
            if (cOp == Opcode.GOTO || cOp == Opcode.GOTO_16 || cOp == Opcode.GOTO_32) {
                int tgt = cLast.getBranchTargetBlockId();
                if (blockToState.containsKey(tgt)) {
                    cInstrs.remove(cInstrs.size() - 1);
                    emitDirectStateGoto(cInstrs, stateReg, outerReg, blockToState.get(tgt),
                            nestedDispatch ? blockToOuterState.get(tgt) : 0, dispatcher.getId());
                }
            } else if (cLast.getOpcodeInfo().getCategory() == InstructionCategory.CONDITIONAL_BRANCH) {
                int trueTgt = cLast.getBranchTargetBlockId();
                Integer falseTgt = fallThroughMap.get(cb.getId());
                if (blockToState.containsKey(trueTgt)) {
                    BasicBlock tb = method.createBasicBlock();
                    emitDirectStateGoto(tb.getInstructions(), stateReg, outerReg, blockToState.get(trueTgt),
                            nestedDispatch ? blockToOuterState.get(trueTgt) : 0, dispatcher.getId());
                    extraBridgeBlocks.add(tb);
                    cLast.setBranchTargetBlockId(tb.getId());
                }
                if (falseTgt != null) {
                    BasicBlock fb = method.createBasicBlock();
                    if (blockToState.containsKey(falseTgt)) {
                        emitDirectStateGoto(fb.getInstructions(), stateReg, outerReg, blockToState.get(falseTgt),
                                nestedDispatch ? blockToOuterState.get(falseTgt) : 0, dispatcher.getId());
                    } else {
                        fb.addInstruction(InstructionIR.gotoBlock(falseTgt));
                    }
                    extraBridgeBlocks.add(fb);
                    fallThroughBridgeMap.put(cb.getId(), fb);
                }
            } else if (!cLast.getOpcodeInfo().getEffect().isTerminator()) {
                Integer ft = fallThroughMap.get(cb.getId());
                if (ft != null) {
                    if (blockToState.containsKey(ft)) {
                        emitDirectStateGoto(cInstrs, stateReg, outerReg, blockToState.get(ft),
                                nestedDispatch ? blockToOuterState.get(ft) : 0, dispatcher.getId());
                    } else {
                        cInstrs.add(InstructionIR.gotoBlock(ft));
                    }
                }
            }
        }

        // 8. 确定性打乱原始块、子分发器与虚假 case 块物理顺序，同时保持条件分支块/子分发器与其必邻块物理相邻
        List<BasicBlock> shuffled = new ArrayList<>(originalBlocks);
        shuffled.addAll(extraDispatcherBlocks);
        shuffled.addAll(decoyCaseBlocks);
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
        // 保留未进入状态机的 catchHandler 块在布局末尾，若其存在必邻 fall-through 桥接块则紧随其后
        for (BasicBlock cb : catchBlocks) {
            if (!placed.contains(cb)) {
                finalLayout.add(cb);
                placed.add(cb);
                BasicBlock cbFt = fallThroughBridgeMap.get(cb.getId());
                if (cbFt != null && !placed.contains(cbFt)) {
                    finalLayout.add(cbFt);
                    placed.add(cbFt);
                }
            }
        }

        method.getBasicBlocks().clear();
        method.getBasicBlocks().addAll(finalLayout);
        method.invalidateCfg();

        return PassResult.changed(
                originalBlocks.size(),
                PreservedAnalyses.none(),
                "完成控制流平坦化（" + (nestedDispatch ? "双层嵌套 sparse-switch" : (useSparse ? "sparse-switch" : "packed-switch"))
                        + "），重排 " + originalBlocks.size() + " 个基本块"
        );
    }

    private BasicBlock buildDecoyCaseBlock(
            MethodIR method,
            int stateReg,
            int outerReg,
            int keyReg,
            io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector.StateFieldSpec hubField,
            int curInner,
            int curOuter,
            int targetInner,
            int targetOuter,
            FieldReference stateField,
            FieldReference sinkField,
            PassContext context,
            DeterministicRandom rng
    ) {
        BasicBlock decoyBlock = method.createBasicBlock();
        int rTmp = method.allocateVirtualRegister(false);
        decoyBlock.addInstruction(InstructionIR.withReference(Opcode.SGET, stateField, rTmp));
        decoyBlock.addInstruction(InstructionIR.simple(Opcode.XOR_INT, rTmp, rTmp, stateReg));
        decoyBlock.addInstruction(InstructionIR.withReference(Opcode.SPUT, sinkField, rTmp));
        io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector.StateFieldSpec decoySpec =
                context.getSyntheticInjector().pickRandomStateField(rng);
        decoyBlock.addInstruction(InstructionIR.constInt(rTmp, decoySpec.pickFakeValue(rng)));
        decoyBlock.addInstruction(InstructionIR.withReference(Opcode.SPUT, decoySpec.field(), rTmp));
        emitFullStateTransition(
                decoyBlock.getInstructions(), stateReg, outerReg, keyReg, hubField,
                curInner, targetInner, curOuter, targetOuter, true, rng
        );
        return decoyBlock;
    }

    private void emitDirectStateGoto(
            List<InstructionIR> targetInstrs,
            int stateReg,
            int outerReg,
            int targetInner,
            int targetOuter,
            int dispatcherId
    ) {
        if (outerReg >= 0) {
            targetInstrs.add(InstructionIR.constInt(outerReg, targetOuter));
        }
        targetInstrs.add(InstructionIR.constInt(stateReg, targetInner));
        targetInstrs.add(InstructionIR.gotoBlock(dispatcherId));
    }

    private void emitFullStateTransition(
            List<InstructionIR> targetInstrs,
            int stateReg,
            int outerReg,
            int keyReg,
            io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector.StateFieldSpec hubField,
            int curInner,
            int targetInner,
            int curOuter,
            int targetOuter,
            boolean dynamicUpdate,
            DeterministicRandom rng
    ) {
        if (outerReg >= 0) {
            if (hubField != null) {
                // 外层状态转移强耦合 StateHub 真值：outerReg = (outerReg ^ StateHub.f) ^ (curOuter ^ targetOuter ^ trueVal)
                targetInstrs.add(InstructionIR.withReference(Opcode.SGET, hubField.field(), keyReg));
                targetInstrs.add(InstructionIR.simple(Opcode.XOR_INT, outerReg, outerReg, keyReg));
                int deltaOuter = curOuter ^ targetOuter ^ hubField.trueValue();
                targetInstrs.add(InstructionIR.constInt(keyReg, deltaOuter));
                targetInstrs.add(InstructionIR.simple(Opcode.XOR_INT, outerReg, outerReg, keyReg));
            } else {
                emitStateTransition(targetInstrs, outerReg, keyReg, curOuter, targetOuter, dynamicUpdate, rng);
            }
        }
        emitStateTransition(targetInstrs, stateReg, keyReg, curInner, targetInner, dynamicUpdate, rng);
    }

    private boolean isWideLowState(TypeState st) {
        return st.getKind() == TypeState.Kind.LONG || st.getKind() == TypeState.Kind.DOUBLE;
    }

    private void emitStateTransition(
            List<InstructionIR> targetInstrs,
            int stateReg,
            int keyReg,
            int curState,
            int targetState,
            boolean dynamicUpdate,
            DeterministicRandom rng
    ) {
        if (!dynamicUpdate) {
            targetInstrs.add(InstructionIR.constInt(stateReg, targetState));
            return;
        }
        if (rng.nextBoolean()) {
            // XOR 动态差分迁移：stateReg = stateReg ^ (curState ^ targetState)
            int delta = curState ^ targetState;
            targetInstrs.add(InstructionIR.constInt(keyReg, delta));
            targetInstrs.add(InstructionIR.simple(Opcode.XOR_INT, stateReg, stateReg, keyReg));
        } else {
            // 模 2^32 加法差分迁移：stateReg = stateReg + (targetState - curState)
            int delta = targetState - curState;
            targetInstrs.add(InstructionIR.constInt(keyReg, delta));
            targetInstrs.add(InstructionIR.simple(Opcode.ADD_INT, stateReg, stateReg, keyReg));
        }
    }

    private boolean hasParameterWrite(MethodIR method) {
        for (BasicBlock b : method.getBasicBlocks()) {
            for (InstructionIR ins : b.getInstructions()) {
                if (ins.getOpcodeInfo().setsRegisterA() && !ins.getRegisters().isEmpty()) {
                    int dst = ins.getRegisters().get(0);
                    if (method.isParameterRegister(dst)
                            || (ins.getOpcodeInfo().isRegisterAWide() && method.isParameterRegister(dst + 1))) {
                        return true;
                    }
                }
                if (ins.hasFusedMoveResult()) {
                    int mr = ins.getFusedMoveResult().getResultRegister();
                    if (method.isParameterRegister(mr)
                            || (ins.getFusedMoveResult().getMoveResultOpcode() == Opcode.MOVE_RESULT_WIDE
                            && method.isParameterRegister(mr + 1))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private boolean hasRangeTouchingParameter(MethodIR method) {
        for (BasicBlock b : method.getBasicBlocks()) {
            for (InstructionIR ins : b.getInstructions()) {
                if (ins.isRange() && ins.getRangeCount() > 0) {
                    int start = ins.getRangeStart();
                    for (int i = 0; i < ins.getRangeCount(); i++) {
                        if (method.isParameterRegister(start + i)) {
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }

    /**
     * 将参数寄存器 p0..pN 在新入口块中精确拷贝到全新局部寄存器，并将原方法体中的所有参数引用替换为局部副本，
     * 使覆写参数寄存器的方法也能安全进入控制流平坦化。
     */
    private BasicBlock isolateParametersToLocals(MethodIR method) {
        List<Integer> paramRegs = method.getParameterRegisters();
        if (paramRegs.isEmpty()) {
            return null;
        }
        List<String> fullDescriptors = new ArrayList<>();
        if (!method.isStatic()) {
            fullDescriptors.add(method.getDefiningClass());
        }
        fullDescriptors.addAll(method.getParameterTypes());

        // 校验槽位数与参数描述符严格匹配
        int expectedSlots = 0;
        for (String desc : fullDescriptors) {
            expectedSlots += DexTypeUtils.isWideType(desc) ? 2 : 1;
        }
        if (expectedSlots != paramRegs.size()) {
            return null;
        }

        Map<Integer, Integer> paramToLocal = new HashMap<>();
        List<InstructionIR> copyInstrs = new ArrayList<>();
        int slotIdx = 0;
        for (String desc : fullDescriptors) {
            boolean wide = DexTypeUtils.isWideType(desc);
            boolean ref = DexTypeUtils.isReferenceType(desc);
            int pReg = paramRegs.get(slotIdx);
            int copyReg = method.allocateVirtualRegister(wide);
            paramToLocal.put(pReg, copyReg);
            if (wide) {
                paramToLocal.put(paramRegs.get(slotIdx + 1), copyReg + 1);
                copyInstrs.add(InstructionIR.simple(Opcode.MOVE_WIDE_16, copyReg, pReg));
                slotIdx += 2;
            } else if (ref) {
                copyInstrs.add(InstructionIR.simple(Opcode.MOVE_OBJECT_16, copyReg, pReg));
                slotIdx += 1;
            } else {
                copyInstrs.add(InstructionIR.simple(Opcode.MOVE_16, copyReg, pReg));
                slotIdx += 1;
            }
        }

        // 重写原方法体全部基本块中的参数寄存器引用
        List<BasicBlock> existingBlocks = new ArrayList<>(method.getBasicBlocks());
        for (BasicBlock b : existingBlocks) {
            for (InstructionIR ins : b.getInstructions()) {
                List<Integer> regs = ins.getRegisters();
                for (int i = 0; i < regs.size(); i++) {
                    Integer mapped = paramToLocal.get(regs.get(i));
                    if (mapped != null) {
                        regs.set(i, mapped);
                    }
                }
                if (ins.hasFusedMoveResult()) {
                    int mr = ins.getFusedMoveResult().getResultRegister();
                    Integer mappedMr = paramToLocal.get(mr);
                    if (mappedMr != null) {
                        ins.getFusedMoveResult().setResultRegister(mappedMr);
                    }
                }
            }
        }

        BasicBlock oldEntry = existingBlocks.get(0);
        BasicBlock copyBlock = method.createBasicBlock();
        copyBlock.getInstructions().addAll(copyInstrs);
        copyBlock.addInstruction(InstructionIR.gotoBlock(oldEntry.getId()));
        copyBlock.setEntry(true);
        oldEntry.setEntry(false);

        // 将 copyBlock 置于方法物理块首位
        method.getBasicBlocks().remove(copyBlock);
        method.getBasicBlocks().add(0, copyBlock);
        method.invalidateCfg();
        return copyBlock;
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
