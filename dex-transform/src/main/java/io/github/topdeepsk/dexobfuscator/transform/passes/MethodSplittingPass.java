package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import io.github.topdeepsk.dexobfuscator.analysis.exception.ExceptionAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.monitor.MonitorAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;
import io.github.topdeepsk.dexobfuscator.transform.framework.ClassPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 方法拆分 Pass（MethodSplittingPass）：
 * 利用 LivenessAnalyzer / TypeAnalyzer / ExceptionAnalyzer / MonitorAnalyzer 在安全基本块内识别
 * 单入口单出口（SESE）的纯计算指令段，将其抽取为同类下的 private static 辅助方法，
 * 并在原位置替换为 invoke-static + FusedInvoke(move-result*)，严守 <init> 未初始化区段与同步锁边界。
 */
public final class MethodSplittingPass implements ClassPass {

    public static final String NAME = "method-splitting";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "在安全区将方法内 SESE 计算子段抽取为同类 private static 辅助方法";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getMethodSplitting());
    }

    @Override
    public PassResult runOnClass(ClassIR classIR, PassContext context) {
        PassConfiguration cfg = getConfiguration(context.getConfig());
        DeterministicRandom rng = context.deriveRandom(NAME, classIR.getType());
        int splitCount = 0;

        List<MethodIR> originalMethods = new ArrayList<>(classIR.getMethods());
        List<MethodIR> newHelpers = new ArrayList<>();

        for (MethodIR method : originalMethods) {
            if (!context.shouldProcessMethod(classIR, method) || method.isConstructor() || method.isStaticInitializer()) {
                continue;
            }
            if (!rng.chance(cfg.getProbability())) {
                continue;
            }

            ExceptionAnalyzer.ExceptionAnalysisResult excRes = context.getAnalysisManager().getExceptionAnalysis(method);
            MonitorAnalyzer.MonitorAnalysisResult monRes = context.getAnalysisManager().getMonitorAnalysis(method);
            LivenessAnalyzer.LivenessResult liveness = context.getAnalysisManager().getLiveness(method);
            TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(method);

            for (BasicBlock block : method.getBasicBlocks()) {
                if (block.isCatchHandler() || excRes.isBlockProtectedByTry(block.getId())
                        || excRes.isInUninitializedConstructorPrefix(block.getId())
                        || monRes.isBlockInMonitorRegion(block.getId())) {
                    continue;
                }
                List<InstructionIR> instrs = block.getInstructions();
                if (instrs.size() < 4) {
                    continue;
                }

                // 在基本块内查找长度 2~5 的纯算术/位运算/常量 SESE 切片（恰好 1 个纯 int 活跃输出，输入 <= 4 个纯 int）
                SplitCandidate cand = findSafeSlice(block, liveness, typeRes);
                if (cand == null) {
                    continue;
                }

                String helperName = "$sp_" + Math.abs(rng.nextInt() & 0x7FFFFFFF) + "_" + splitCount;
                MethodIR helper = buildHelperMethod(classIR.getType(), helperName, cand);
                newHelpers.add(helper);

                // 用 invoke-static + FusedInvoke(move-result) 替换原指令区间 [startIdx, endIdx]
                List<String> paramTypes = new ArrayList<>();
                int[] callArgs = new int[cand.inputRegs.size()];
                for (int i = 0; i < cand.inputRegs.size(); i++) {
                    paramTypes.add("I");
                    callArgs[i] = cand.inputRegs.get(i);
                }
                ImmutableMethodReference helperRef = new ImmutableMethodReference(
                        classIR.getType(), helperName, paramTypes, "I"
                );
                InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, helperRef, callArgs);
                call.setFusedMoveResult(new FusedInvoke(Opcode.MOVE_RESULT, cand.outputReg, -1));

                for (int k = cand.endIdx; k >= cand.startIdx; k--) {
                    instrs.remove(k);
                }
                instrs.add(cand.startIdx, call);
                method.invalidateCfg();
                splitCount++;
                break; // 每个方法最多抽取 1 个子段，控制方法数膨胀
            }
        }

        if (splitCount == 0) {
            return PassResult.unchanged("未找到满足安全约束的可拆分 SESE 子段");
        }
        classIR.getMethods().addAll(newHelpers);
        return PassResult.changed(splitCount, PreservedAnalyses.none(), "成功拆分 " + splitCount + " 个辅助方法");
    }

    private SplitCandidate findSafeSlice(
            BasicBlock block,
            LivenessAnalyzer.LivenessResult liveness,
            TypeAnalysisResult typeRes
    ) {
        List<InstructionIR> instrs = block.getInstructions();
        int limit = instrs.size() - 1; // 保留块末终结指令或最后一条指令
        for (int start = block.getSafeInsertStartIndex(); start + 1 < limit; start++) {
            int maxEnd = Math.min(limit - 1, start + 4);
            for (int end = maxEnd; end >= start + 1; end--) {
                SplitCandidate cand = tryBuildCandidate(block, start, end, liveness, typeRes);
                if (cand != null) {
                    return cand;
                }
            }
        }
        return null;
    }

    private SplitCandidate tryBuildCandidate(
            BasicBlock block,
            int start,
            int end,
            LivenessAnalyzer.LivenessResult liveness,
            TypeAnalysisResult typeRes
    ) {
        List<InstructionIR> instrs = block.getInstructions();
        Set<Integer> definedBefore = new LinkedHashSet<>();
        Set<Integer> inputs = new LinkedHashSet<>();
        Set<Integer> writtenRegs = new LinkedHashSet<>();

        for (int i = start; i <= end; i++) {
            InstructionIR instr = instrs.get(i);
            InstructionCategory cat = instr.getOpcodeInfo().getCategory();
            // 仅允许纯计算、移动、非零整型常量指令，严禁分支/调用/数组/字段/异常/宽指令
            if (cat != InstructionCategory.BINARY_OP
                    && cat != InstructionCategory.BINARY_OP_2ADDR
                    && cat != InstructionCategory.BINARY_OP_LIT
                    && cat != InstructionCategory.UNARY_OP
                    && cat != InstructionCategory.CONST
                    && cat != InstructionCategory.MOVE) {
                return null;
            }
            if (instr.isRange() || instr.hasFusedMoveResult() || instr.getReference() != null) {
                return null;
            }
            if (instr.getOpcode() == Opcode.CONST_4 && instr.getNarrowLiteral() == 0) {
                return null; // 避开 ZERO/NULL 歧义常量
            }
            TypeEnvironment pre = typeRes.getPreInstructionTypes(block.getId(), i);
            TypeEnvironment post = typeRes.getPostInstructionTypes(block.getId(), i);
            if (pre == null || post == null) {
                return null;
            }
            for (RegisterAccess acc : instr.getRegisterAccesses()) {
                if (acc.isWide()) {
                    return null;
                }
                if (acc.isRead()) {
                    TypeState st = pre.get(acc.getRegister());
                    if (!st.isStrictlyPrimitiveInt()) {
                        return null;
                    }
                    if (!definedBefore.contains(acc.getRegister())) {
                        inputs.add(acc.getRegister());
                    }
                }
                if (acc.isWrite()) {
                    TypeState st = post.get(acc.getRegister());
                    if (!st.isStrictlyPrimitiveInt()) {
                        return null;
                    }
                    writtenRegs.add(acc.getRegister());
                    definedBefore.add(acc.getRegister());
                }
            }
        }

        if (inputs.size() > 4) {
            return null;
        }
        // 统计在切片出口（end 指令之后）仍活跃的写入寄存器，要求恰好 1 个输出寄存器
        BitSet liveAfterEnd = liveness.getInstructionLiveOut(block.getId(), end);
        List<Integer> liveOutputs = new ArrayList<>();
        for (int w : writtenRegs) {
            if (liveAfterEnd.get(w)) {
                liveOutputs.add(w);
            }
        }
        if (liveOutputs.size() != 1) {
            return null;
        }
        // 被覆盖且在入口前活跃但未作为唯一输出的寄存器不能破坏调用方状态
        BitSet liveBeforeStart = liveness.getInstructionLiveIn(block.getId(), start);
        int outputReg = liveOutputs.get(0);
        for (int w : writtenRegs) {
            if (w != outputReg && liveBeforeStart.get(w) && liveAfterEnd.get(w)) {
                return null;
            }
        }

        List<InstructionIR> slice = new ArrayList<>(end - start + 1);
        for (int i = start; i <= end; i++) {
            slice.add(instrs.get(i).deepCopy());
        }
        return new SplitCandidate(start, end, new ArrayList<>(inputs), outputReg, slice);
    }

    private MethodIR buildHelperMethod(String ownerClass, String helperName, SplitCandidate cand) {
        List<String> paramTypes = new ArrayList<>();
        for (int i = 0; i < cand.inputRegs.size(); i++) {
            paramTypes.add("I");
        }

        // 收集切片内所有出现的寄存器，为非输入寄存器分配局部槽位 [0, localCount - 1]，输入寄存器映射至末尾参数槽位
        Set<Integer> allSliceRegs = new LinkedHashSet<>();
        for (InstructionIR instr : cand.slice) {
            allSliceRegs.addAll(instr.getRegisters());
        }
        allSliceRegs.add(cand.outputReg);

        List<Integer> localOnly = new ArrayList<>();
        for (int r : allSliceRegs) {
            if (!cand.inputRegs.contains(r)) {
                localOnly.add(r);
            }
        }

        Map<Integer, Integer> remap = new LinkedHashMap<>();
        int nextLocal = 0;
        for (int r : localOnly) {
            remap.put(r, nextLocal++);
        }
        int insSize = DexTypeUtils.calculateParameterRegisterCount(true, paramTypes);
        int totalRegs = nextLocal + insSize;
        for (int i = 0; i < cand.inputRegs.size(); i++) {
            remap.put(cand.inputRegs.get(i), nextLocal + i);
        }

        MethodIR helper = new MethodIR(
                ownerClass, helperName, paramTypes, List.of(), "I",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.SYNTHETIC.getValue(),
                Set.of(), null, totalRegs, insSize
        );
        BasicBlock bb = helper.createBasicBlock();
        bb.setEntry(true);

        for (InstructionIR instr : cand.slice) {
            InstructionIR copy = instr.deepCopy();
            List<Integer> regs = copy.getRegisters();
            for (int i = 0; i < regs.size(); i++) {
                regs.set(i, remap.get(regs.get(i)));
            }
            bb.addInstruction(copy);
        }
        bb.addInstruction(InstructionIR.simple(Opcode.RETURN, remap.get(cand.outputReg)));
        return helper;
    }

    private record SplitCandidate(
            int startIdx,
            int endIdx,
            List<Integer> inputRegs,
            int outputReg,
            List<InstructionIR> slice
    ) {
    }
}
