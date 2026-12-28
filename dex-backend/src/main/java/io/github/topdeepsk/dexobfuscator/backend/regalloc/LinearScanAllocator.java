package io.github.topdeepsk.dexobfuscator.backend.regalloc;

import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 基于活跃区间（LiveInterval）的 Linear Scan 线性扫描寄存器分配器。
 * 严格保证：
 * 1. 参数寄存器 p0..pN 位于帧末尾 [localCount, totalCount - 1]；
 * 2. 宽寄存器始终分配连续双槽位 (v, v+1)；
 * 3. 若存在 invoke-range 约束，自动退回安全保留布局以防破坏连续实参区间；
 * 4. 仅在同宽且无类型冲突的死槽位间复用物理槽位。
 */
public final class LinearScanAllocator implements RegisterAllocator {

    private final PreserveLayoutAllocator fallbackAllocator = new PreserveLayoutAllocator();

    @Override
    public AllocationResult allocate(MethodIR method) {
        if (!method.hasImplementation()) {
            return fallbackAllocator.allocate(method);
        }
        // 先规范化并执行活性与类型分析
        method.canonicalizeRegisterLayout();
        LivenessAnalyzer.LivenessResult liveness = LivenessAnalyzer.analyze(method);
        TypeAnalysisResult types = new TypeAnalyzer(null).analyzeOnIR(method);

        // 收集所有涉及宽寄存器（含 invoke 宽参数描述符）的双槽位，严禁拆散任何宽对
        Set<Integer> paramSet = new LinkedHashSet<>(method.getParameterRegisters());
        Set<Integer> wideLowRegs = new LinkedHashSet<>(method.getWideRegisters());
        Set<Integer> wideHighRegs = new LinkedHashSet<>();

        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (acc.isWide()) {
                        wideLowRegs.add(acc.getRegister());
                        wideHighRegs.add(acc.getRegister() + 1);
                    }
                }
                if (instr.getReference() instanceof com.android.tools.smali.dexlib2.iface.reference.MethodReference mRef) {
                    boolean isStatic = instr.getOpcode() == com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC
                            || instr.getOpcode() == com.android.tools.smali.dexlib2.Opcode.INVOKE_STATIC_RANGE;
                    int slot = isStatic ? 0 : 1;
                    List<Integer> regs = instr.getRegisters();
                    for (CharSequence pt : mRef.getParameterTypes()) {
                        String p = pt.toString();
                        boolean w = "J".equals(p) || "D".equals(p);
                        if (w && slot + 1 < regs.size()) {
                            wideLowRegs.add(regs.get(slot));
                            wideHighRegs.add(regs.get(slot + 1));
                        }
                        slot += w ? 2 : 1;
                    }
                }
            }
        }
        Set<Integer> allWideRegs = new LinkedHashSet<>(wideLowRegs);
        allWideRegs.addAll(wideHighRegs);

        // 收集所有 invoke-*/range 涉及的连续寄存器区间
        Set<Integer> rangeLocalRegs = new LinkedHashSet<>();
        int firstParamReg = method.getParameterRegisters().isEmpty()
                ? Integer.MAX_VALUE : method.getParameterRegisters().get(0);
        int tailPinStart = firstParamReg;
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.isRange() && instr.getRangeCount() > 0) {
                    int start = instr.getRangeStart();
                    int end = start + instr.getRangeCount() - 1;
                    boolean touchesParam = false;
                    boolean touchesLocal = false;
                    for (int r = start; r <= end; r++) {
                        if (paramSet.contains(r)) {
                            touchesParam = true;
                        } else {
                            touchesLocal = true;
                            rangeLocalRegs.add(r);
                        }
                    }
                    if (touchesParam && touchesLocal) {
                        tailPinStart = Math.min(tailPinStart, start);
                    }
                }
            }
        }
        while (tailPinStart < firstParamReg && wideHighRegs.contains(tailPinStart) && tailPinStart > 0) {
            tailPinStart--;
        }

        // 收集所有跨基本块边界存活（在任意块 liveIn 或 liveOut 中）的寄存器：仅压缩严格块内临时寄存器，杜绝 CFG 汇合类型冲突
        Set<Integer> crossBlockLiveRegs = new LinkedHashSet<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            java.util.BitSet in = liveness.getBlockLiveIn(block.getId());
            for (int r = in.nextSetBit(0); r >= 0; r = in.nextSetBit(r + 1)) {
                crossBlockLiveRegs.add(r);
            }
            java.util.BitSet out = liveness.getBlockLiveOut(block.getId());
            for (int r = out.nextSetBit(0); r >= 0; r = out.nextSetBit(r + 1)) {
                crossBlockLiveRegs.add(r);
            }
        }

        // 收集每个局部寄存器的类别（引用 vs 32位基本类型），绝不允许引用寄存器被当作块内整型临时寄存器复用
        Map<Integer, String> regKindTag = new LinkedHashMap<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            for (int i = 0; i < block.getInstructions().size(); i++) {
                TypeEnvironment post = types.getPostInstructionTypes(block.getId(), i);
                if (post == null) continue;
                for (int r = 0; r < post.size(); r++) {
                    TypeState st = post.get(r);
                    if (st.getKind() != TypeState.Kind.UNKNOWN) {
                        String tag = st.isReferenceLike() ? "REF" : (st.isWideLow() ? "WIDE" : "PRIM");
                        regKindTag.merge(r, tag, (a, b) -> a.equals(b) ? a : "MIXED");
                    }
                }
            }
        }
        // 同时按指令语义兜底检查：若任意指令以引用方式读写某寄存器，强制标为 REF
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                String opName = instr.getOpcode().name;
                if (opName.contains("object") || opName.contains("string") || opName.contains("class")
                        || opName.contains("instance") || opName.contains("array") || opName.contains("throw")
                        || opName.contains("monitor") || opName.contains("exception") || opName.contains("check-cast")
                        || opName.startsWith("invoke-")) {
                    for (int r : instr.getRegisters()) {
                        regKindTag.put(r, "REF");
                    }
                    if (instr.hasFusedMoveResult()
                            && instr.getFusedMoveResult().getMoveResultOpcode() == com.android.tools.smali.dexlib2.Opcode.MOVE_RESULT_OBJECT) {
                        regKindTag.put(instr.getFusedMoveResult().getResultRegister(), "REF");
                    }
                }
            }
        }

        // 划分：1. 严格块内 32 位基本类型临时寄存器（可安全线性扫描压缩复用）；2. 其余保留原序的局部寄存器
        Set<Integer> compactableTempRegs = new LinkedHashSet<>();
        List<LivenessAnalyzer.LiveInterval> tempIntervals = new ArrayList<>();
        for (LivenessAnalyzer.LiveInterval interval : liveness.getLiveIntervals().values()) {
            int reg = interval.getRegister();
            if (paramSet.contains(reg) || allWideRegs.contains(reg) || rangeLocalRegs.contains(reg)
                    || crossBlockLiveRegs.contains(reg) || reg >= tailPinStart) {
                continue;
            }
            String tag = regKindTag.getOrDefault(reg, "PRIM");
            if (!"PRIM".equals(tag)) {
                continue;
            }
            compactableTempRegs.add(reg);
            tempIntervals.add(interval);
        }
        tempIntervals.sort(Comparator.comparingInt(LivenessAnalyzer.LiveInterval::getStartPoint)
                .thenComparingInt(LivenessAnalyzer.LiveInterval::getRegister));

        // 1. 按升序紧缩保留的局部寄存器（位于 [0, tailPinStart) 且不在 compactableTempRegs 中），天然保持宽对与局部 range 连续
        Map<Integer, Integer> virtualToPhysical = new LinkedHashMap<>();
        int nextFreeSlot = 0;
        int localUpperBound = Math.min(tailPinStart, firstParamReg == Integer.MAX_VALUE ? method.getTotalVirtualRegisterSpace() : firstParamReg);
        for (int r = 0; r < localUpperBound; r++) {
            if (!compactableTempRegs.contains(r) && !paramSet.contains(r)) {
                virtualToPhysical.put(r, nextFreeSlot++);
            }
        }
        int tempPoolStart = nextFreeSlot;

        // 2. 对所有严格块内 32 位基本类型临时寄存器执行经典 Linear Scan 复用压缩
        List<ActiveEntry> active = new ArrayList<>();
        Set<Integer> usedSlots = new LinkedHashSet<>();

        for (LivenessAnalyzer.LiveInterval cur : tempIntervals) {
            int reg = cur.getRegister();
            active.removeIf(entry -> {
                if (entry.endPoint < cur.getStartPoint()) {
                    usedSlots.remove(entry.physicalSlot);
                    return true;
                }
                return false;
            });

            int chosenSlot = -1;
            for (int cand = tempPoolStart; cand < nextFreeSlot; cand++) {
                if (!usedSlots.contains(cand)) {
                    chosenSlot = cand;
                    break;
                }
            }
            if (chosenSlot < 0) {
                chosenSlot = nextFreeSlot++;
            }

            virtualToPhysical.put(reg, chosenSlot);
            usedSlots.add(chosenSlot);
            active.add(new ActiveEntry(chosenSlot, cur.getEndPoint(), false));
        }

        // 3. 放置尾部跨界钉住区 [tailPinStart .. firstParamReg-1]，紧邻参数区之前保持跨界 range 连续
        if (tailPinStart < firstParamReg) {
            for (int r = tailPinStart; r < firstParamReg; r++) {
                virtualToPhysical.put(r, nextFreeSlot++);
            }
        }

        // 将所有参数严格按原顺序映射至帧末尾 [nextFreeSlot, nextFreeSlot + insSize - 1]
        List<Integer> origParams = method.getParameterRegisters();
        List<Integer> newParamRegs = new ArrayList<>(origParams.size());
        for (int i = 0; i < origParams.size(); i++) {
            int pSlot = nextFreeSlot + i;
            virtualToPhysical.put(origParams.get(i), pSlot);
            newParamRegs.add(pSlot);
        }
        int totalRegisters = nextFreeSlot + origParams.size();

        method.applyRegisterRemapping(virtualToPhysical, totalRegisters);
        ParameterLayout layout = new ParameterLayout(totalRegisters, method.getParameterRegisterCount(), newParamRegs);
        return new AllocationResult(virtualToPhysical, layout);
    }

    private record ActiveEntry(int physicalSlot, int endPoint, boolean wide) {
    }
}
