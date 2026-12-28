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
        // 含 invoke-range 或异常处理较复杂时先检查是否存在 range 约束，存在则优先保障连续性
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.isRange()) {
                    return fallbackAllocator.allocate(method);
                }
            }
        }

        // 先规范化并执行活性与类型分析
        method.canonicalizeRegisterLayout();
        LivenessAnalyzer.LivenessResult liveness = LivenessAnalyzer.analyze(method);
        TypeAnalysisResult types = new TypeAnalyzer(null).analyzeOnIR(method);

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
            }
        }

        // 收集每个局部寄存器的宽窄与基础类别（引用 vs 数值），防止不兼容槽位合并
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

        // 收集所有非参数、非宽寄存器高半槽的局部活跃区间
        List<LivenessAnalyzer.LiveInterval> localIntervals = new ArrayList<>();
        for (LivenessAnalyzer.LiveInterval interval : liveness.getLiveIntervals().values()) {
            int reg = interval.getRegister();
            if (paramSet.contains(reg) || wideHighRegs.contains(reg)) {
                continue;
            }
            localIntervals.add(interval);
        }
        localIntervals.sort(Comparator.comparingInt(LivenessAnalyzer.LiveInterval::getStartPoint)
                .thenComparingInt(LivenessAnalyzer.LiveInterval::getRegister));

        // 经典 Linear Scan 扫描分配物理槽位
        List<ActiveEntry> active = new ArrayList<>();
        Map<Integer, Integer> virtualToPhysical = new LinkedHashMap<>();
        Map<Integer, String> physicalTag = new LinkedHashMap<>();
        Set<Integer> usedSlots = new LinkedHashSet<>();
        int nextFreeSlot = 0;

        for (LivenessAnalyzer.LiveInterval cur : localIntervals) {
            int reg = cur.getRegister();
            boolean wide = cur.isWide() || wideLowRegs.contains(reg);
            String tag = regKindTag.getOrDefault(reg, "MIXED");

            // 过期已结束的活跃区间
            active.removeIf(entry -> {
                if (entry.endPoint < cur.getStartPoint()) {
                    usedSlots.remove(entry.physicalSlot);
                    if (entry.wide) {
                        usedSlots.remove(entry.physicalSlot + 1);
                    }
                    return true;
                }
                return false;
            });

            // 尝试复用已释放且同类型标签的空闲物理槽位
            int chosenSlot = -1;
            if (!"MIXED".equals(tag)) {
                for (int cand = 0; cand < nextFreeSlot; cand++) {
                    if (usedSlots.contains(cand)) continue;
                    if (wide && (cand + 1 >= nextFreeSlot || usedSlots.contains(cand + 1))) continue;
                    if (tag.equals(physicalTag.get(cand)) && (!wide || tag.equals(physicalTag.get(cand + 1)))) {
                        chosenSlot = cand;
                        break;
                    }
                }
            }
            if (chosenSlot < 0) {
                chosenSlot = nextFreeSlot;
                nextFreeSlot += wide ? 2 : 1;
            }

            virtualToPhysical.put(reg, chosenSlot);
            physicalTag.put(chosenSlot, tag);
            usedSlots.add(chosenSlot);
            if (wide) {
                virtualToPhysical.put(reg + 1, chosenSlot + 1);
                physicalTag.put(chosenSlot + 1, tag);
                usedSlots.add(chosenSlot + 1);
            }
            active.add(new ActiveEntry(chosenSlot, cur.getEndPoint(), wide));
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
