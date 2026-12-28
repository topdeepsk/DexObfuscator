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

        // 收集所有 invoke-*/range 涉及的连续寄存器区间：仅钉住 range 组，其余非 range 局部变量继续走线性扫描压缩
        List<int[]> rawRanges = new ArrayList<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.isRange() && instr.getRangeCount() > 0) {
                    int start = instr.getRangeStart();
                    int end = start + instr.getRangeCount() - 1;
                    // 扩展边界，避免把宽寄存器的高低槽拆开
                    boolean expanded = true;
                    while (expanded) {
                        expanded = false;
                        if (wideHighRegs.contains(start) && start > 0) {
                            start--;
                            expanded = true;
                        }
                        if (wideLowRegs.contains(end)) {
                            end++;
                            expanded = true;
                        }
                    }
                    rawRanges.add(new int[]{start, end});
                }
            }
        }

        List<int[]> mergedRanges = new ArrayList<>();
        int firstParamReg = method.getParameterRegisters().isEmpty()
                ? Integer.MAX_VALUE : method.getParameterRegisters().get(0);
        int tailPinStart = Integer.MAX_VALUE;
        if (!rawRanges.isEmpty()) {
            rawRanges.sort(Comparator.comparingInt(a -> a[0]));
            int[] curRange = new int[]{rawRanges.get(0)[0], rawRanges.get(0)[1]};
            for (int i = 1; i < rawRanges.size(); i++) {
                int[] next = rawRanges.get(i);
                if (next[0] <= curRange[1] + 1) {
                    curRange[1] = Math.max(curRange[1], next[1]);
                } else {
                    mergedRanges.add(curRange);
                    curRange = new int[]{next[0], next[1]};
                }
            }
            mergedRanges.add(curRange);
            // 区分三类 range 区间：
            // 1. 纯参数区间（全部在 paramSet 内）：参数末尾对齐天然保持连续，无需额外钉住；
            // 2. 跨局部与参数边界区间：将 [rg[0] .. firstParamReg-1] 钉住紧贴参数区之前，保持跨界连续性；
            // 3. 纯局部区间：钉住为帧头连续物理槽位，其余所有非 range 局部变量照常线性扫描压缩。
            List<int[]> localOnlyRanges = new ArrayList<>();
            for (int[] rg : mergedRanges) {
                boolean touchesParam = false;
                boolean touchesLocal = false;
                for (int r = rg[0]; r <= rg[1]; r++) {
                    if (paramSet.contains(r)) {
                        touchesParam = true;
                    } else {
                        touchesLocal = true;
                    }
                }
                if (touchesParam && touchesLocal) {
                    tailPinStart = Math.min(tailPinStart, rg[0]);
                } else if (touchesLocal) {
                    localOnlyRanges.add(rg);
                }
            }
            // 若 tailPinStart 有效，把落入 [tailPinStart .. firstParamReg-1] 的纯局部 range 合并进尾部钉住区
            mergedRanges.clear();
            for (int[] rg : localOnlyRanges) {
                if (rg[1] >= tailPinStart) {
                    tailPinStart = Math.min(tailPinStart, rg[0]);
                } else {
                    mergedRanges.add(rg);
                }
            }
            // 若存在紧邻 tailPinStart 的宽寄存器高槽，向下对齐避免拆开宽寄存器
            while (tailPinStart < firstParamReg && wideHighRegs.contains(tailPinStart) && tailPinStart > 0) {
                tailPinStart--;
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

        // 先为纯局部 range 连续组分配专属物理连续槽位，绝不被非 range 局部变量复用
        Map<Integer, Integer> virtualToPhysical = new LinkedHashMap<>();
        Set<Integer> rangePinnedRegs = new LinkedHashSet<>();
        int nextFreeSlot = 0;
        for (int[] rg : mergedRanges) {
            int base = nextFreeSlot;
            for (int r = rg[0]; r <= rg[1]; r++) {
                virtualToPhysical.put(r, base + (r - rg[0]));
                rangePinnedRegs.add(r);
            }
            nextFreeSlot += (rg[1] - rg[0] + 1);
        }
        int pinnedEndSlot = nextFreeSlot;

        // 标记尾部跨界钉住区 [tailPinStart .. firstParamReg-1]，留待线性扫描结束后紧贴参数区放置
        if (tailPinStart < firstParamReg) {
            for (int r = tailPinStart; r < firstParamReg; r++) {
                rangePinnedRegs.add(r);
            }
        }

        // 收集所有非参数、非宽寄存器高半槽、非 range 钉住槽的局部活跃区间
        List<LivenessAnalyzer.LiveInterval> localIntervals = new ArrayList<>();
        for (LivenessAnalyzer.LiveInterval interval : liveness.getLiveIntervals().values()) {
            int reg = interval.getRegister();
            if (paramSet.contains(reg) || wideHighRegs.contains(reg) || rangePinnedRegs.contains(reg)) {
                continue;
            }
            localIntervals.add(interval);
        }
        localIntervals.sort(Comparator.comparingInt(LivenessAnalyzer.LiveInterval::getStartPoint)
                .thenComparingInt(LivenessAnalyzer.LiveInterval::getRegister));

        // 经典 Linear Scan 扫描分配物理槽位（仅在 [pinnedEndSlot, nextFreeSlot) 内复用）
        List<ActiveEntry> active = new ArrayList<>();
        Map<Integer, String> physicalTag = new LinkedHashMap<>();
        Set<Integer> usedSlots = new LinkedHashSet<>();

        for (LivenessAnalyzer.LiveInterval cur : localIntervals) {
            int reg = cur.getRegister();
            boolean wide = cur.isWide() || wideLowRegs.contains(reg);
            // 不可达干扰块中的未定类型非宽临时寄存器默认按 PRIM 处理，允许正常复用释放槽位
            String tag = regKindTag.getOrDefault(reg, wide ? "WIDE" : "PRIM");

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
                for (int cand = pinnedEndSlot; cand < nextFreeSlot; cand++) {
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

        // 放置尾部跨界钉住区 [tailPinStart .. firstParamReg-1]，紧邻参数区之前保持跨界 range 连续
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
