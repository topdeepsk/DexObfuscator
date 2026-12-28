package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import io.github.topdeepsk.dexobfuscator.analysis.dataflow.DefUseAnalysis;
import io.github.topdeepsk.dexobfuscator.analysis.dataflow.ReachingDefinitions;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 变量作用域分离器（Web Splitting）：
 * 将复用同一物理寄存器槽位但活跃网络（Def-Use 连通分量）互不相交、可能承载不同类型的局部变量
 * 拆分为独立的虚拟寄存器槽位，从根源消除控制流平坦化主分发器汇合点的 VerifyError 类型冲突。
 */
public final class WebSplitter {

    private WebSplitter() {
    }

    /**
     * 对指定方法执行安全的 Web Splitting（严禁改写参数寄存器与 invoke-range 参与的连续槽位）。
     *
     * @param method 方法 IR
     * @return 拆分出的新虚拟寄存器数量
     */
    public static int split(MethodIR method) {
        if (!method.hasImplementation()) {
            return 0;
        }
        // 收集不可拆分的受保护寄存器（参数寄存器、宽寄存器对、invoke-range 区间寄存器）
        Set<Integer> pinned = new LinkedHashSet<>(method.getParameterRegisters());
        for (int w : method.getWideRegisters()) {
            pinned.add(w);
            pinned.add(w + 1);
        }
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.isRange()) {
                    for (int r = instr.getRangeStart(); r < instr.getRangeStart() + instr.getRangeCount(); r++) {
                        pinned.add(r);
                    }
                }
                for (var acc : instr.getRegisterAccesses()) {
                    if (acc.isWide()) {
                        pinned.add(acc.getRegister());
                        pinned.add(acc.getRegister() + 1);
                    }
                }
            }
        }

        DefUseAnalysis defUse = DefUseAnalysis.build(method);
        Map<Integer, List<ReachingDefinitions.DefinitionSite>> defsByReg = new LinkedHashMap<>();
        for (ReachingDefinitions.DefinitionSite def : defUse.getReachingDefinitions().getDefinitions()) {
            if (def.blockId() >= 0 && !pinned.contains(def.register())) {
                defsByReg.computeIfAbsent(def.register(), k -> new ArrayList<>()).add(def);
            }
        }

        int splitCount = 0;
        for (Map.Entry<Integer, List<ReachingDefinitions.DefinitionSite>> entry : defsByReg.entrySet()) {
            int reg = entry.getKey();
            List<ReachingDefinitions.DefinitionSite> regDefs = entry.getValue();
            if (regDefs.size() <= 1) {
                continue;
            }

            // 建立 (blockId, instructionIndex) -> DefinitionSite 映射，确保同时读写同一寄存器的指令
            // （如 check-cast、2addr 指令）其读端与写端强绑定在同一 Web 中，绝不被拆成两个不同寄存器
            Map<Long, ReachingDefinitions.DefinitionSite> defAtSite = new LinkedHashMap<>();
            for (ReachingDefinitions.DefinitionSite d : regDefs) {
                defAtSite.put((((long) d.blockId()) << 32) | (d.instructionIndex() & 0xFFFFFFFFL), d);
            }

            // 在二部图（Def <-> Use）中求连通分量（Web）
            Set<ReachingDefinitions.DefinitionSite> visitedDefs = new LinkedHashSet<>();
            List<Web> webs = new ArrayList<>();

            for (ReachingDefinitions.DefinitionSite startDef : regDefs) {
                if (visitedDefs.contains(startDef)) {
                    continue;
                }
                Set<ReachingDefinitions.DefinitionSite> webDefs = new LinkedHashSet<>();
                Set<DefUseAnalysis.UseSite> webUses = new LinkedHashSet<>();
                Deque<ReachingDefinitions.DefinitionSite> queue = new ArrayDeque<>();
                queue.add(startDef);
                visitedDefs.add(startDef);
                webDefs.add(startDef);

                while (!queue.isEmpty()) {
                    ReachingDefinitions.DefinitionSite curDef = queue.poll();
                    // 若 curDef 所在指令同时也读取了 reg（如 check-cast / 2addr），将其自身 UseSite 及上游 Def 并入同一 Web
                    DefUseAnalysis.UseSite selfUse = new DefUseAnalysis.UseSite(
                            curDef.blockId(), curDef.instructionIndex(), reg
                    );
                    Set<ReachingDefinitions.DefinitionSite> selfUpstream = defUse.getDefinitionsForUse(selfUse);
                    if (!selfUpstream.isEmpty() && webUses.add(selfUse)) {
                        for (ReachingDefinitions.DefinitionSite upDef : selfUpstream) {
                            if (upDef.register() == reg && visitedDefs.add(upDef)) {
                                webDefs.add(upDef);
                                queue.add(upDef);
                            }
                        }
                    }

                    for (DefUseAnalysis.UseSite use : defUse.getUses(curDef)) {
                        if (webUses.add(use)) {
                            for (ReachingDefinitions.DefinitionSite otherDef : defUse.getDefinitionsForUse(use)) {
                                if (otherDef.register() == reg && visitedDefs.add(otherDef)) {
                                    webDefs.add(otherDef);
                                    queue.add(otherDef);
                                }
                            }
                            // 若 use 所在指令同时也定义了 reg（如 check-cast / 2addr），将该 Def 一并拉入同一 Web
                            long siteKey = (((long) use.blockId()) << 32) | (use.instructionIndex() & 0xFFFFFFFFL);
                            ReachingDefinitions.DefinitionSite sameInstrDef = defAtSite.get(siteKey);
                            if (sameInstrDef != null && visitedDefs.add(sameInstrDef)) {
                                webDefs.add(sameInstrDef);
                                queue.add(sameInstrDef);
                            }
                        }
                    }
                }
                webs.add(new Web(webDefs, webUses));
            }

            // 若存在 >= 2 个完全独立的 Web，为第 2 个起的每个 Web 分配独立虚拟寄存器并精准重写
            if (webs.size() > 1) {
                for (int w = 1; w < webs.size(); w++) {
                    Web web = webs.get(w);
                    // 若该 Web 包含参数入口定值（blockId < 0），保留原编号
                    boolean touchesParamDef = web.defs.stream().anyMatch(d -> d.blockId() < 0);
                    if (touchesParamDef) {
                        continue;
                    }
                    int newReg = method.allocateVirtualRegister(false);
                    rewriteWeb(method, reg, newReg, web);
                    splitCount++;
                }
            }
        }

        if (splitCount > 0) {
            method.invalidateCfg();
        }
        return splitCount;
    }

    private static void rewriteWeb(MethodIR method, int oldReg, int newReg, Web web) {
        // 先重写该 Web 内的全部 UseSite 读取操作数
        for (DefUseAnalysis.UseSite use : web.uses) {
            BasicBlock block = method.getBlockById(use.blockId());
            if (block == null || use.instructionIndex() >= block.getInstructions().size()) {
                continue;
            }
            InstructionIR instr = block.getInstructions().get(use.instructionIndex());
            boolean is2Addr = instr.getOpcodeInfo().readsRegisterA() && instr.getOpcodeInfo().setsRegisterA();
            List<Integer> regs = instr.getRegisters();
            for (int i = 0; i < regs.size(); i++) {
                if (i == 0 && !instr.getOpcodeInfo().readsRegisterA()) {
                    continue;
                }
                if (regs.get(i) == oldReg) {
                    // 对于 2addr 指令，仅当该指令的 Def 也属于当前 Web 时才一起改写 regA
                    if (i == 0 && is2Addr) {
                        boolean defInWeb = web.defs.stream().anyMatch(
                                d -> d.blockId() == use.blockId() && d.instructionIndex() == use.instructionIndex()
                        );
                        if (!defInWeb) {
                            continue;
                        }
                    }
                    regs.set(i, newReg);
                }
            }
        }
        // 再重写该 Web 内的全部 DefinitionSite 写入目标操作数
        for (ReachingDefinitions.DefinitionSite def : web.defs) {
            BasicBlock block = method.getBlockById(def.blockId());
            if (block == null || def.instructionIndex() >= block.getInstructions().size()) {
                continue;
            }
            InstructionIR instr = block.getInstructions().get(def.instructionIndex());
            if (instr.hasFusedMoveResult() && instr.getFusedMoveResult().getResultRegister() == oldReg) {
                instr.getFusedMoveResult().setResultRegister(newReg);
            } else if (instr.getOpcodeInfo().setsRegisterA() && !instr.getRegisters().isEmpty() && instr.getRegisters().get(0) == oldReg) {
                instr.getRegisters().set(0, newReg);
            }
        }
    }

    private record Web(Set<ReachingDefinitions.DefinitionSite> defs, Set<DefUseAnalysis.UseSite> uses) {
    }
}
