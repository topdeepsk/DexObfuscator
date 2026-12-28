package io.github.topdeepsk.dexobfuscator.analysis.dataflow;

import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;

import java.util.BitSet;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Def-Use 链分析：建立每个定值点到其所有消费使用点（UseSite）的精确映射，供仿射数据流编码与 WebSplitter 使用。
 */
public final class DefUseAnalysis {

    /** 寄存器使用位置 */
    public record UseSite(int blockId, int instructionIndex, int register) {
    }

    private final ReachingDefinitions reachingDefinitions;
    private final Map<ReachingDefinitions.DefinitionSite, Set<UseSite>> defToUses;
    private final Map<UseSite, Set<ReachingDefinitions.DefinitionSite>> useToDefs;

    private DefUseAnalysis(
            ReachingDefinitions reachingDefinitions,
            Map<ReachingDefinitions.DefinitionSite, Set<UseSite>> defToUses,
            Map<UseSite, Set<ReachingDefinitions.DefinitionSite>> useToDefs
    ) {
        this.reachingDefinitions = reachingDefinitions;
        this.defToUses = Collections.unmodifiableMap(defToUses);
        this.useToDefs = Collections.unmodifiableMap(useToDefs);
    }

    public static DefUseAnalysis build(MethodIR method) {
        ReachingDefinitions rd = ReachingDefinitions.analyze(method);
        List<ReachingDefinitions.DefinitionSite> allDefs = rd.getDefinitions();

        Map<Integer, BitSet> defsByReg = new LinkedHashMap<>();
        Map<String, ReachingDefinitions.DefinitionSite> siteByLoc = new LinkedHashMap<>();
        Map<ReachingDefinitions.DefinitionSite, Set<UseSite>> defToUses = new LinkedHashMap<>();
        for (ReachingDefinitions.DefinitionSite d : allDefs) {
            defsByReg.computeIfAbsent(d.register(), k -> new BitSet()).set(d.defId());
            if (d.blockId() >= 0) {
                siteByLoc.put(d.blockId() + ":" + d.instructionIndex(), d);
            }
            defToUses.put(d, new LinkedHashSet<>());
        }

        Map<UseSite, Set<ReachingDefinitions.DefinitionSite>> useToDefs = new LinkedHashMap<>();

        for (BasicBlock block : method.getBasicBlocks()) {
            BitSet reaching = rd.getBlockIn(block.getId());
            for (int i = 0; i < block.getInstructions().size(); i++) {
                InstructionIR instr = block.getInstructions().get(i);
                for (RegisterAccess acc : instr.getRegisterAccesses()) {
                    if (acc.isRead()) {
                        UseSite use = new UseSite(block.getId(), i, acc.getRegister());
                        Set<ReachingDefinitions.DefinitionSite> matchingDefs = useToDefs.computeIfAbsent(use, k -> new LinkedHashSet<>());
                        BitSet regDefs = defsByReg.get(acc.getRegister());
                        if (regDefs != null) {
                            BitSet active = (BitSet) reaching.clone();
                            active.and(regDefs);
                            for (int defId = active.nextSetBit(0); defId >= 0; defId = active.nextSetBit(defId + 1)) {
                                ReachingDefinitions.DefinitionSite d = allDefs.get(defId);
                                matchingDefs.add(d);
                                defToUses.get(d).add(use);
                            }
                        }
                    }
                }
                ReachingDefinitions.DefinitionSite killedBy = siteByLoc.get(block.getId() + ":" + i);
                if (killedBy != null) {
                    BitSet sameReg = defsByReg.get(killedBy.register());
                    if (sameReg != null) {
                        reaching.andNot(sameReg);
                    }
                    reaching.set(killedBy.defId());
                }
            }
        }
        return new DefUseAnalysis(rd, defToUses, useToDefs);
    }

    public ReachingDefinitions getReachingDefinitions() {
        return reachingDefinitions;
    }

    public Set<UseSite> getUses(ReachingDefinitions.DefinitionSite def) {
        return defToUses.getOrDefault(def, Set.of());
    }

    public Set<ReachingDefinitions.DefinitionSite> getDefinitionsForUse(UseSite use) {
        return useToDefs.getOrDefault(use, Set.of());
    }

    public Map<ReachingDefinitions.DefinitionSite, Set<UseSite>> getDefToUses() {
        return defToUses;
    }

    public Map<UseSite, Set<ReachingDefinitions.DefinitionSite>> getUseToDefs() {
        return useToDefs;
    }
}
