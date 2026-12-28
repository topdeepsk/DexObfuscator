package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 方法级 SSA（静态单赋值）表示视图，保存 Phi 节点、SSA 变量映射、指令读写 SSA 版本及文本导出能力。
 */
public final class SSAForm {

    private final MethodIR method;
    private final Map<Integer, List<PhiNode>> phisByBlock;
    private final Map<Integer, Integer> ssaVarToOriginalReg;
    private final Map<Integer, Integer> ssaVarDefBlock;
    private final Map<String, Integer> instructionDefSsaVar;
    private final Map<String, List<Integer>> instructionUseSsaVars;
    private final int totalSsaVars;

    public SSAForm(
            MethodIR method,
            Map<Integer, List<PhiNode>> phisByBlock,
            Map<Integer, Integer> ssaVarToOriginalReg,
            Map<Integer, Integer> ssaVarDefBlock,
            Map<String, Integer> instructionDefSsaVar,
            Map<String, List<Integer>> instructionUseSsaVars,
            int totalSsaVars
    ) {
        this.method = method;
        this.phisByBlock = Collections.unmodifiableMap(phisByBlock);
        this.ssaVarToOriginalReg = Collections.unmodifiableMap(ssaVarToOriginalReg);
        this.ssaVarDefBlock = Collections.unmodifiableMap(ssaVarDefBlock);
        this.instructionDefSsaVar = Collections.unmodifiableMap(instructionDefSsaVar);
        this.instructionUseSsaVars = Collections.unmodifiableMap(instructionUseSsaVars);
        this.totalSsaVars = totalSsaVars;
    }

    public static String instrKey(int blockId, int instrIdx) {
        return blockId + ":" + instrIdx;
    }

    public MethodIR getMethod() {
        return method;
    }

    public List<PhiNode> getPhis(int blockId) {
        return phisByBlock.getOrDefault(blockId, List.of());
    }

    public Map<Integer, List<PhiNode>> getPhisByBlock() {
        return phisByBlock;
    }

    public Map<Integer, Integer> getSsaVarToOriginalReg() {
        return ssaVarToOriginalReg;
    }

    public Map<Integer, Integer> getSsaVarDefBlock() {
        return ssaVarDefBlock;
    }

    public Integer getInstructionDefSsaVar(int blockId, int instrIdx) {
        return instructionDefSsaVar.get(instrKey(blockId, instrIdx));
    }

    public List<Integer> getInstructionUseSsaVars(int blockId, int instrIdx) {
        return instructionUseSsaVars.getOrDefault(instrKey(blockId, instrIdx), List.of());
    }

    public int getTotalSsaVars() {
        return totalSsaVars;
    }

    public int getTotalPhiCount() {
        int total = 0;
        for (List<PhiNode> list : phisByBlock.values()) {
            total += list.size();
        }
        return total;
    }

    /**
     * 导出人类可读的 SSA 视图文本（供 dump-ssa 命令使用）。
     */
    public String dumpText() {
        StringBuilder sb = new StringBuilder();
        sb.append("SSA 视图: ").append(method.getSignature())
                .append(" [SSA 变量数=").append(totalSsaVars)
                .append(", Phi 节点数=").append(getTotalPhiCount()).append("]\n");
        for (BasicBlock block : method.getBasicBlocks()) {
            sb.append("  BB").append(block.getId()).append(":\n");
            for (PhiNode phi : getPhis(block.getId())) {
                sb.append("    ").append(phi).append('\n');
            }
            for (int i = 0; i < block.getInstructions().size(); i++) {
                InstructionIR instr = block.getInstructions().get(i);
                sb.append("    ").append(instr.toReadableString());
                Integer def = getInstructionDefSsaVar(block.getId(), i);
                List<Integer> uses = getInstructionUseSsaVars(block.getId(), i);
                if (def != null || !uses.isEmpty()) {
                    sb.append("  // ");
                    if (def != null) sb.append("DEF=s").append(def).append(' ');
                    if (!uses.isEmpty()) sb.append("USE=").append(uses.stream().map(u -> "s" + u).toList());
                }
                sb.append('\n');
            }
        }
        return sb.toString();
    }
}
