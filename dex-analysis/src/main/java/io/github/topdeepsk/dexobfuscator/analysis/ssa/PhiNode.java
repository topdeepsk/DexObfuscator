package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * SSA Phi 节点模型：在基本块入口合并来自不同前驱基本块的同一原始寄存器版本。
 */
public final class PhiNode {

    private final int blockId;
    private final int originalRegister;
    private final boolean wide;
    private int resultSsaVar;
    private final Map<Integer, Integer> incomingByPredBlock;

    public PhiNode(int blockId, int originalRegister, boolean wide) {
        this.blockId = blockId;
        this.originalRegister = originalRegister;
        this.wide = wide;
        this.resultSsaVar = -1;
        this.incomingByPredBlock = new LinkedHashMap<>();
    }

    public int getBlockId() {
        return blockId;
    }

    public int getOriginalRegister() {
        return originalRegister;
    }

    public boolean isWide() {
        return wide;
    }

    public int getResultSsaVar() {
        return resultSsaVar;
    }

    public void setResultSsaVar(int resultSsaVar) {
        this.resultSsaVar = resultSsaVar;
    }

    public void putIncoming(int predBlockId, int ssaVar) {
        incomingByPredBlock.put(predBlockId, ssaVar);
    }

    public Map<Integer, Integer> getIncomingByPredBlock() {
        return Collections.unmodifiableMap(incomingByPredBlock);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("s").append(resultSsaVar).append(" (v").append(originalRegister).append(") = phi(");
        boolean first = true;
        for (Map.Entry<Integer, Integer> e : incomingByPredBlock.entrySet()) {
            if (!first) sb.append(", ");
            first = false;
            sb.append("BB").append(e.getKey()).append(":s").append(e.getValue());
        }
        sb.append(')');
        return sb.toString();
    }
}
