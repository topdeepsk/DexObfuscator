package io.github.topdeepsk.dexobfuscator.analysis.ssa;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 并行复制顺序化求解器（Parallel Copy Resolver），正确破解循环依赖（如 a <- b, b <- a）与写后读覆盖问题。
 */
public final class ParallelCopyResolver {

    /** 单条顺序复制操作：dst <- src */
    public record CopyOp(int dst, int src, boolean wide) {
    }

    private ParallelCopyResolver() {
    }

    /**
     * 将一组同时语义生效的并行复制集合（dst -> src）顺序化为等价串行 move 序列，必要时使用 scratchReg 破环。
     *
     * @param parallelCopies 目标寄存器到源寄存器的映射
     * @param wideFlags      各目标寄存器是否为宽寄存器
     * @param scratchReg     用于打破循环赋值的临时中转寄存器
     * @return 等价串行复制序列
     */
    public static List<CopyOp> sequentialize(
            Map<Integer, Integer> parallelCopies,
            Map<Integer, Boolean> wideFlags,
            int scratchReg
    ) {
        Map<Integer, Integer> pending = new LinkedHashMap<>();
        for (Map.Entry<Integer, Integer> e : parallelCopies.entrySet()) {
            if (!e.getKey().equals(e.getValue())) {
                pending.put(e.getKey(), e.getValue());
            }
        }

        List<CopyOp> result = new ArrayList<>();
        while (!pending.isEmpty()) {
            // 优先查找目标不再作为任何未完成复制的源寄存器的自由节点
            Integer readyDst = null;
            for (Integer dst : pending.keySet()) {
                if (!pending.containsValue(dst)) {
                    readyDst = dst;
                    break;
                }
            }
            if (readyDst != null) {
                int src = pending.remove(readyDst);
                result.add(new CopyOp(readyDst, src, wideFlags.getOrDefault(readyDst, false)));
            } else {
                // 剩余全部处于置换环中：借助 scratchReg 打破环
                Map.Entry<Integer, Integer> cycleEntry = pending.entrySet().iterator().next();
                int cycleDst = cycleEntry.getKey();
                int cycleSrc = cycleEntry.getValue();
                boolean wide = wideFlags.getOrDefault(cycleDst, false);

                result.add(new CopyOp(scratchReg, cycleSrc, wide));
                for (Map.Entry<Integer, Integer> e : pending.entrySet()) {
                    if (e.getValue() == cycleSrc) {
                        e.setValue(scratchReg);
                    }
                }
            }
        }
        return result;
    }
}
