package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntFunction;

/**
 * 异常表发射器：将基于基本块集合的 TryRegion 规范化合并为连续物理区间，
 * 并严格按原优先级顺序（特定异常在前、catch-all 在后）写入 MethodImplementationBuilder。
 */
public final class TryCatchEmitter {

    private TryCatchEmitter() {
    }

    public static void emit(
            MethodIR method,
            MethodImplementationBuilder builder,
            IntFunction<Label> blockStartLabel,
            IntFunction<Label> blockEndLabel
    ) {
        if (method.getTryRegions().isEmpty() || method.getBasicBlocks().isEmpty()) {
            return;
        }
        List<BasicBlock> blocks = method.getBasicBlocks();

        for (TryRegion tr : method.getTryRegions()) {
            // 将受保护基本块按物理排列顺序合并为极小连续区间列表
            List<int[]> contiguousSpans = new ArrayList<>();
            int spanStart = -1;
            int spanEnd = -1;
            for (int i = 0; i < blocks.size(); i++) {
                BasicBlock b = blocks.get(i);
                if (tr.protectsBlock(b.getId()) && !b.isEmpty()) {
                    if (spanStart < 0) {
                        spanStart = i;
                    }
                    spanEnd = i;
                } else if (spanStart >= 0) {
                    contiguousSpans.add(new int[]{spanStart, spanEnd});
                    spanStart = -1;
                    spanEnd = -1;
                }
            }
            if (spanStart >= 0) {
                contiguousSpans.add(new int[]{spanStart, spanEnd});
            }

            // 按顺序注册每个连续区间的具体 catch 与 catch-all
            for (int[] span : contiguousSpans) {
                Label start = blockStartLabel.apply(blocks.get(span[0]).getId());
                Label end = blockEndLabel.apply(blocks.get(span[1]).getId());
                for (CatchHandler ch : tr.getHandlers()) {
                    Label handlerLabel = blockStartLabel.apply(ch.getHandlerBlockId());
                    if (ch.isCatchAll()) {
                        builder.addCatch(start, end, handlerLabel);
                    } else {
                        builder.addCatch(ch.getExceptionType(), start, end, handlerLabel);
                    }
                }
            }
        }
    }
}
