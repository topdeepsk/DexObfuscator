package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import io.github.topdeepsk.dexobfuscator.ir.model.DebugPosition;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.HashMap;
import java.util.Map;

/**
 * 调试信息发射器：当配置开启 preserveDebugInfo 时，在对应指令前重新挂接行号映射。
 */
public final class DebugInfoEmitter {

    private final Map<String, Integer> lineByBlockAndInstr;

    private DebugInfoEmitter(Map<String, Integer> lineByBlockAndInstr) {
        this.lineByBlockAndInstr = lineByBlockAndInstr;
    }

    public static DebugInfoEmitter prepare(MethodIR method, boolean preserveDebugInfo) {
        Map<String, Integer> map = new HashMap<>();
        if (preserveDebugInfo) {
            for (DebugPosition dp : method.getDebugPositions()) {
                map.putIfAbsent(dp.getBlockId() + ":" + dp.getInstructionIndex(), dp.getLineNumber());
            }
        }
        return new DebugInfoEmitter(map);
    }

    public void emitBeforeInstruction(MethodImplementationBuilder builder, int blockId, int instrIndex) {
        Integer line = lineByBlockAndInstr.get(blockId + ":" + instrIndex);
        if (line != null && line > 0) {
            builder.addLineNumber(line);
        }
    }
}
