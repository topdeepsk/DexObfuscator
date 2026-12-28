package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.Opcode;

import java.util.HashMap;
import java.util.Map;

/**
 * 分支跳转长度估算与条件反转跳板辅助工具（用于处理超界 goto 与超 ±32767 code units 的长条件分支）。
 */
public final class BranchLayout {

    private static final Map<Opcode, Opcode> INVERTED_CONDITIONS = new HashMap<>();

    static {
        INVERTED_CONDITIONS.put(Opcode.IF_EQ, Opcode.IF_NE);
        INVERTED_CONDITIONS.put(Opcode.IF_NE, Opcode.IF_EQ);
        INVERTED_CONDITIONS.put(Opcode.IF_LT, Opcode.IF_GE);
        INVERTED_CONDITIONS.put(Opcode.IF_GE, Opcode.IF_LT);
        INVERTED_CONDITIONS.put(Opcode.IF_GT, Opcode.IF_LE);
        INVERTED_CONDITIONS.put(Opcode.IF_LE, Opcode.IF_GT);

        INVERTED_CONDITIONS.put(Opcode.IF_EQZ, Opcode.IF_NEZ);
        INVERTED_CONDITIONS.put(Opcode.IF_NEZ, Opcode.IF_EQZ);
        INVERTED_CONDITIONS.put(Opcode.IF_LTZ, Opcode.IF_GEZ);
        INVERTED_CONDITIONS.put(Opcode.IF_GEZ, Opcode.IF_LTZ);
        INVERTED_CONDITIONS.put(Opcode.IF_GTZ, Opcode.IF_LEZ);
        INVERTED_CONDITIONS.put(Opcode.IF_LEZ, Opcode.IF_GTZ);
    }

    private BranchLayout() {
    }

    /**
     * 获取条件分支指令的精确逻辑反转指令（如 if-eq <-> if-ne）。
     *
     * @param ifOpcode 原始条件分支 Opcode
     * @return 反转后的 Opcode
     */
    public static Opcode invertCondition(Opcode ifOpcode) {
        Opcode inv = INVERTED_CONDITIONS.get(ifOpcode);
        if (inv == null) {
            throw new IllegalArgumentException("无法反转非条件分支指令：" + ifOpcode);
        }
        return inv;
    }

    /**
     * 根据估算的跳转距离选择安全的 goto 编码格式（goto / goto/16 / goto/32）。
     *
     * @param estimatedCodeUnitDistance 估算的跳转偏移绝对值
     * @return 合法的 goto Opcode
     */
    public static Opcode selectGotoOpcode(int estimatedCodeUnitDistance) {
        if (estimatedCodeUnitDistance <= 100) {
            return Opcode.GOTO;
        }
        if (estimatedCodeUnitDistance <= 28000) {
            return Opcode.GOTO_16;
        }
        return Opcode.GOTO_32;
    }

    /**
     * 判断条件分支是否超过 16-bit 有符号偏移安全阈值，需要通过条件反转 + goto/32 跳板合法化。
     */
    public static boolean needsLongBranchTrampoline(int estimatedCodeUnitDistance) {
        return estimatedCodeUnitDistance > 28000;
    }
}
