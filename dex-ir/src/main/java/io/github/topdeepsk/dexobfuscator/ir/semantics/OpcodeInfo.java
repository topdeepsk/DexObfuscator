package io.github.topdeepsk.dexobfuscator.ir.semantics;

import com.android.tools.smali.dexlib2.Opcode;

/**
 * 单个 Dalvik Opcode 的统一语义描述模型，精确刻画目标寄存器写入、宽寄存器配对与副作用。
 */
public final class OpcodeInfo {

    private final Opcode opcode;
    private final InstructionCategory category;
    private final InstructionFormatInfo formatInfo;
    private final InstructionEffect effect;
    private final boolean setsRegisterA;
    private final boolean readsRegisterA;
    private final boolean registerAWide;
    private final boolean registerBWide;
    private final boolean registerCWide;
    private final boolean supported;

    public OpcodeInfo(
            Opcode opcode,
            InstructionCategory category,
            InstructionFormatInfo formatInfo,
            InstructionEffect effect,
            boolean setsRegisterA,
            boolean readsRegisterA,
            boolean registerAWide,
            boolean registerBWide,
            boolean registerCWide,
            boolean supported
    ) {
        this.opcode = opcode;
        this.category = category;
        this.formatInfo = formatInfo;
        this.effect = effect;
        this.setsRegisterA = setsRegisterA;
        this.readsRegisterA = readsRegisterA;
        this.registerAWide = registerAWide;
        this.registerBWide = registerBWide;
        this.registerCWide = registerCWide;
        this.supported = supported;
    }

    public Opcode getOpcode() {
        return opcode;
    }

    public InstructionCategory getCategory() {
        return category;
    }

    public InstructionFormatInfo getFormatInfo() {
        return formatInfo;
    }

    public InstructionEffect getEffect() {
        return effect;
    }

    public boolean setsRegisterA() {
        return setsRegisterA;
    }

    public boolean readsRegisterA() {
        return readsRegisterA;
    }

    public boolean isRegisterAWide() {
        return registerAWide;
    }

    public boolean isRegisterBWide() {
        return registerBWide;
    }

    public boolean isRegisterCWide() {
        return registerCWide;
    }

    public boolean isSupported() {
        return supported;
    }
}
