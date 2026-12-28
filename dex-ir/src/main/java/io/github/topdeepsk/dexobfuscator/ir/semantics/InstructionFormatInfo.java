package io.github.topdeepsk.dexobfuscator.ir.semantics;

import com.android.tools.smali.dexlib2.Format;

/**
 * Dalvik 指令编码格式元信息，记录寄存器位宽上限与指令字长，供后端合法化与验证器使用。
 */
public final class InstructionFormatInfo {

    private final Format format;
    private final int codeUnits;
    private final int maxRegisterBitsA;
    private final int maxRegisterBitsB;
    private final int maxRegisterBitsC;
    private final boolean rangeFormat;
    private final int branchOffsetBits;

    public InstructionFormatInfo(
            Format format,
            int codeUnits,
            int maxRegisterBitsA,
            int maxRegisterBitsB,
            int maxRegisterBitsC,
            boolean rangeFormat,
            int branchOffsetBits
    ) {
        this.format = format;
        this.codeUnits = codeUnits;
        this.maxRegisterBitsA = maxRegisterBitsA;
        this.maxRegisterBitsB = maxRegisterBitsB;
        this.maxRegisterBitsC = maxRegisterBitsC;
        this.rangeFormat = rangeFormat;
        this.branchOffsetBits = branchOffsetBits;
    }

    public Format getFormat() {
        return format;
    }

    public int getCodeUnits() {
        return codeUnits;
    }

    public int getMaxRegisterBitsA() {
        return maxRegisterBitsA;
    }

    public int getMaxRegisterBitsB() {
        return maxRegisterBitsB;
    }

    public int getMaxRegisterBitsC() {
        return maxRegisterBitsC;
    }

    public boolean isRangeFormat() {
        return rangeFormat;
    }

    public int getBranchOffsetBits() {
        return branchOffsetBits;
    }

    public int maxRegisterValueA() {
        return maxValueForBits(maxRegisterBitsA);
    }

    public int maxRegisterValueB() {
        return maxValueForBits(maxRegisterBitsB);
    }

    public int maxRegisterValueC() {
        return maxValueForBits(maxRegisterBitsC);
    }

    private static int maxValueForBits(int bits) {
        if (bits <= 0) {
            return -1;
        }
        return (1 << bits) - 1;
    }

    /**
     * 根据 dexlib2 Format 推导编码格式约束。
     *
     * @param format dexlib2 Format 枚举
     * @return 格式元信息
     */
    public static InstructionFormatInfo fromFormat(Format format) {
        if (format == null) {
            return new InstructionFormatInfo(null, 1, 0, 0, 0, false, 0);
        }
        int units = format.size > 0 ? format.size / 2 : 1;
        return switch (format) {
            case Format10x -> new InstructionFormatInfo(format, units, 0, 0, 0, false, 0);
            case Format10t -> new InstructionFormatInfo(format, units, 0, 0, 0, false, 8);
            case Format11n -> new InstructionFormatInfo(format, units, 4, 0, 0, false, 0);
            case Format11x -> new InstructionFormatInfo(format, units, 8, 0, 0, false, 0);
            case Format12x -> new InstructionFormatInfo(format, units, 4, 4, 0, false, 0);
            case Format20t -> new InstructionFormatInfo(format, units, 0, 0, 0, false, 16);
            case Format21c, Format21ih, Format21lh, Format21s -> new InstructionFormatInfo(format, units, 8, 0, 0, false, 0);
            case Format21t -> new InstructionFormatInfo(format, units, 8, 0, 0, false, 16);
            case Format22b, Format22x -> new InstructionFormatInfo(format, units, 8, 8, 0, false, 0);
            case Format22c, Format22s -> new InstructionFormatInfo(format, units, 4, 4, 0, false, 0);
            case Format22t -> new InstructionFormatInfo(format, units, 4, 4, 0, false, 16);
            case Format23x -> new InstructionFormatInfo(format, units, 8, 8, 8, false, 0);
            case Format30t -> new InstructionFormatInfo(format, units, 0, 0, 0, false, 32);
            case Format31c, Format31i -> new InstructionFormatInfo(format, units, 8, 0, 0, false, 0);
            case Format31t -> new InstructionFormatInfo(format, units, 8, 0, 0, false, 32);
            case Format32x -> new InstructionFormatInfo(format, units, 16, 16, 0, false, 0);
            case Format35c -> new InstructionFormatInfo(format, units, 4, 4, 4, false, 0);
            case Format3rc -> new InstructionFormatInfo(format, units, 16, 0, 0, true, 0);
            case Format45cc -> new InstructionFormatInfo(format, units, 4, 4, 4, false, 0);
            case Format4rcc -> new InstructionFormatInfo(format, units, 16, 0, 0, true, 0);
            case Format51l -> new InstructionFormatInfo(format, units, 8, 0, 0, false, 0);
            default -> new InstructionFormatInfo(format, units, 8, 8, 8, false, 0);
        };
    }
}
