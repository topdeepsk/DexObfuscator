package io.github.topdeepsk.dexobfuscator.transform.primitives;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.List;

/**
 * 混合布尔算术（Mixed Boolean-Arithmetic, MBA）混淆引擎：
 * 在模 2^32（int）与模 2^64（long）整数环下提供多变体线性与多项式 MBA 恒等式展开，
 * 支持可控递归深度；所有恒等式均对 32/64 位有符号溢出边界值严格等价。
 */
public final class MbaEngine {

    /** 支持 MBA 展开的二元运算类型 */
    public enum BinaryOp {
        ADD,
        SUB,
        XOR,
        AND,
        OR
    }

    private MbaEngine() {
    }

    /**
     * 32 位纯 Java 恒等式求值（供等价性单元测试对所有边界值校验）。
     */
    public static int evalInt32Variant(BinaryOp op, int variant, int x, int y) {
        return switch (op) {
            case ADD -> switch (Math.floorMod(variant, 4)) {
                case 0 -> (x ^ y) + ((x & y) << 1);
                case 1 -> (x | y) + (x & y);
                case 2 -> ((x | y) << 1) - (x ^ y);
                default -> ((x ^ y) + ((x & y) << 1)) + ((x | ~x) + 1);
            };
            case SUB -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x ^ y) - (((~x) & y) << 1);
                case 1 -> (x & ~y) - (~x & y);
                default -> x + (~y) + 1;
            };
            case XOR -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x | y) - (x & y);
                case 1 -> (x + y) - ((x & y) << 1);
                default -> (x & ~y) | (~x & y);
            };
            case AND -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x + y) - (x | y);
                case 1 -> ~(~x | ~y);
                default -> (~x | y) - (~x);
            };
            case OR -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x ^ y) + (x & y);
                case 1 -> (x + y) - (x & y);
                default -> ~(~x & ~y);
            };
        };
    }

    /**
     * 64 位纯 Java 恒等式求值（供等价性单元测试对所有边界值校验）。
     */
    public static long evalLong64Variant(BinaryOp op, int variant, long x, long y) {
        return switch (op) {
            case ADD -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x ^ y) + ((x & y) + (x & y));
                case 1 -> (x | y) + (x & y);
                default -> ((x | y) + (x | y)) - (x ^ y);
            };
            case SUB -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x ^ y) - (((~x) & y) + ((~x) & y));
                case 1 -> (x & ~y) - (~x & y);
                default -> x + (~y) + 1L;
            };
            case XOR -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x | y) - (x & y);
                case 1 -> (x + y) - ((x & y) + (x & y));
                default -> (x & ~y) | (~x & y);
            };
            case AND -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x + y) - (x | y);
                case 1 -> ~(~x | ~y);
                default -> (~x | y) - (~x);
            };
            case OR -> switch (Math.floorMod(variant, 3)) {
                case 0 -> (x ^ y) + (x & y);
                case 1 -> (x + y) - (x & y);
                default -> ~(~x & ~y);
            };
        };
    }

    /**
     * 为 32 位整型二元运算生成等价 MBA Dalvik IR 指令序列（支持递归深度 depth >= 1）。
     * 注意：输入寄存器 srcX/srcY 与输出寄存器 dstReg 可以相同，内部使用独立虚拟临时寄存器防止别名踩踏。
     */
    public static List<InstructionIR> expandInt32(
            MethodIR method,
            BinaryOp op,
            int dstReg,
            int srcX,
            int srcY,
            int depth,
            DeterministicRandom rng
    ) {
        int clampedDepth = Math.max(1, Math.min(depth, 3));
        List<InstructionIR> base = emitInt32Once(method, op, dstReg, srcX, srcY, rng);
        if (clampedDepth <= 1) {
            return base;
        }
        // 递归展开内部 1~2 条二元算术/位运算指令，控制膨胀规模
        List<InstructionIR> current = base;
        for (int d = 2; d <= clampedDepth; d++) {
            List<InstructionIR> next = new ArrayList<>(current.size() * 2);
            int expandedInLayer = 0;
            for (InstructionIR instr : current) {
                BinaryOp innerOp = mapInt32Opcode(instr.getOpcode());
                if (innerOp != null && instr.getRegisters().size() == 3 && expandedInLayer < 2 && rng.chance(0.5)) {
                    next.addAll(emitInt32Once(
                            method,
                            innerOp,
                            instr.getRegisters().get(0),
                            instr.getRegisters().get(1),
                            instr.getRegisters().get(2),
                            rng
                    ));
                    expandedInLayer++;
                } else {
                    next.add(instr);
                }
            }
            current = next;
        }
        return current;
    }

    /**
     * 为 64 位长整型二元运算生成等价 MBA Dalvik IR 指令序列。
     */
    public static List<InstructionIR> expandLong64(
            MethodIR method,
            BinaryOp op,
            int dstReg,
            int srcX,
            int srcY,
            int depth,
            DeterministicRandom rng
    ) {
        int clampedDepth = Math.max(1, Math.min(depth, 2));
        List<InstructionIR> base = emitLong64Once(method, op, dstReg, srcX, srcY, rng);
        if (clampedDepth <= 1) {
            return base;
        }
        List<InstructionIR> next = new ArrayList<>(base.size() * 2);
        int expanded = 0;
        for (InstructionIR instr : base) {
            BinaryOp innerOp = mapLong64Opcode(instr.getOpcode());
            if (innerOp != null && instr.getRegisters().size() == 3 && expanded < 1) {
                next.addAll(emitLong64Once(
                        method,
                        innerOp,
                        instr.getRegisters().get(0),
                        instr.getRegisters().get(1),
                        instr.getRegisters().get(2),
                        rng
                ));
                expanded++;
            } else {
                next.add(instr);
            }
        }
        return next;
    }

    private static List<InstructionIR> emitInt32Once(
            MethodIR method,
            BinaryOp op,
            int dst,
            int x,
            int y,
            DeterministicRandom rng
    ) {
        List<InstructionIR> out = new ArrayList<>();
        int t1 = method.allocateVirtualRegister(false);
        int t2 = method.allocateVirtualRegister(false);
        switch (op) {
            case ADD -> {
                int v = rng.nextInt(4);
                if (v == 0) {
                    // (x ^ y) + ((x & y) + (x & y))
                    out.add(InstructionIR.simple(Opcode.XOR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, dst, t1, t2));
                } else if (v == 1) {
                    // (x | y) + (x & y)
                    out.add(InstructionIR.simple(Opcode.OR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, dst, t1, t2));
                } else if (v == 2) {
                    // ((x | y) + (x | y)) - (x ^ y)
                    out.add(InstructionIR.simple(Opcode.OR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t1, t1, t1));
                    out.add(InstructionIR.simple(Opcode.XOR_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else {
                    // 多项式零项叠加：((x ^ y) + 2*(x & y)) + ((x | ~x) + 1)
                    int t3 = method.allocateVirtualRegister(false);
                    out.add(InstructionIR.simple(Opcode.XOR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t1, t1, t2));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t3, x));
                    out.add(InstructionIR.simple(Opcode.OR_INT, t3, x, t3));
                    out.add(InstructionIR.constInt(t2, 1));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t3, t3, t2));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, dst, t1, t3));
                }
            }
            case SUB -> {
                int v = rng.nextInt(3);
                if (v == 0) {
                    // (x ^ y) - 2 * (~x & y)
                    out.add(InstructionIR.simple(Opcode.XOR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t2, x));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, t2, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else if (v == 1) {
                    // (x & ~y) - (~x & y)
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t1, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t1, x, t1));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t2, x));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, t2, y));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else {
                    // x + (~y) + 1
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t1, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t1, x, t1));
                    out.add(InstructionIR.constInt(t2, 1));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, dst, t1, t2));
                }
            }
            case XOR -> {
                int v = rng.nextInt(3);
                if (v == 0) {
                    // (x | y) - (x & y)
                    out.add(InstructionIR.simple(Opcode.OR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else if (v == 1) {
                    // (x + y) - 2 * (x & y)
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else {
                    // (x & ~y) | (~x & y)
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t1, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t1, x, t1));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t2, x));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, t2, y));
                    out.add(InstructionIR.simple(Opcode.OR_INT, dst, t1, t2));
                }
            }
            case AND -> {
                int v = rng.nextInt(3);
                if (v == 0) {
                    // (x + y) - (x | y)
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.OR_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else if (v == 1) {
                    // ~(~x | ~y)
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t1, x));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t2, y));
                    out.add(InstructionIR.simple(Opcode.OR_INT, t1, t1, t2));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, dst, t1));
                } else {
                    // (~x | y) - (~x)
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t1, x));
                    out.add(InstructionIR.simple(Opcode.OR_INT, t2, t1, y));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t2, t1));
                }
            }
            case OR -> {
                int v = rng.nextInt(3);
                if (v == 0) {
                    // (x ^ y) + (x & y)
                    out.add(InstructionIR.simple(Opcode.XOR_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_INT, dst, t1, t2));
                } else if (v == 1) {
                    // (x + y) - (x & y)
                    out.add(InstructionIR.simple(Opcode.ADD_INT, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_INT, dst, t1, t2));
                } else {
                    // ~(~x & ~y)
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t1, x));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, t2, y));
                    out.add(InstructionIR.simple(Opcode.AND_INT, t1, t1, t2));
                    out.add(InstructionIR.simple(Opcode.NOT_INT, dst, t1));
                }
            }
        }
        return out;
    }

    private static List<InstructionIR> emitLong64Once(
            MethodIR method,
            BinaryOp op,
            int dst,
            int x,
            int y,
            DeterministicRandom rng
    ) {
        List<InstructionIR> out = new ArrayList<>();
        int t1 = method.allocateVirtualRegister(true);
        int t2 = method.allocateVirtualRegister(true);
        switch (op) {
            case ADD -> {
                int v = rng.nextInt(3);
                if (v == 0) {
                    out.add(InstructionIR.simple(Opcode.XOR_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, dst, t1, t2));
                } else if (v == 1) {
                    out.add(InstructionIR.simple(Opcode.OR_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, dst, t1, t2));
                } else {
                    out.add(InstructionIR.simple(Opcode.OR_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t1, t1, t1));
                    out.add(InstructionIR.simple(Opcode.XOR_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_LONG, dst, t1, t2));
                }
            }
            case SUB -> {
                int v = rng.nextInt(3);
                if (v == 0) {
                    out.add(InstructionIR.simple(Opcode.XOR_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t2, x));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, t2, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.SUB_LONG, dst, t1, t2));
                } else if (v == 1) {
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t1, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t1, x, t1));
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t2, x));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, t2, y));
                    out.add(InstructionIR.simple(Opcode.SUB_LONG, dst, t1, t2));
                } else {
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t1, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t1, x, t1));
                    out.add(InstructionIR.constWide(t2, 1L));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, dst, t1, t2));
                }
            }
            case XOR -> {
                int v = rng.nextInt(2);
                if (v == 0) {
                    out.add(InstructionIR.simple(Opcode.OR_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_LONG, dst, t1, t2));
                } else {
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t2, t2, t2));
                    out.add(InstructionIR.simple(Opcode.SUB_LONG, dst, t1, t2));
                }
            }
            case AND -> {
                int v = rng.nextInt(2);
                if (v == 0) {
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.OR_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.SUB_LONG, dst, t1, t2));
                } else {
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t1, x));
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t2, y));
                    out.add(InstructionIR.simple(Opcode.OR_LONG, t1, t1, t2));
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, dst, t1));
                }
            }
            case OR -> {
                int v = rng.nextInt(2);
                if (v == 0) {
                    out.add(InstructionIR.simple(Opcode.XOR_LONG, t1, x, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t2, x, y));
                    out.add(InstructionIR.simple(Opcode.ADD_LONG, dst, t1, t2));
                } else {
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t1, x));
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, t2, y));
                    out.add(InstructionIR.simple(Opcode.AND_LONG, t1, t1, t2));
                    out.add(InstructionIR.simple(Opcode.NOT_LONG, dst, t1));
                }
            }
        }
        return out;
    }

    public static BinaryOp mapInt32Opcode(Opcode op) {
        return switch (op) {
            case ADD_INT, ADD_INT_2ADDR -> BinaryOp.ADD;
            case SUB_INT, SUB_INT_2ADDR -> BinaryOp.SUB;
            case XOR_INT, XOR_INT_2ADDR -> BinaryOp.XOR;
            case AND_INT, AND_INT_2ADDR -> BinaryOp.AND;
            case OR_INT, OR_INT_2ADDR -> BinaryOp.OR;
            default -> null;
        };
    }

    public static BinaryOp mapLong64Opcode(Opcode op) {
        return switch (op) {
            case ADD_LONG, ADD_LONG_2ADDR -> BinaryOp.ADD;
            case SUB_LONG, SUB_LONG_2ADDR -> BinaryOp.SUB;
            case XOR_LONG, XOR_LONG_2ADDR -> BinaryOp.XOR;
            case AND_LONG, AND_LONG_2ADDR -> BinaryOp.AND;
            case OR_LONG, OR_LONG_2ADDR -> BinaryOp.OR;
            default -> null;
        };
    }
}
