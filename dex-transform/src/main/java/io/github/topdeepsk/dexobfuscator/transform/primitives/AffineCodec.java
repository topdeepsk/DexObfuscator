package io.github.topdeepsk.dexobfuscator.transform.primitives;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

/**
 * 模 2^32 与模 2^64 仿射编解码原语库：
 * 基于扩展欧几里得算法计算任意奇数在环 Z_{2^32} 与 Z_{2^64} 下的乘法逆元，
 * 支持可逆线性变换 x' = a * x + b 与逆变换 x = a^{-1} * (x' - b)。
 */
public final class AffineCodec {

    private static final BigInteger MOD_32 = BigInteger.ONE.shiftLeft(32);
    private static final BigInteger MOD_64 = BigInteger.ONE.shiftLeft(64);

    private AffineCodec() {
    }

    /**
     * 使用扩展欧几里得算法计算 32 位奇数 a 在模 2^32 下的乘法逆元。
     *
     * @param a 32 位奇数（必须满足 (a & 1) == 1）
     * @return 逆元 inv，满足 (a * inv) == 1（模 2^32）
     */
    public static int modInverse32(int a) {
        if ((a & 1) == 0) {
            throw new IllegalArgumentException("模 2^32 乘法逆元要求乘数必须为奇数，当前值：" + a);
        }
        BigInteger unsignedA = BigInteger.valueOf(Integer.toUnsignedLong(a));
        BigInteger inv = extendedGcdInverse(unsignedA, MOD_32);
        return inv.intValue();
    }

    /**
     * 使用扩展欧几里得算法计算 64 位奇数 a 在模 2^64 下的乘法逆元。
     *
     * @param a 64 位奇数（必须满足 (a & 1L) == 1L）
     * @return 逆元 inv，满足 (a * inv) == 1L（模 2^64）
     */
    public static long modInverse64(long a) {
        if ((a & 1L) == 0L) {
            throw new IllegalArgumentException("模 2^64 乘法逆元要求乘数必须为奇数，当前值：" + a);
        }
        BigInteger unsignedA = new BigInteger(1, longToBytes(a));
        BigInteger inv = extendedGcdInverse(unsignedA, MOD_64);
        return inv.longValue();
    }

    /**
     * 32 位仿射编码：y = a * x + b (mod 2^32)。
     */
    public static int encode32(int x, int a, int b) {
        return a * x + b;
    }

    /**
     * 32 位仿射解码：x = a^{-1} * (y - b) (mod 2^32)。
     */
    public static int decode32(int y, int a, int b) {
        return modInverse32(a) * (y - b);
    }

    /**
     * 64 位仿射编码：y = a * x + b (mod 2^64)。
     */
    public static long encode64(long x, long a, long b) {
        return a * x + b;
    }

    /**
     * 64 位仿射解码：x = a^{-1} * (y - b) (mod 2^64)。
     */
    public static long decode64(long y, long a, long b) {
        return modInverse64(a) * (y - b);
    }

    /**
     * 生成将源寄存器 srcReg 仿射编码并写入 dstReg 的 Dalvik IR 指令序列：dst = a * src + b。
     */
    public static List<InstructionIR> emitEncodeInt32(MethodIR method, int dstReg, int srcReg, int a, int b) {
        List<InstructionIR> out = new ArrayList<>();
        int tmpA = method.allocateVirtualRegister(false);
        int tmpB = method.allocateVirtualRegister(false);
        out.add(InstructionIR.constInt(tmpA, a));
        out.add(InstructionIR.simple(Opcode.MUL_INT, tmpA, srcReg, tmpA));
        out.add(InstructionIR.constInt(tmpB, b));
        out.add(InstructionIR.simple(Opcode.ADD_INT, dstReg, tmpA, tmpB));
        return out;
    }

    /**
     * 生成将已编码寄存器 srcReg 仿射解码并写入 dstReg 的 Dalvik IR 指令序列：dst = inv(a) * (src - b)。
     */
    public static List<InstructionIR> emitDecodeInt32(MethodIR method, int dstReg, int srcReg, int a, int b) {
        int invA = modInverse32(a);
        List<InstructionIR> out = new ArrayList<>();
        int tmpB = method.allocateVirtualRegister(false);
        int tmpInv = method.allocateVirtualRegister(false);
        out.add(InstructionIR.constInt(tmpB, b));
        out.add(InstructionIR.simple(Opcode.SUB_INT, tmpB, srcReg, tmpB));
        out.add(InstructionIR.constInt(tmpInv, invA));
        out.add(InstructionIR.simple(Opcode.MUL_INT, dstReg, tmpB, tmpInv));
        return out;
    }

    /**
     * 迭代版扩展欧几里得算法求解 a * x ≡ 1 (mod m)。
     */
    private static BigInteger extendedGcdInverse(BigInteger a, BigInteger m) {
        BigInteger oldR = a;
        BigInteger r = m;
        BigInteger oldS = BigInteger.ONE;
        BigInteger s = BigInteger.ZERO;

        while (!r.equals(BigInteger.ZERO)) {
            BigInteger[] qr = oldR.divideAndRemainder(r);
            BigInteger q = qr[0];
            oldR = r;
            r = qr[1];

            BigInteger nextS = oldS.subtract(q.multiply(s));
            oldS = s;
            s = nextS;
        }
        if (!oldR.equals(BigInteger.ONE)) {
            throw new IllegalArgumentException("输入值与模数不互素，无法求乘法逆元");
        }
        return oldS.mod(m);
    }

    private static byte[] longToBytes(long value) {
        byte[] bytes = new byte[8];
        for (int i = 7; i >= 0; i--) {
            bytes[i] = (byte) (value & 0xFFL);
            value >>>= 8;
        }
        return bytes;
    }
}
