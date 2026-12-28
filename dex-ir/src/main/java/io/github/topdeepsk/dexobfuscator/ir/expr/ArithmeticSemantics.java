package io.github.topdeepsk.dexobfuscator.ir.expr;

/**
 * 严格遵循 Dalvik / JVM 规范的 32 位与 64 位算术及位运算求值语义工具。
 */
public final class ArithmeticSemantics {

    private ArithmeticSemantics() {
    }

    public static int addInt(int a, int b) {
        return a + b;
    }

    public static int subInt(int a, int b) {
        return a - b;
    }

    public static int mulInt(int a, int b) {
        return a * b;
    }

    public static int divInt(int a, int b) {
        if (b == 0) {
            throw new ArithmeticException("Dalvik 32 位整型除零异常");
        }
        return a / b;
    }

    public static int remInt(int a, int b) {
        if (b == 0) {
            throw new ArithmeticException("Dalvik 32 位整型取余除零异常");
        }
        return a % b;
    }

    public static int shlInt(int a, int b) {
        return a << (b & 0x1F);
    }

    public static int shrInt(int a, int b) {
        return a >> (b & 0x1F);
    }

    public static int ushrInt(int a, int b) {
        return a >>> (b & 0x1F);
    }

    public static long addLong(long a, long b) {
        return a + b;
    }

    public static long subLong(long a, long b) {
        return a - b;
    }

    public static long mulLong(long a, long b) {
        return a * b;
    }

    public static long divLong(long a, long b) {
        if (b == 0L) {
            throw new ArithmeticException("Dalvik 64 位长整型除零异常");
        }
        return a / b;
    }

    public static long remLong(long a, long b) {
        if (b == 0L) {
            throw new ArithmeticException("Dalvik 64 位长整型取余除零异常");
        }
        return a % b;
    }

    public static long shlLong(long a, int b) {
        return a << (b & 0x3F);
    }

    public static long shrLong(long a, int b) {
        return a >> (b & 0x3F);
    }

    public static long ushrLong(long a, int b) {
        return a >>> (b & 0x3F);
    }

    /**
     * Dalvik cmpl-float 语义：若任一操作数为 NaN 返回 -1。
     */
    public static int cmplFloat(float a, float b) {
        if (Float.isNaN(a) || Float.isNaN(b)) {
            return -1;
        }
        return Float.compare(a, b);
    }

    /**
     * Dalvik cmpg-float 语义：若任一操作数为 NaN 返回 1。
     */
    public static int cmpgFloat(float a, float b) {
        if (Float.isNaN(a) || Float.isNaN(b)) {
            return 1;
        }
        return Float.compare(a, b);
    }

    /**
     * Dalvik cmpl-double 语义：若任一操作数为 NaN 返回 -1。
     */
    public static int cmplDouble(double a, double b) {
        if (Double.isNaN(a) || Double.isNaN(b)) {
            return -1;
        }
        return Double.compare(a, b);
    }

    /**
     * Dalvik cmpg-double 语义：若任一操作数为 NaN 返回 1。
     */
    public static int cmpgDouble(double a, double b) {
        if (Double.isNaN(a) || Double.isNaN(b)) {
            return 1;
        }
        return Double.compare(a, b);
    }
}
