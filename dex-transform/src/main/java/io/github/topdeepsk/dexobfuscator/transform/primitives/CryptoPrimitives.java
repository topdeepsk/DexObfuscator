package io.github.topdeepsk.dexobfuscator.transform.primitives;

/**
 * 轻量级字符串与字节数组混淆加解密原语：
 * 采用滚动异或密钥流算法，与 SyntheticInjector 注入的 Dalvik 运行时解密字节码保持逐位严格一致。
 * 对 UTF-16 字符串采用 7-bit 掩码异或（0x7F），彻底避免在 MUTF-8 编码时意外构造出非法孤立代理项。
 */
public final class CryptoPrimitives {

    /** 滚动异或步进素数 */
    public static final int ROLLING_STEP = 31;

    private CryptoPrimitives() {
    }

    /**
     * 加密字符串（对称可逆：使用相同 key 再次调用即还原明文）。
     *
     * @param plain 明文字符串
     * @param key   32 位随机密钥
     * @return 加密后的字符串（保证 UTF-16 合法）
     */
    public static String encryptString(String plain, int key) {
        if (plain == null || plain.isEmpty()) {
            return plain;
        }
        char[] chars = plain.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            int mask = (key + i * ROLLING_STEP) & 0x7F;
            chars[i] = (char) (chars[i] ^ mask);
        }
        return new String(chars);
    }

    /**
     * 解密字符串，与 Dalvik 运行时解密方法语义完全等价。
     *
     * @param encrypted 密文字符串
     * @param key       32 位随机密钥
     * @return 明文字符串
     */
    public static String decryptString(String encrypted, int key) {
        return encryptString(encrypted, key);
    }

    /**
     * 字节数组滚动异或 + 仿射字节混淆加密。
     *
     * @param input 明文字节数组
     * @param key   32 位随机密钥
     * @return 密文字节数组
     */
    public static byte[] encryptBytes(byte[] input, int key) {
        if (input == null) {
            return null;
        }
        byte[] out = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            int stream = (key + i * ROLLING_STEP) & 0xFF;
            int mixed = ((input[i] & 0xFF) ^ stream) & 0xFF;
            out[i] = (byte) (((mixed << 3) | (mixed >>> 5)) & 0xFF);
        }
        return out;
    }

    /**
     * StringVault 多变体流密码加密（输出 16 位 short[] 存入 fill-array-data 密文池，彻底消除 const-string）。
     * 与 SyntheticInjector 中 4 套异构 Dalvik 解密方法（v0..v3）逐位严格等价。
     *
     * @param plain   明文字符串
     * @param variant 流密码变体编号（0..3）
     * @param key     32 位随机密钥
     * @param salt    32 位附加盐值（变体 2/3 使用）
     * @return 加密后的 UTF-16 short 数组
     */
    public static short[] encryptVaultChars(String plain, int variant, int key, int salt) {
        int len = plain.length();
        short[] out = new short[len];
        int s = key;
        int v = variant & 3;
        for (int i = 0; i < len; i++) {
            int ch = plain.charAt(i);
            int enc;
            switch (v) {
                case 0 -> {
                    s = s * 1664525 + 1013904223;
                    enc = (ch ^ (s >>> 16) ^ (i * 37)) & 0xFFFF;
                }
                case 1 -> {
                    s = s * 1103515245 + 12345;
                    enc = ((ch ^ (s & 0xFFFF)) + (s >>> 15)) & 0xFFFF;
                }
                case 2 -> {
                    s = (s ^ salt) * 214013 + 2531011;
                    enc = (ch ^ ((s >>> 16) + i * 53)) & 0xFFFF;
                }
                default -> {
                    s = (s + salt) * 69069 + 1;
                    enc = ((ch + (s & 0xFF)) ^ (s >>> 16)) & 0xFFFF;
                }
            }
            out[i] = (short) enc;
        }
        return out;
    }

    /**
     * StringVault 多变体流密码解密（供单元测试与等价性校验使用，语义与 Dalvik 字节码完全一致）。
     */
    public static String decryptVaultChars(short[] pool, int off, int len, int variant, int key, int salt) {
        char[] chars = new char[len];
        int s = key;
        int v = variant & 3;
        for (int i = 0; i < len; i++) {
            int raw = pool[off + i];
            int dec;
            switch (v) {
                case 0 -> {
                    s = s * 1664525 + 1013904223;
                    dec = (raw ^ (s >>> 16) ^ (i * 37)) & 0xFFFF;
                }
                case 1 -> {
                    s = s * 1103515245 + 12345;
                    dec = ((raw - (s >>> 15)) ^ (s & 0xFFFF)) & 0xFFFF;
                }
                case 2 -> {
                    s = (s ^ salt) * 214013 + 2531011;
                    dec = (raw ^ ((s >>> 16) + i * 53)) & 0xFFFF;
                }
                default -> {
                    s = (s + salt) * 69069 + 1;
                    dec = ((raw ^ (s >>> 16)) - (s & 0xFF)) & 0xFFFF;
                }
            }
            chars[i] = (char) dec;
        }
        return new String(chars);
    }

    /**
     * 字节数组解密，还原 encryptBytes 加密的数据。
     *
     * @param encrypted 密文字节数组
     * @param key       32 位随机密钥
     * @return 明文字节数组
     */
    public static byte[] decryptBytes(byte[] encrypted, int key) {
        if (encrypted == null) {
            return null;
        }
        byte[] out = new byte[encrypted.length];
        for (int i = 0; i < encrypted.length; i++) {
            int v = encrypted[i] & 0xFF;
            int unrot = ((v >>> 3) | (v << 5)) & 0xFF;
            int stream = (key + i * ROLLING_STEP) & 0xFF;
            out[i] = (byte) ((unrot ^ stream) & 0xFF);
        }
        return out;
    }
}
