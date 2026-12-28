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
