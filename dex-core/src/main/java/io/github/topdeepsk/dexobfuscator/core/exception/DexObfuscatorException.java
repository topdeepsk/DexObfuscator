package io.github.topdeepsk.dexobfuscator.core.exception;

/**
 * DexObfuscator 顶层运行时异常，强制携带错误码与简体中文上下文说明。
 */
public class DexObfuscatorException extends RuntimeException {

    private final String errorCode;

    public DexObfuscatorException(String errorCode, String chineseMessage) {
        super(formatMessage(errorCode, chineseMessage));
        this.errorCode = errorCode;
    }

    public DexObfuscatorException(String errorCode, String chineseMessage, Throwable cause) {
        super(formatMessage(errorCode, chineseMessage), cause);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }

    private static String formatMessage(String errorCode, String chineseMessage) {
        if (errorCode == null || errorCode.isBlank()) {
            return chineseMessage;
        }
        return "[" + errorCode + "] " + chineseMessage;
    }
}
