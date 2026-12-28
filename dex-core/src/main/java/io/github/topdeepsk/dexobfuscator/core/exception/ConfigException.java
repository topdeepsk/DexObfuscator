package io.github.topdeepsk.dexobfuscator.core.exception;

/**
 * 配置解析与校验异常。
 */
public class ConfigException extends DexObfuscatorException {

    public ConfigException(String chineseMessage) {
        super("CFG_ERR", chineseMessage);
    }

    public ConfigException(String chineseMessage, Throwable cause) {
        super("CFG_ERR", chineseMessage, cause);
    }
}
