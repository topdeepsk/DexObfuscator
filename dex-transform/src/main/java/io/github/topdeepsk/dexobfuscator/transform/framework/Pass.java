package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;

/**
 * 混淆 Pass 顶层统一接口。
 */
public interface Pass {

    /** Pass 作用粒度 */
    enum Scope {
        APPLICATION,
        CLASS,
        METHOD
    }

    /** 返回 Pass 唯一标识符（英文名，用于配置与 CLI） */
    String getName();

    /** 返回 Pass 的简体中文功能描述 */
    String getDescription();

    /** 返回 Pass 的作用粒度 */
    Scope getScope();

    /** 从全局配置中读取本 Pass 的启用状态与参数 */
    PassConfiguration getConfiguration(ObfuscationConfig config);

    default boolean isEnabled(ObfuscationConfig config) {
        return getConfiguration(config).isEnabled();
    }
}
