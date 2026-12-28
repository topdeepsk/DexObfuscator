package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;

/**
 * 应用级混淆 Pass 接口（可跨类操作、注入辅助类或更新全局调用点）。
 */
public interface ApplicationPass extends Pass {

    @Override
    default Scope getScope() {
        return Scope.APPLICATION;
    }

    /**
     * 在整个应用程序 IR 上执行变换。
     *
     * @param application 应用 IR
     * @param context     执行上下文
     * @return 执行结果
     */
    PassResult runOnApplication(ApplicationIR application, PassContext context);
}
