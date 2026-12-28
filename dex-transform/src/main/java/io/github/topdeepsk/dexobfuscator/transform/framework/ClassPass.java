package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;

/**
 * 类级混淆 Pass 接口（可在单个类内合并、拆分或新增私有辅助方法与静态字段）。
 */
public interface ClassPass extends Pass {

    @Override
    default Scope getScope() {
        return Scope.CLASS;
    }

    /**
     * 在单个类 IR 上执行变换。
     *
     * @param classIR 目标类 IR
     * @param context 执行上下文
     * @return 执行结果
     */
    PassResult runOnClass(ClassIR classIR, PassContext context);
}
