package io.github.topdeepsk.dexobfuscator.transform.framework;

import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 方法级混淆 Pass 接口。由 PassManager 在 MethodIR 深拷贝沙箱上执行，并在提交前接受验证器检验。
 */
public interface MethodPass extends Pass {

    @Override
    default Scope getScope() {
        return Scope.METHOD;
    }

    /**
     * 在方法 IR 副本上执行变换。
     *
     * @param classIR  所属类 IR（只读参考，勿在方法沙箱内直接增删外部方法）
     * @param methodIR 方法 IR 沙箱副本
     * @param context  执行上下文
     * @return 执行结果
     */
    PassResult runOnMethod(ClassIR classIR, MethodIR methodIR, PassContext context);
}
