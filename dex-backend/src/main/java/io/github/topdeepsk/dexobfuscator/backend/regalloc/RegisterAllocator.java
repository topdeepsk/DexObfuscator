package io.github.topdeepsk.dexobfuscator.backend.regalloc;

import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.Collections;
import java.util.Map;

/**
 * 寄存器分配器统一接口。
 */
public interface RegisterAllocator {

    /**
     * 寄存器分配结果。
     */
    final class AllocationResult {
        private final Map<Integer, Integer> virtualToPhysical;
        private final ParameterLayout parameterLayout;

        public AllocationResult(Map<Integer, Integer> virtualToPhysical, ParameterLayout parameterLayout) {
            this.virtualToPhysical = Collections.unmodifiableMap(virtualToPhysical);
            this.parameterLayout = parameterLayout;
        }

        public Map<Integer, Integer> getVirtualToPhysical() {
            return virtualToPhysical;
        }

        public ParameterLayout getParameterLayout() {
            return parameterLayout;
        }

        public int getTotalRegisters() {
            return parameterLayout.getTotalRegisters();
        }
    }

    /**
     * 对目标方法 IR 执行寄存器分配并原地应用规范化物理寄存器映射。
     *
     * @param method 方法 IR
     * @return 分配结果
     */
    AllocationResult allocate(MethodIR method);
}
