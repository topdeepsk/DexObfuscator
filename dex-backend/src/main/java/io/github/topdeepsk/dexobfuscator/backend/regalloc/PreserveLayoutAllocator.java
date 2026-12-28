package io.github.topdeepsk.dexobfuscator.backend.regalloc;

import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 保留布局寄存器分配器：在保留原有局部槽位顺序的前提下，将新增虚拟寄存器紧凑排入局部区，
 * 并将参数严格对齐至寄存器帧末尾，完整保护宽寄存器对与 invoke-range 连续槽位。
 */
public final class PreserveLayoutAllocator implements RegisterAllocator {

    @Override
    public AllocationResult allocate(MethodIR method) {
        method.canonicalizeRegisterLayout();
        Map<Integer, Integer> identity = new LinkedHashMap<>();
        for (int r = 0; r < method.getRegisterCount(); r++) {
            identity.put(r, r);
        }
        ParameterLayout layout = new ParameterLayout(
                method.getRegisterCount(),
                method.getParameterRegisterCount(),
                method.getParameterRegisters()
        );
        return new AllocationResult(identity, layout);
    }
}
