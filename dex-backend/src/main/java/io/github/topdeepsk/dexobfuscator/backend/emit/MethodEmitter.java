package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.builder.BuilderInstruction;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MethodImplementationBuilder;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import io.github.topdeepsk.dexobfuscator.backend.regalloc.LinearScanAllocator;
import io.github.topdeepsk.dexobfuscator.backend.regalloc.PreserveLayoutAllocator;
import io.github.topdeepsk.dexobfuscator.backend.regalloc.RegisterAllocator;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.exception.DexObfuscatorException;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

import java.util.ArrayList;
import java.util.List;

/**
 * 方法级 DEX 字节码发射器：依次执行寄存器分配、Dalvik 指令合法化、基本块与 FusedInvoke 发射、
 * TryRegion 异常表发射以及末尾 Payload 对齐发射。
 */
public final class MethodEmitter {

    private MethodEmitter() {
    }

    /**
     * 将 MethodIR 发射为不可变 dexlib2 Method 对象。
     *
     * @param methodIR          方法 IR
     * @param allocMode         寄存器分配模式
     * @param preserveDebugInfo 是否保留行号调试信息
     * @return dexlib2 Method
     */
    public static Method emit(
            MethodIR methodIR,
            ObfuscationConfig.RegisterAllocationMode allocMode,
            boolean preserveDebugInfo
    ) {
        boolean noBody = !methodIR.hasImplementation() || methodIR.isAbstract() || methodIR.isNative();
        List<ImmutableMethodParameter> params = buildParameters(methodIR, noBody || !preserveDebugInfo);
        if (noBody) {
            return new ImmutableMethod(
                    methodIR.getDefiningClass(),
                    methodIR.getName(),
                    params,
                    methodIR.getReturnType(),
                    methodIR.getAccessFlags(),
                    methodIR.getAnnotations(),
                    null,
                    null
            );
        }

        // 在独立深拷贝上执行寄存器分配与合法化，避免污染上层缓存的 IR
        MethodIR working = methodIR.deepCopy();
        try {
            // 若多 Pass 叠加导致虚拟寄存器号超过 8 位上限（255），自动切换线性扫描压缩寄存器以兼容 11x/22x 等 Dalvik 指令格式
            boolean needsCompaction = working.getTotalVirtualRegisterSpace() > 255;
            RegisterAllocator allocator = (allocMode == ObfuscationConfig.RegisterAllocationMode.LINEAR_SCAN || needsCompaction)
                    ? new LinearScanAllocator()
                    : new PreserveLayoutAllocator();
            RegisterAllocator.AllocationResult allocResult = allocator.allocate(working);
            if (!allocResult.getParameterLayout().isValidTailAligned()) {
                throw new DexObfuscatorException(
                        "BACK_PARAM_LAYOUT",
                        "寄存器分配后参数未严格位于帧末尾：" + working.getSignature()
                );
            }

            InstructionLegalizer.legalize(working);

            MethodImplementationBuilder implBuilder = new MethodImplementationBuilder(working.getRegisterCount());
            PayloadLayout payloadLayout = new PayloadLayout();
            DebugInfoEmitter debugEmitter = DebugInfoEmitter.prepare(working, preserveDebugInfo);

            for (BasicBlock block : working.getBasicBlocks()) {
                implBuilder.addLabel(startLabelName(block.getId()));
                List<InstructionIR> instrs = block.getInstructions();
                for (int i = 0; i < instrs.size(); i++) {
                    debugEmitter.emitBeforeInstruction(implBuilder, block.getId(), i);
                    List<BuilderInstruction> emitted = InstructionSelector.select(
                            instrs.get(i),
                            implBuilder,
                            payloadLayout,
                            bid -> implBuilder.getLabel(startLabelName(bid))
                    );
                    for (BuilderInstruction bi : emitted) {
                        implBuilder.addInstruction(bi);
                    }
                }
                implBuilder.addLabel(endLabelName(block.getId()));
            }

            // 末尾统一发射所有 switch / array-data Payload（自动 4 字节对齐）
            payloadLayout.emitAllAtTail(implBuilder);

            // 发射 TryRegion 异常保护区
            TryCatchEmitter.emit(
                    working,
                    implBuilder,
                    bid -> implBuilder.getLabel(startLabelName(bid)),
                    bid -> implBuilder.getLabel(endLabelName(bid))
            );

            MethodImplementation impl = implBuilder.getMethodImplementation();
            return new ImmutableMethod(
                    working.getDefiningClass(),
                    working.getName(),
                    params,
                    working.getReturnType(),
                    working.getAccessFlags(),
                    working.getAnnotations(),
                    null,
                    impl
            );
        } catch (DexObfuscatorException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new DexObfuscatorException(
                    "BACK_EMIT_METHOD",
                    "发射方法字节码失败：" + working.getSignature() + "，原因：" + ex.getMessage(),
                    ex
            );
        }
    }

    private static List<ImmutableMethodParameter> buildParameters(MethodIR methodIR, boolean stripParamNames) {
        List<ImmutableMethodParameter> params = new ArrayList<>();
        if (!methodIR.getRawParameters().isEmpty() && methodIR.getRawParameters().size() == methodIR.getParameterTypes().size()) {
            for (MethodParameter mp : methodIR.getRawParameters()) {
                // abstract/native 无方法体方法禁止写入参数调试名，否则 dexlib2 DexPool 会强行生成 registers_size=0 的非法空 code_item
                params.add(new ImmutableMethodParameter(mp.getType(), mp.getAnnotations(), stripParamNames ? null : mp.getName()));
            }
        } else {
            for (String pt : methodIR.getParameterTypes()) {
                params.add(new ImmutableMethodParameter(pt, null, null));
            }
        }
        return params;
    }

    private static String startLabelName(int blockId) {
        return "bb_start_" + blockId;
    }

    private static String endLabelName(int blockId) {
        return "bb_end_" + blockId;
    }
}
