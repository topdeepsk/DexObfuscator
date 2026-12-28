package io.github.topdeepsk.dexobfuscator.ir.model;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.iface.Annotation;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodParameter;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraph;
import io.github.topdeepsk.dexobfuscator.ir.cfg.ControlFlowGraphBuilder;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 方法级低级 IR 容器，封装基本块列表、异常保护区、寄存器元数据、调试位置及控制流图。
 * 支持完整的深拷贝（deepCopy），用于 Pass 沙箱执行与验证失败时的零损耗回滚。
 */
public final class MethodIR {

    private final String definingClass;
    private final String name;
    private final List<String> parameterTypes;
    private final List<MethodParameter> rawParameters;
    private final String returnType;
    private final String signature;
    private int accessFlags;
    private final Set<Annotation> annotations;
    private final Method rawMethod;

    private int registerCount;
    private final int parameterRegisterCount;
    private int nextVirtualRegisterId;
    private final List<Integer> parameterRegisters;
    private final Set<Integer> wideRegisters;

    private final List<BasicBlock> basicBlocks;
    private final List<TryRegion> tryRegions;
    private final List<DebugPosition> debugPositions;
    private int nextBlockId;
    private int nextInstructionId;
    private ControlFlowGraph cfg;

    public MethodIR(
            String definingClass,
            String name,
            List<String> parameterTypes,
            List<? extends MethodParameter> rawParameters,
            String returnType,
            int accessFlags,
            Set<? extends Annotation> annotations,
            Method rawMethod,
            int registerCount,
            int parameterRegisterCount
    ) {
        this.definingClass = definingClass;
        this.name = name;
        this.parameterTypes = Collections.unmodifiableList(new ArrayList<>(parameterTypes));
        this.rawParameters = rawParameters == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(rawParameters));
        this.returnType = returnType;
        this.signature = DexTypeUtils.formatMethodSignature(definingClass, name, this.parameterTypes, returnType);
        this.accessFlags = accessFlags;
        this.annotations = annotations == null ? new LinkedHashSet<>() : new LinkedHashSet<>(annotations);
        this.rawMethod = rawMethod;
        this.registerCount = registerCount;
        this.parameterRegisterCount = parameterRegisterCount;
        this.nextVirtualRegisterId = registerCount;
        this.parameterRegisters = new ArrayList<>();
        int firstParam = Math.max(0, registerCount - parameterRegisterCount);
        for (int i = 0; i < parameterRegisterCount; i++) {
            this.parameterRegisters.add(firstParam + i);
        }
        this.wideRegisters = new LinkedHashSet<>();
        this.basicBlocks = new ArrayList<>();
        this.tryRegions = new ArrayList<>();
        this.debugPositions = new ArrayList<>();
        this.nextBlockId = 0;
        this.nextInstructionId = 0;
    }

    public String getDefiningClass() {
        return definingClass;
    }

    public String getName() {
        return name;
    }

    public List<String> getParameterTypes() {
        return parameterTypes;
    }

    public List<MethodParameter> getRawParameters() {
        return rawParameters;
    }

    public String getReturnType() {
        return returnType;
    }

    public String getSignature() {
        return signature;
    }

    public int getAccessFlags() {
        return accessFlags;
    }

    public void setAccessFlags(int accessFlags) {
        this.accessFlags = accessFlags;
    }

    public Set<Annotation> getAnnotations() {
        return annotations;
    }

    public Method getRawMethod() {
        return rawMethod;
    }

    public boolean hasImplementation() {
        return !basicBlocks.isEmpty();
    }

    public boolean isStatic() {
        return AccessFlags.STATIC.isSet(accessFlags);
    }

    public boolean isPrivate() {
        return AccessFlags.PRIVATE.isSet(accessFlags);
    }

    public boolean isPublic() {
        return AccessFlags.PUBLIC.isSet(accessFlags);
    }

    public boolean isConstructor() {
        return "<init>".equals(name);
    }

    public boolean isStaticInitializer() {
        return "<clinit>".equals(name);
    }

    public boolean isAbstract() {
        return AccessFlags.ABSTRACT.isSet(accessFlags);
    }

    public boolean isNative() {
        return AccessFlags.NATIVE.isSet(accessFlags);
    }

    public boolean isSynchronized() {
        return AccessFlags.SYNCHRONIZED.isSet(accessFlags) || AccessFlags.DECLARED_SYNCHRONIZED.isSet(accessFlags);
    }

    public int getRegisterCount() {
        return registerCount;
    }

    public void setRegisterCount(int registerCount) {
        this.registerCount = registerCount;
        if (this.nextVirtualRegisterId < registerCount) {
            this.nextVirtualRegisterId = registerCount;
        }
    }

    public int getParameterRegisterCount() {
        return parameterRegisterCount;
    }

    public List<Integer> getParameterRegisters() {
        return parameterRegisters;
    }

    public boolean isParameterRegister(int registerId) {
        return parameterRegisters.contains(registerId);
    }

    public Set<Integer> getWideRegisters() {
        return wideRegisters;
    }

    /**
     * 分配新的非参数虚拟寄存器槽位（不破坏既有寄存器编号与参数顺序，宽类型连续占 2 个槽位）。
     *
     * @param wide 是否为 64 位宽寄存器（long / double）
     * @return 新分配的虚拟寄存器低位 ID
     */
    public int allocateVirtualRegister(boolean wide) {
        int id = nextVirtualRegisterId;
        nextVirtualRegisterId += wide ? 2 : 1;
        if (wide) {
            wideRegisters.add(id);
        }
        return id;
    }

    public int getNextVirtualRegisterId() {
        return nextVirtualRegisterId;
    }

    /**
     * 返回当前方法所涉及的最大寄存器 ID 界限（含新分配的虚拟寄存器）。
     *
     * @return 总逻辑寄存器槽位数
     */
    public int getTotalVirtualRegisterSpace() {
        return Math.max(registerCount, nextVirtualRegisterId);
    }

    public List<BasicBlock> getBasicBlocks() {
        return basicBlocks;
    }

    public BasicBlock getBlockById(int blockId) {
        for (BasicBlock b : basicBlocks) {
            if (b.getId() == blockId) {
                return b;
            }
        }
        return null;
    }

    public BasicBlock createBasicBlock() {
        BasicBlock block = new BasicBlock(nextBlockId++, -1);
        basicBlocks.add(block);
        this.cfg = null;
        return block;
    }

    public void addExistingBasicBlock(BasicBlock block) {
        basicBlocks.add(block);
        if (block.getId() >= nextBlockId) {
            nextBlockId = block.getId() + 1;
        }
        this.cfg = null;
    }

    public int allocateInstructionId() {
        return nextInstructionId++;
    }

    public List<TryRegion> getTryRegions() {
        return tryRegions;
    }

    public List<DebugPosition> getDebugPositions() {
        return debugPositions;
    }

    public int getTotalInstructionCount() {
        int count = 0;
        for (BasicBlock b : basicBlocks) {
            count += b.getInstructions().size();
        }
        return count;
    }

    /**
     * 获取当前方法的 CFG；若方法修改后缓存失效则自动重建。
     *
     * @return 控制流图
     */
    public ControlFlowGraph getOrBuildCfg() {
        if (cfg == null && !basicBlocks.isEmpty()) {
            cfg = ControlFlowGraphBuilder.buildFromBlocks(this);
        }
        return cfg;
    }

    public void setCfg(ControlFlowGraph cfg) {
        this.cfg = cfg;
    }

    public void invalidateCfg() {
        this.cfg = null;
    }

    /**
     * 将逻辑虚拟寄存器映射为规范物理布局：所有局部寄存器位于 [0, localCount - 1]，
     * 参数寄存器严格按原顺序对齐至末尾 [localCount, totalCount - 1]，并自动保持宽对连续性与 invoke-range 连续性。
     */
    public void canonicalizeRegisterLayout() {
        if (!hasImplementation()) {
            return;
        }
        if (nextVirtualRegisterId <= registerCount && isParametersAlreadyAtTail()) {
            return;
        }

        // 检查是否存在跨越原局部与原参数边界的 invoke-range
        int firstOrigParam = parameterRegisters.isEmpty() ? Integer.MAX_VALUE : parameterRegisters.get(0);
        boolean hasCrossBoundaryRange = false;
        for (BasicBlock block : basicBlocks) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.isRange() && instr.getRangeCount() > 0) {
                    int start = instr.getRangeStart();
                    int end = start + instr.getRangeCount() - 1;
                    if (start < firstOrigParam && end >= firstOrigParam) {
                        hasCrossBoundaryRange = true;
                        break;
                    }
                }
            }
            if (hasCrossBoundaryRange) {
                break;
            }
        }

        int extraCount = Math.max(0, nextVirtualRegisterId - registerCount);
        Map<Integer, Integer> remap = new LinkedHashMap<>();
        int newTotal;

        if (hasCrossBoundaryRange) {
            // 将新增虚拟寄存器置于 [0, extraCount - 1]，原有全部寄存器整体上移 extraCount，彻底保护跨边界 invoke-range 与参数末尾对齐
            for (int r = 0; r < registerCount; r++) {
                remap.put(r, r + extraCount);
            }
            for (int r = registerCount; r < nextVirtualRegisterId; r++) {
                remap.put(r, r - registerCount);
            }
            newTotal = registerCount + extraCount;
        } else {
            // 保留原有局部寄存器编号 [0, origLocals - 1]，将新增虚拟寄存器紧随其后放入局部区，参数整体平移至末尾
            int origLocals = Math.max(0, registerCount - parameterRegisterCount);
            for (int r = 0; r < origLocals; r++) {
                remap.put(r, r);
            }
            for (int r = registerCount; r < nextVirtualRegisterId; r++) {
                remap.put(r, origLocals + (r - registerCount));
            }
            int newParamStart = origLocals + extraCount;
            for (int i = 0; i < parameterRegisters.size(); i++) {
                remap.put(parameterRegisters.get(i), newParamStart + i);
            }
            newTotal = newParamStart + parameterRegisterCount;
        }

        applyRegisterRemapping(remap, newTotal);
    }

    /**
     * 按给定旧寄存器 -> 新寄存器映射表统一改写全方法指令与元数据。
     *
     * @param remap    寄存器重映射表
     * @param newTotal 新的总寄存器数
     */
    public void applyRegisterRemapping(Map<Integer, Integer> remap, int newTotal) {
        for (BasicBlock block : basicBlocks) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.isRange()) {
                    Integer mappedStart = remap.get(instr.getRangeStart());
                    if (mappedStart != null) {
                        instr.setRangeStart(mappedStart);
                    }
                } else {
                    List<Integer> regs = instr.getRegisters();
                    for (int i = 0; i < regs.size(); i++) {
                        Integer mapped = remap.get(regs.get(i));
                        if (mapped != null) {
                            regs.set(i, mapped);
                        }
                    }
                }
                if (instr.hasFusedMoveResult()) {
                    int res = instr.getFusedMoveResult().getResultRegister();
                    Integer mapped = remap.get(res);
                    if (mapped != null) {
                        instr.getFusedMoveResult().setResultRegister(mapped);
                    }
                }
            }
        }
        List<Integer> newParams = new ArrayList<>(parameterRegisters.size());
        for (int p : parameterRegisters) {
            newParams.add(remap.getOrDefault(p, p));
        }
        parameterRegisters.clear();
        parameterRegisters.addAll(newParams);

        Set<Integer> newWide = new LinkedHashSet<>();
        for (int w : wideRegisters) {
            newWide.add(remap.getOrDefault(w, w));
        }
        wideRegisters.clear();
        wideRegisters.addAll(newWide);

        this.registerCount = newTotal;
        this.nextVirtualRegisterId = newTotal;
        this.cfg = null;
    }

    private boolean isParametersAlreadyAtTail() {
        int expectedStart = registerCount - parameterRegisterCount;
        if (parameterRegisters.size() != parameterRegisterCount) {
            return false;
        }
        for (int i = 0; i < parameterRegisterCount; i++) {
            if (parameterRegisters.get(i) != expectedStart + i) {
                return false;
            }
        }
        return true;
    }

    /**
     * 创建当前 MethodIR 的完整独立深拷贝，用于沙箱执行与验证失败回滚。
     *
     * @return 深拷贝副本
     */
    public MethodIR deepCopy() {
        MethodIR copy = new MethodIR(
                definingClass,
                name,
                parameterTypes,
                rawParameters,
                returnType,
                accessFlags,
                annotations,
                rawMethod,
                registerCount,
                parameterRegisterCount
        );
        copy.nextVirtualRegisterId = this.nextVirtualRegisterId;
        copy.parameterRegisters.clear();
        copy.parameterRegisters.addAll(this.parameterRegisters);
        copy.wideRegisters.addAll(this.wideRegisters);
        copy.nextBlockId = this.nextBlockId;
        copy.nextInstructionId = this.nextInstructionId;
        for (BasicBlock b : this.basicBlocks) {
            copy.basicBlocks.add(b.deepCopy());
        }
        for (TryRegion tr : this.tryRegions) {
            copy.tryRegions.add(tr.deepCopy());
        }
        for (DebugPosition dp : this.debugPositions) {
            copy.debugPositions.add(dp.deepCopy());
        }
        return copy;
    }

    /**
     * 将当前方法 IR 导出为可读文本（供 dump-ir 与诊断日志使用）。
     *
     * @return IR 文本表示
     */
    public String dumpText() {
        StringBuilder sb = new StringBuilder();
        sb.append("方法: ").append(signature)
                .append(" [寄存器总数=").append(registerCount)
                .append(", 逻辑槽位=").append(getTotalVirtualRegisterSpace())
                .append(", 参数槽位=").append(parameterRegisterCount).append("]\n");
        for (BasicBlock block : basicBlocks) {
            sb.append("  ").append(block).append(":\n");
            for (InstructionIR instr : block.getInstructions()) {
                sb.append("    ").append(instr.toReadableString()).append('\n');
            }
        }
        if (!tryRegions.isEmpty()) {
            sb.append("  异常保护区:\n");
            for (TryRegion tr : tryRegions) {
                sb.append("    try ").append(tr.getProtectedBlockIds())
                        .append(" -> ").append(tr.getHandlers()).append('\n');
            }
        }
        return sb.toString();
    }
}
