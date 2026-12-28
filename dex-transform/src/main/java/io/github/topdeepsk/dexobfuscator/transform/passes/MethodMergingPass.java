package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference;
import io.github.topdeepsk.dexobfuscator.analysis.cha.CallGraph;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.transform.framework.ClassPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 方法合并 Pass（MethodMergingPass）：
 * 在同一类内识别签名兼容的 private static 方法（相同参数类型与返回类型、无异常反射依赖），
 * 合并为一个带尾部 selector 整型参数的 packed-switch 分发方法，并同步更新类内所有调用点。
 */
public final class MethodMergingPass implements ClassPass {

    public static final String NAME = "method-merging";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "将同类中兼容的 private static 方法合并为 packed-switch 分发方法并更新调用点";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getMethodMerging());
    }

    @Override
    public PassResult runOnClass(ClassIR classIR, PassContext context) {
        PassConfiguration cfg = getConfiguration(context.getConfig());
        DeterministicRandom rng = context.deriveRandom(NAME, classIR.getType());
        CallGraph callGraph = context.getAnalysisManager().getCallGraph();

        // 按 (paramTypes, returnType) 对候选 private static 方法分组
        Map<String, List<MethodIR>> groups = new LinkedHashMap<>();
        for (MethodIR m : classIR.getMethods()) {
            if (!isEligibleForMerge(classIR, m, context, callGraph)) {
                continue;
            }
            // 参数总槽位 <= 4，保证追加 int selector 后仍可直接用 invoke-static（<= 5 寄存器）
            if (m.getParameterRegisterCount() > 4) {
                continue;
            }
            String key = String.join(",", m.getParameterTypes()) + "->" + m.getReturnType();
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(m);
        }

        int mergedGroups = 0;
        for (List<MethodIR> group : groups.values()) {
            if (group.size() < 2) {
                continue;
            }
            if (!rng.chance(cfg.getProbability())) {
                continue;
            }
            // 每组最多合并 4 个方法，避免单个合并方法寄存器过度膨胀
            List<MethodIR> batch = group.subList(0, Math.min(4, group.size()));
            if (mergeBatch(classIR, batch, rng, mergedGroups)) {
                mergedGroups++;
            }
        }

        if (mergedGroups == 0) {
            return PassResult.unchanged("类中无可合并的兼容 private static 方法组");
        }
        // 类内合并 private static 方法不改变类继承层次，且不引入新的反射调用，保留 CHA 与 CallGraph 缓存避免 O(N^2) 重建
        return PassResult.changed(mergedGroups,
                PreservedAnalyses.of(PreservedAnalyses.AnalysisKind.CLASS_HIERARCHY, PreservedAnalyses.AnalysisKind.CALL_GRAPH),
                "成功合并 " + mergedGroups + " 组私有静态方法");
    }

    private boolean isEligibleForMerge(ClassIR cls, MethodIR m, PassContext context, CallGraph callGraph) {
        if (!context.shouldProcessMethod(cls, m)) {
            return false;
        }
        if (!m.isStatic() || !m.isPrivate() || m.isConstructor() || m.isStaticInitializer()) {
            return false;
        }
        if (callGraph.usesReflection(m.getSignature())) {
            return false;
        }
        // 避免合并已经带 invoke-range 跨越局部/参数边界的复杂方法
        for (BasicBlock b : m.getBasicBlocks()) {
            for (InstructionIR instr : b.getInstructions()) {
                if (instr.isRange()) {
                    return false;
                }
            }
        }
        return true;
    }

    private boolean mergeBatch(ClassIR classIR, List<MethodIR> batch, DeterministicRandom rng, int groupIdx) {
        MethodIR template = batch.get(0);
        List<String> mergedParams = new ArrayList<>(template.getParameterTypes());
        mergedParams.add("I"); // 尾部追加 selector 参数
        String retType = template.getReturnType();
        int origParamCount = template.getParameterRegisterCount();
        int mergedParamCount = DexTypeUtils.calculateParameterRegisterCount(true, mergedParams);

        int maxLocals = 0;
        for (MethodIR m : batch) {
            int locals = Math.max(0, m.getRegisterCount() - m.getParameterRegisterCount());
            maxLocals = Math.max(maxLocals, locals);
        }
        int totalRegs = maxLocals + mergedParamCount;
        int selectorReg = totalRegs - 1;
        String mergedName = "$mg_" + Math.abs(rng.nextInt() & 0x7FFFFFFF) + "_" + groupIdx;

        MethodIR merged = new MethodIR(
                classIR.getType(), mergedName, mergedParams, List.of(), retType,
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.SYNTHETIC.getValue(),
                Set.of(), null, totalRegs, mergedParamCount
        );

        BasicBlock dispatchBlock = merged.createBasicBlock();
        dispatchBlock.setEntry(true);
        List<SwitchCaseEntry> switchCases = new ArrayList<>();
        Map<String, Integer> sigToSelector = new LinkedHashMap<>();

        for (int idx = 0; idx < batch.size(); idx++) {
            MethodIR src = batch.get(idx);
            sigToSelector.put(src.getSignature(), idx);

            // 为原方法的每个基本块分配新 ID 并建立寄存器重映射
            Map<Integer, Integer> blockIdMap = new LinkedHashMap<>();
            List<BasicBlock> copiedBlocks = new ArrayList<>();
            for (BasicBlock oldBb : src.getBasicBlocks()) {
                BasicBlock newBb = merged.createBasicBlock();
                newBb.setCatchHandler(oldBb.isCatchHandler());
                blockIdMap.put(oldBb.getId(), newBb.getId());
                copiedBlocks.add(newBb);
            }

            Map<Integer, Integer> regMap = new LinkedHashMap<>();
            int srcLocals = Math.max(0, src.getRegisterCount() - src.getParameterRegisterCount());
            for (int r = 0; r < srcLocals; r++) {
                regMap.put(r, r);
            }
            for (int p = 0; p < origParamCount; p++) {
                regMap.put(srcLocals + p, maxLocals + p);
            }

            for (int bIdx = 0; bIdx < src.getBasicBlocks().size(); bIdx++) {
                BasicBlock oldBb = src.getBasicBlocks().get(bIdx);
                BasicBlock newBb = copiedBlocks.get(bIdx);
                for (InstructionIR instr : oldBb.getInstructions()) {
                    InstructionIR copy = instr.deepCopy();
                    List<Integer> regs = copy.getRegisters();
                    for (int rIdx = 0; rIdx < regs.size(); rIdx++) {
                        regs.set(rIdx, regMap.getOrDefault(regs.get(rIdx), regs.get(rIdx)));
                    }
                    if (copy.hasFusedMoveResult()) {
                        int res = copy.getFusedMoveResult().getResultRegister();
                        copy.getFusedMoveResult().setResultRegister(regMap.getOrDefault(res, res));
                    }
                    if (copy.getBranchTargetBlockId() >= 0) {
                        copy.setBranchTargetBlockId(blockIdMap.get(copy.getBranchTargetBlockId()));
                    }
                    for (SwitchCaseEntry sc : copy.getSwitchCases()) {
                        sc.setTargetBlockId(blockIdMap.get(sc.getTargetBlockId()));
                    }
                    newBb.addInstruction(copy);
                }
            }

            for (TryRegion tr : src.getTryRegions()) {
                Set<Integer> newProtected = new LinkedHashSet<>();
                for (int pid : tr.getProtectedBlockIds()) {
                    newProtected.add(blockIdMap.get(pid));
                }
                List<CatchHandler> newHandlers = new ArrayList<>();
                for (CatchHandler ch : tr.getHandlers()) {
                    newHandlers.add(new CatchHandler(ch.getExceptionType(), blockIdMap.get(ch.getHandlerBlockId())));
                }
                merged.getTryRegions().add(new TryRegion(newProtected, newHandlers));
            }

            int entryTarget = blockIdMap.get(src.getBasicBlocks().get(0).getId());
            switchCases.add(new SwitchCaseEntry(idx, entryTarget));
        }

        // dispatchBlock: packed-switch selectorReg -> 各分支，默认 fall-through 到 case 0
        InstructionIR sw = InstructionIR.simple(Opcode.PACKED_SWITCH, selectorReg);
        sw.getSwitchCases().addAll(switchCases);
        dispatchBlock.addInstruction(sw);
        BasicBlock fallbackBlock = merged.createBasicBlock();
        fallbackBlock.addInstruction(InstructionIR.gotoBlock(switchCases.get(0).getTargetBlockId()));

        ImmutableMethodReference mergedRef = new ImmutableMethodReference(
                classIR.getType(), mergedName, mergedParams, retType
        );
        classIR.getMethods().add(merged);

        // 同步更新同类内所有调用点指向合并后的分发方法，同时将被合并的原方法体替换为轻量转发桩
        // （避免外部未改写调用点、invoke-range 或后端回退原始字节码的调用方触发 NoSuchMethodError）
        Set<String> mergedSigs = sigToSelector.keySet();
        for (MethodIR caller : classIR.getMethods()) {
            if (caller == merged || !caller.hasImplementation() || mergedSigs.contains(caller.getSignature())) {
                continue;
            }
            rewriteCallSites(caller, classIR.getType(), sigToSelector, mergedRef);
        }

        // 将被合并的原 private static 方法体替换为最小转发桩，原实现已完整迁入 merged 分发方法
        for (int idx = 0; idx < batch.size(); idx++) {
            replaceWithForwardingStub(batch.get(idx), mergedRef, idx);
        }
        return true;
    }

    private void replaceWithForwardingStub(MethodIR orig, MethodReference mergedRef, int selector) {
        String retType = orig.getReturnType();
        boolean wideRet = "J".equals(retType) || "D".equals(retType);
        boolean voidRet = "V".equals(retType);
        boolean objRet = !voidRet && (retType.startsWith("L") || retType.startsWith("["));

        orig.getBasicBlocks().clear();
        orig.getTryRegions().clear();

        // 直接沿用原方法的 parameterRegisters 映射，新分配独立的 selector 与返回值虚拟槽位
        List<Integer> paramRegs = new ArrayList<>(orig.getParameterRegisters());
        int selReg = orig.allocateVirtualRegister(false);
        int retReg = voidRet ? -1 : orig.allocateVirtualRegister(wideRet);

        BasicBlock bb = orig.createBasicBlock();
        bb.setEntry(true);
        bb.addInstruction(InstructionIR.constInt(selReg, selector));

        int[] callRegs = new int[paramRegs.size() + 1];
        for (int i = 0; i < paramRegs.size(); i++) {
            callRegs[i] = paramRegs.get(i);
        }
        callRegs[paramRegs.size()] = selReg;
        InstructionIR call = InstructionIR.withReference(Opcode.INVOKE_STATIC, mergedRef, callRegs);
        if (!voidRet) {
            Opcode mrOp = wideRet ? Opcode.MOVE_RESULT_WIDE
                    : (objRet ? Opcode.MOVE_RESULT_OBJECT : Opcode.MOVE_RESULT);
            call.setFusedMoveResult(new io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke(mrOp, retReg, -1));
        }
        bb.addInstruction(call);

        if (voidRet) {
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_VOID));
        } else if (wideRet) {
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_WIDE, retReg));
        } else if (objRet) {
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN_OBJECT, retReg));
        } else {
            bb.addInstruction(InstructionIR.simple(Opcode.RETURN, retReg));
        }
        orig.canonicalizeRegisterLayout();
        orig.invalidateCfg();
    }

    private void rewriteCallSites(
            MethodIR caller,
            String ownerClass,
            Map<String, Integer> sigToSelector,
            MethodReference mergedRef
    ) {
        boolean changed = false;
        for (BasicBlock bb : caller.getBasicBlocks()) {
            List<InstructionIR> instrs = bb.getInstructions();
            for (int i = 0; i < instrs.size(); i++) {
                InstructionIR instr = instrs.get(i);
                if (instr.getOpcode() != Opcode.INVOKE_STATIC || !(instr.getReference() instanceof MethodReference mr)) {
                    continue;
                }
                if (!ownerClass.equals(mr.getDefiningClass())) {
                    continue;
                }
                List<String> params = new ArrayList<>();
                for (CharSequence cs : mr.getParameterTypes()) {
                    params.add(cs.toString());
                }
                String sig = DexTypeUtils.formatMethodSignature(mr.getDefiningClass(), mr.getName(), params, mr.getReturnType());
                Integer selector = sigToSelector.get(sig);
                if (selector == null) {
                    continue;
                }
                int selReg = caller.allocateVirtualRegister(false);
                instrs.add(i, InstructionIR.constInt(selReg, selector));
                i++;
                instr.setReference(mergedRef);
                instr.getRegisters().add(selReg);
                changed = true;
            }
        }
        if (changed) {
            caller.canonicalizeRegisterLayout();
            caller.invalidateCfg();
        }
    }
}
