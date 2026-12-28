package io.github.topdeepsk.dexobfuscator.backend.emit;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionFormatInfo;
import io.github.topdeepsk.dexobfuscator.ir.semantics.OpcodeInfo;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Dalvik 指令合法化器（Instruction Legalizer）：
 * 1. 将越界 4-bit/8-bit 的 move / const / 2addr 指令自动升级为 /from16、/16 或 3-address 等价形式；
 * 2. 将超长分支（> 28000 code units）升级为 goto/32 或条件反转长跳板；
 * 3. 对无法直接升级编码格式的 4-bit/8-bit 超界寄存器指令（如 Format12x/22c/22s/22t/35c/23x），
 *    在方法帧底部预留低位中转槽 [0..scratch-1]，插入类型安全的 move/16 中转加载与回写序列。
 */
public final class InstructionLegalizer {

    private static final Map<Opcode, Opcode> TWO_ADDR_TO_THREE_ADDR = buildTwoAddrUpgradeMap();

    private InstructionLegalizer() {
    }

    /**
     * 对给定方法 IR 执行全套 Dalvik 指令与寄存器范围合法化。
     *
     * @param method 方法 IR
     */
    public static void legalize(MethodIR method) {
        if (!method.hasImplementation()) {
            return;
        }
        // 第一步：直接可原地升级的指令（move/const/2addr/const-string）
        upgradeDirectOpcodes(method);

        // 第二步：检查是否仍存在超出格式位宽上限的寄存器操作数（例如 v16+ 出现在 4-bit 指令或 v256+ 出现在 8-bit 指令）
        // 一旦需要上移腾出低位中转槽，至少预留 6 槽（覆盖 Dalvik 任意单条非 range 指令最大操作数宽度），
        // 防止上移后原本 <=15 的 5 参 invoke 被推入 >15 从而越界覆写低位槽之后的真实寄存器。
        int requiredLowScratch = computeRequiredLowScratchSlots(method);
        if (requiredLowScratch > 0) {
            rewriteHighRegisterOperandsWithLowScratch(method, Math.max(requiredLowScratch, 6));
        }

        // 第三步：超长方法分支合法化（goto/16、goto/32 及 if-* 条件反转长跳板）
        legalizeLongBranches(method);
        method.invalidateCfg();
    }

    private static void upgradeDirectOpcodes(MethodIR method) {
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                Opcode op = instr.getOpcode();
                List<Integer> regs = instr.getRegisters();

                // 1. move* 自动升级至 /from16 或 /16
                if ((op == Opcode.MOVE || op == Opcode.MOVE_FROM16) && regs.size() >= 2) {
                    int a = regs.get(0);
                    int b = regs.get(1);
                    if (a > 255) instr.setOpcode(Opcode.MOVE_16);
                    else if (a > 15 || b > 15) instr.setOpcode(Opcode.MOVE_FROM16);
                } else if ((op == Opcode.MOVE_WIDE || op == Opcode.MOVE_WIDE_FROM16) && regs.size() >= 2) {
                    int a = regs.get(0);
                    int b = regs.get(1);
                    if (a > 255) instr.setOpcode(Opcode.MOVE_WIDE_16);
                    else if (a > 15 || b > 15) instr.setOpcode(Opcode.MOVE_WIDE_FROM16);
                } else if ((op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16) && regs.size() >= 2) {
                    int a = regs.get(0);
                    int b = regs.get(1);
                    if (a > 255) instr.setOpcode(Opcode.MOVE_OBJECT_16);
                    else if (a > 15 || b > 15) instr.setOpcode(Opcode.MOVE_OBJECT_FROM16);
                }

                // 2. const/4 与 const/16 越界升级
                if (op == Opcode.CONST_4 && !regs.isEmpty()) {
                    int a = regs.get(0);
                    int lit = instr.getNarrowLiteral();
                    if (a > 15 || lit < -8 || lit > 7) {
                        if (lit >= Short.MIN_VALUE && lit <= Short.MAX_VALUE) {
                            instr.setOpcode(Opcode.CONST_16);
                        } else {
                            instr.setOpcode(Opcode.CONST);
                        }
                    }
                } else if (op == Opcode.CONST_16 && !regs.isEmpty()) {
                    int lit = instr.getNarrowLiteral();
                    if (lit < Short.MIN_VALUE || lit > Short.MAX_VALUE) {
                        instr.setOpcode(Opcode.CONST);
                    }
                }

                // 3. 2addr（4-bit）越界自动扩展为 3-address（8-bit Format23x）
                Opcode threeAddr = TWO_ADDR_TO_THREE_ADDR.get(op);
                if (threeAddr != null && regs.size() == 2 && (regs.get(0) > 15 || regs.get(1) > 15)) {
                    int a = regs.get(0);
                    int b = regs.get(1);
                    instr.setOpcode(threeAddr);
                    regs.clear();
                    regs.add(a);
                    regs.add(a);
                    regs.add(b);
                }

                // 4. invoke-*/filled-new-array (Format35c, 4-bit) 若参数已连续且包含 >15 寄存器则直接升级为 /range
                if (!instr.isRange() && (op == Opcode.INVOKE_VIRTUAL || op == Opcode.INVOKE_SUPER
                        || op == Opcode.INVOKE_DIRECT || op == Opcode.INVOKE_STATIC
                        || op == Opcode.INVOKE_INTERFACE || op == Opcode.FILLED_NEW_ARRAY)) {
                    boolean anyHigh = regs.stream().anyMatch(r -> r > 15);
                    if (anyHigh && isContiguousAscending(regs)) {
                        Opcode rangeOp = toRangeOpcode(op);
                        if (rangeOp != null) {
                            instr.setOpcode(rangeOp);
                            instr.setRange(true);
                            instr.setRangeStart(regs.isEmpty() ? 0 : regs.get(0));
                            instr.setRangeCount(regs.size());
                            regs.clear();
                        }
                    }
                }
            }
        }
    }

    private static int computeRequiredLowScratchSlots(MethodIR method) {
        int needed = 0;
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (!needsLowScratch(instr)) {
                    continue;
                }
                if (instr.getOpcodeInfo().getCategory() == InstructionCategory.INVOKE
                        || instr.getOpcodeInfo().getCategory() == InstructionCategory.FILLED_NEW_ARRAY) {
                    needed = Math.max(needed, instr.getRegisters().size());
                } else {
                    // 最多 3 个操作数，宽类型最多占 2 槽，保守最多需要 6 槽
                    int slots = 0;
                    OpcodeInfo info = instr.getOpcodeInfo();
                    int n = instr.getRegisters().size();
                    if (n >= 1) slots += info.isRegisterAWide() ? 2 : 1;
                    if (n >= 2) slots += info.isRegisterBWide() ? 2 : 1;
                    if (n >= 3) slots += info.isRegisterCWide() ? 2 : 1;
                    needed = Math.max(needed, Math.min(6, slots));
                }
            }
        }
        return needed;
    }

    private static boolean needsLowScratch(InstructionIR instr) {
        if (instr.isRange()) {
            return false;
        }
        OpcodeInfo info = instr.getOpcodeInfo();
        InstructionFormatInfo fmt = info.getFormatInfo();
        List<Integer> regs = instr.getRegisters();
        if (info.getCategory() == InstructionCategory.INVOKE || info.getCategory() == InstructionCategory.FILLED_NEW_ARRAY) {
            for (int r : regs) {
                if (r > 15) return true;
            }
            return false;
        }
        if (regs.size() >= 1 && fmt.maxRegisterValueA() >= 0 && regs.get(0) > fmt.maxRegisterValueA()) {
            return true;
        }
        if (regs.size() >= 2 && fmt.maxRegisterValueB() >= 0 && regs.get(1) > fmt.maxRegisterValueB()) {
            return true;
        }
        if (regs.size() >= 3 && fmt.maxRegisterValueC() >= 0 && regs.get(2) > fmt.maxRegisterValueC()) {
            return true;
        }
        if (instr.hasFusedMoveResult() && instr.getFusedMoveResult().getResultRegister() > 255) {
            return true;
        }
        return false;
    }

    /**
     * 在帧底部 [0..scratchCount-1] 预留安全低位中转槽，将所有原有寄存器统一上移 +scratchCount
     * （保持参数末尾对齐、宽寄存器连续性与 invoke-range 连续性），随后对超界指令插入 move/16 中转。
     */
    private static void rewriteHighRegisterOperandsWithLowScratch(MethodIR method, int scratchCount) {
        TypeAnalysisResult origTypes = new TypeAnalyzer(null).analyzeOnIR(method);

        // 1. 整体上移所有已有寄存器编号 +scratchCount，空出 [0..scratchCount-1] 作低位中转槽
        Map<Integer, Integer> shiftMap = new LinkedHashMap<>();
        int oldTotal = method.getTotalVirtualRegisterSpace();
        for (int r = 0; r < oldTotal; r++) {
            shiftMap.put(r, r + scratchCount);
        }
        method.applyRegisterRemapping(shiftMap, oldTotal + scratchCount);
        // 上移后再次原地升级可直接扩容的指令（如 const/4 -> const/16、move -> move/from16、2addr -> 3addr）
        upgradeDirectOpcodes(method);

        // 2. 逐条检查超界指令并插入低位中转（严格保证不破坏 move-exception 首指令与 FusedInvoke）
        for (BasicBlock block : method.getBasicBlocks()) {
            List<InstructionIR> rewritten = new ArrayList<>(block.getInstructions().size());
            for (int idx = 0; idx < block.getInstructions().size(); idx++) {
                InstructionIR instr = block.getInstructions().get(idx);
                TypeEnvironment preEnv = origTypes.getPreInstructionTypes(block.getId(), idx);
                if (!needsLowScratch(instr)) {
                    rewritten.add(instr);
                    continue;
                }

                OpcodeInfo info = instr.getOpcodeInfo();
                InstructionCategory cat = info.getCategory();
                List<Integer> regs = instr.getRegisters();

                if (cat == InstructionCategory.INVOKE || cat == InstructionCategory.FILLED_NEW_ARRAY) {
                    // 按方法签名/数组元素类型精确区分 32位基本类型 / 64位宽类型 / 引用类型，将实参搬入低位 [0..n-1]
                    List<SlotKind> slotKinds = resolveInvokeOrArraySlotKinds(instr, preEnv, scratchCount);
                    int i = 0;
                    while (i < regs.size()) {
                        SlotKind kind = i < slotKinds.size() ? slotKinds.get(i) : SlotKind.PRIM32;
                        int origShifted = regs.get(i);
                        if (kind == SlotKind.WIDE && i + 1 < regs.size()) {
                            rewritten.add(InstructionIR.simple(Opcode.MOVE_WIDE_16, i, origShifted));
                            regs.set(i, i);
                            regs.set(i + 1, i + 1);
                            i += 2;
                        } else {
                            Opcode mv = (kind == SlotKind.OBJECT) ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16;
                            rewritten.add(InstructionIR.simple(mv, i, origShifted));
                            regs.set(i, i);
                            i += 1;
                        }
                    }
                    int fusedWriteBackReg = -1;
                    Opcode fusedWriteBackMove = null;
                    if (instr.hasFusedMoveResult() && instr.getFusedMoveResult().getResultRegister() > 255) {
                        fusedWriteBackReg = instr.getFusedMoveResult().getResultRegister();
                        Opcode mrOp = instr.getFusedMoveResult().getMoveResultOpcode();
                        fusedWriteBackMove = mrOp == Opcode.MOVE_RESULT_WIDE ? Opcode.MOVE_WIDE_16
                                : (mrOp == Opcode.MOVE_RESULT_OBJECT ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16);
                        instr.getFusedMoveResult().setResultRegister(0);
                    }
                    rewritten.add(instr);
                    if (fusedWriteBackReg >= 0) {
                        rewritten.add(InstructionIR.simple(fusedWriteBackMove, fusedWriteBackReg, 0));
                    }
                    continue;
                }

                // 处理 move-exception（必须位于块首，绝不能在其前插入指令，只可在其后把低位槽拷回高寄存器）
                if (instr.getOpcode() == Opcode.MOVE_EXCEPTION && !regs.isEmpty() && regs.get(0) > 255) {
                    int targetReg = regs.get(0);
                    regs.set(0, 0);
                    rewritten.add(instr);
                    rewritten.add(InstructionIR.simple(Opcode.MOVE_OBJECT_16, targetReg, 0));
                    continue;
                }

                // 通用 1/2/3 寄存器指令低位中转
                int cursor = 0;
                int savedWriteBackReg = -1;
                int savedWriteBackScratch = -1;
                boolean savedWriteBackWide = false;
                boolean savedWriteBackObj = false;

                InstructionFormatInfo fmt = info.getFormatInfo();
                for (int opIdx = 0; opIdx < regs.size(); opIdx++) {
                    int limit = opIdx == 0 ? fmt.maxRegisterValueA()
                            : (opIdx == 1 ? fmt.maxRegisterValueB() : fmt.maxRegisterValueC());
                    int reg = regs.get(opIdx);
                    if (limit >= 0 && reg > limit) {
                        boolean wide = (opIdx == 0 && info.isRegisterAWide())
                                || (opIdx == 1 && info.isRegisterBWide())
                                || (opIdx == 2 && info.isRegisterCWide());
                        boolean isRead = (opIdx > 0) || info.readsRegisterA();
                        boolean isWrite = (opIdx == 0) && info.setsRegisterA();
                        boolean isObj = isObjectOperand(instr.getOpcode(), opIdx, isRead, preEnv, reg - scratchCount);

                        int slot = cursor;
                        cursor += wide ? 2 : 1;
                        if (isRead) {
                            Opcode mv = wide ? Opcode.MOVE_WIDE_16 : (isObj ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16);
                            rewritten.add(InstructionIR.simple(mv, slot, reg));
                        }
                        regs.set(opIdx, slot);
                        if (isWrite) {
                            savedWriteBackReg = reg;
                            savedWriteBackScratch = slot;
                            savedWriteBackWide = wide;
                            savedWriteBackObj = isObj;
                        }
                    }
                }

                // 若 FusedInvoke 的 move-result 目标超 255，同样先落到低位再拷回
                int fusedWriteBackReg = -1;
                Opcode fusedWriteBackMove = null;
                if (instr.hasFusedMoveResult() && instr.getFusedMoveResult().getResultRegister() > 255) {
                    fusedWriteBackReg = instr.getFusedMoveResult().getResultRegister();
                    Opcode mrOp = instr.getFusedMoveResult().getMoveResultOpcode();
                    fusedWriteBackMove = mrOp == Opcode.MOVE_RESULT_WIDE ? Opcode.MOVE_WIDE_16
                            : (mrOp == Opcode.MOVE_RESULT_OBJECT ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16);
                    instr.getFusedMoveResult().setResultRegister(0);
                }

                rewritten.add(instr);
                if (savedWriteBackReg >= 0) {
                    Opcode mv = savedWriteBackWide ? Opcode.MOVE_WIDE_16
                            : (savedWriteBackObj ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16);
                    rewritten.add(InstructionIR.simple(mv, savedWriteBackReg, savedWriteBackScratch));
                }
                if (fusedWriteBackReg >= 0) {
                    rewritten.add(InstructionIR.simple(fusedWriteBackMove, fusedWriteBackReg, 0));
                }
            }
            block.getInstructions().clear();
            block.getInstructions().addAll(rewritten);
        }
    }

    private static void legalizeLongBranches(MethodIR method) {
        List<BasicBlock> blocks = method.getBasicBlocks();
        Map<Integer, Integer> estBlockOffset = new LinkedHashMap<>();
        int offset = 0;
        for (BasicBlock b : blocks) {
            estBlockOffset.put(b.getId(), offset);
            for (InstructionIR instr : b.getInstructions()) {
                offset += Math.max(2, instr.getOpcodeInfo().getFormatInfo().getCodeUnits());
                if (instr.hasFusedMoveResult()) {
                    offset += 1;
                }
            }
        }

        List<BasicBlock> newBlocks = new ArrayList<>();
        for (int i = 0; i < blocks.size(); i++) {
            BasicBlock block = blocks.get(i);
            newBlocks.add(block);
            InstructionIR last = block.getLastInstruction();
            if (last == null) continue;

            InstructionCategory cat = last.getOpcodeInfo().getCategory();
            if (cat == InstructionCategory.GOTO) {
                int srcOff = estBlockOffset.getOrDefault(block.getId(), 0);
                int dstOff = estBlockOffset.getOrDefault(last.getBranchTargetBlockId(), 0);
                int dist = Math.abs(dstOff - srcOff);
                last.setOpcode(BranchLayout.selectGotoOpcode(dist));
            } else if (cat == InstructionCategory.CONDITIONAL_BRANCH) {
                int srcOff = estBlockOffset.getOrDefault(block.getId(), 0);
                int dstOff = estBlockOffset.getOrDefault(last.getBranchTargetBlockId(), 0);
                int dist = Math.abs(dstOff - srcOff);
                if (BranchLayout.needsLongBranchTrampoline(dist)) {
                    // 插入条件反转 + goto/32 长跳板基本块
                    BasicBlock nextBlock = (i + 1 < blocks.size()) ? blocks.get(i + 1) : null;
                    int originalTarget = last.getBranchTargetBlockId();
                    BasicBlock trampoline = new BasicBlock(nextFreeBlockId(method, newBlocks), -1);
                    InstructionIR longGoto = new InstructionIR(method.allocateInstructionId(), -1, Opcode.GOTO_32);
                    longGoto.setBranchTargetBlockId(originalTarget);
                    trampoline.addInstruction(longGoto);

                    if (nextBlock != null) {
                        last.setOpcode(BranchLayout.invertCondition(last.getOpcode()));
                        last.setBranchTargetBlockId(nextBlock.getId());
                        newBlocks.add(trampoline);
                    }
                }
            }
        }
        if (newBlocks.size() != blocks.size()) {
            blocks.clear();
            blocks.addAll(newBlocks);
        }
    }

    private static int nextFreeBlockId(MethodIR method, List<BasicBlock> extra) {
        int max = 0;
        for (BasicBlock b : method.getBasicBlocks()) max = Math.max(max, b.getId());
        for (BasicBlock b : extra) max = Math.max(max, b.getId());
        return max + 1;
    }

    private enum SlotKind {
        PRIM32,
        WIDE,
        OBJECT
    }

    private static List<SlotKind> resolveInvokeOrArraySlotKinds(
            InstructionIR instr, TypeEnvironment preEnv, int scratchCount) {
        List<Integer> regs = instr.getRegisters();
        List<SlotKind> kinds = new ArrayList<>(regs.size());
        Opcode op = instr.getOpcode();

        if (instr.getOpcodeInfo().getCategory() == InstructionCategory.FILLED_NEW_ARRAY) {
            boolean elemIsObj = false;
            if (instr.getReference() instanceof TypeReference tr) {
                String desc = tr.getType();
                elemIsObj = desc.startsWith("[L") || desc.startsWith("[[");
            }
            for (int i = 0; i < regs.size(); i++) {
                kinds.add(elemIsObj ? SlotKind.OBJECT : SlotKind.PRIM32);
            }
            return kinds;
        }

        if (instr.getReference() instanceof MethodReference mr) {
            if (op != Opcode.INVOKE_STATIC && op != Opcode.INVOKE_CUSTOM) {
                kinds.add(SlotKind.OBJECT); // this 指针
            }
            for (CharSequence p : mr.getParameterTypes()) {
                String desc = p.toString();
                if ("J".equals(desc) || "D".equals(desc)) {
                    kinds.add(SlotKind.WIDE);
                    kinds.add(SlotKind.WIDE);
                } else if (desc.startsWith("L") || desc.startsWith("[")) {
                    kinds.add(SlotKind.OBJECT);
                } else {
                    kinds.add(SlotKind.PRIM32);
                }
            }
            if (kinds.size() == regs.size()) {
                return kinds;
            }
            kinds.clear();
        }

        // 兜底：当无法从方法引用解析时，根据 preEnv 类型状态判断
        int i = 0;
        while (i < regs.size()) {
            int origReg = regs.get(i) - scratchCount;
            TypeState st = (preEnv != null && origReg >= 0 && origReg < preEnv.size()) ? preEnv.get(origReg) : null;
            if (st != null && st.isWideLow() && i + 1 < regs.size()) {
                kinds.add(SlotKind.WIDE);
                kinds.add(SlotKind.WIDE);
                i += 2;
            } else if (st != null && (st.getKind() == TypeState.Kind.REFERENCE
                    || st.getKind() == TypeState.Kind.NULL || st.isUninitialized())) {
                kinds.add(SlotKind.OBJECT);
                i += 1;
            } else {
                kinds.add(SlotKind.PRIM32);
                i += 1;
            }
        }
        return kinds;
    }

    private static boolean isObjectOperand(
            Opcode op, int opIdx, boolean isRead, TypeEnvironment preEnv, int origReg) {
        String n = op.name;
        // 1. 仅写入目标（opIdx == 0 && !isRead）：绝不查阅 preEnv（那是覆写前的旧类型），严格按指令语义判定
        if (opIdx == 0 && !isRead) {
            return op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16 || op == Opcode.MOVE_OBJECT_16
                    || op == Opcode.MOVE_RESULT_OBJECT || op == Opcode.MOVE_EXCEPTION
                    || op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO || op == Opcode.CONST_CLASS
                    || op == Opcode.NEW_INSTANCE || op == Opcode.NEW_ARRAY
                    || op == Opcode.AGET_OBJECT || op == Opcode.IGET_OBJECT || op == Opcode.SGET_OBJECT;
        }

        // 2. 精确按操作数位置判定引用操作数（避免将 new-array 长度、aget/aput 下标误判为引用）
        if (op == Opcode.AGET_OBJECT || op == Opcode.APUT_OBJECT) {
            return opIdx == 0 || opIdx == 1; // opIdx == 2 为数组 int 下标
        }
        if (op == Opcode.IGET_OBJECT || op == Opcode.IPUT_OBJECT) {
            return opIdx == 0 || opIdx == 1;
        }
        if (op == Opcode.SGET_OBJECT || op == Opcode.SPUT_OBJECT
                || op == Opcode.RETURN_OBJECT || op == Opcode.CHECK_CAST
                || op == Opcode.THROW || op == Opcode.MONITOR_ENTER || op == Opcode.MONITOR_EXIT
                || op == Opcode.FILL_ARRAY_DATA) {
            return opIdx == 0;
        }
        if (op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16 || op == Opcode.MOVE_OBJECT_16) {
            return true;
        }
        if (op == Opcode.NEW_ARRAY) {
            return opIdx == 0; // opIdx == 1 为数组 int 长度
        }
        if (opIdx == 1 && (n.startsWith("iget") || n.startsWith("iput") || n.startsWith("aget")
                || n.startsWith("aput") || op == Opcode.ARRAY_LENGTH || op == Opcode.INSTANCE_OF)) {
            return true;
        }
        // 3. 多态比较指令（if-eq / if-ne / if-eqz / if-nez）：依据 preEnv 判定是否为引用
        if (op == Opcode.IF_EQ || op == Opcode.IF_NE || op == Opcode.IF_EQZ || op == Opcode.IF_NEZ) {
            if (preEnv != null && origReg >= 0 && origReg < preEnv.size()) {
                TypeState st = preEnv.get(origReg);
                return st.getKind() == TypeState.Kind.REFERENCE || st.getKind() == TypeState.Kind.NULL
                        || st.isUninitialized();
            }
        }
        return false;
    }

    private static boolean isContiguousAscending(List<Integer> regs) {
        for (int i = 1; i < regs.size(); i++) {
            if (regs.get(i) != regs.get(i - 1) + 1) return false;
        }
        return true;
    }

    private static Opcode toRangeOpcode(Opcode op) {
        return switch (op) {
            case INVOKE_VIRTUAL -> Opcode.INVOKE_VIRTUAL_RANGE;
            case INVOKE_SUPER -> Opcode.INVOKE_SUPER_RANGE;
            case INVOKE_DIRECT -> Opcode.INVOKE_DIRECT_RANGE;
            case INVOKE_STATIC -> Opcode.INVOKE_STATIC_RANGE;
            case INVOKE_INTERFACE -> Opcode.INVOKE_INTERFACE_RANGE;
            case FILLED_NEW_ARRAY -> Opcode.FILLED_NEW_ARRAY_RANGE;
            default -> null;
        };
    }

    private static Map<Opcode, Opcode> buildTwoAddrUpgradeMap() {
        Map<Opcode, Opcode> m = new LinkedHashMap<>();
        m.put(Opcode.ADD_INT_2ADDR, Opcode.ADD_INT);
        m.put(Opcode.SUB_INT_2ADDR, Opcode.SUB_INT);
        m.put(Opcode.MUL_INT_2ADDR, Opcode.MUL_INT);
        m.put(Opcode.DIV_INT_2ADDR, Opcode.DIV_INT);
        m.put(Opcode.REM_INT_2ADDR, Opcode.REM_INT);
        m.put(Opcode.AND_INT_2ADDR, Opcode.AND_INT);
        m.put(Opcode.OR_INT_2ADDR, Opcode.OR_INT);
        m.put(Opcode.XOR_INT_2ADDR, Opcode.XOR_INT);
        m.put(Opcode.SHL_INT_2ADDR, Opcode.SHL_INT);
        m.put(Opcode.SHR_INT_2ADDR, Opcode.SHR_INT);
        m.put(Opcode.USHR_INT_2ADDR, Opcode.USHR_INT);
        m.put(Opcode.ADD_LONG_2ADDR, Opcode.ADD_LONG);
        m.put(Opcode.SUB_LONG_2ADDR, Opcode.SUB_LONG);
        m.put(Opcode.MUL_LONG_2ADDR, Opcode.MUL_LONG);
        m.put(Opcode.DIV_LONG_2ADDR, Opcode.DIV_LONG);
        m.put(Opcode.REM_LONG_2ADDR, Opcode.REM_LONG);
        m.put(Opcode.AND_LONG_2ADDR, Opcode.AND_LONG);
        m.put(Opcode.OR_LONG_2ADDR, Opcode.OR_LONG);
        m.put(Opcode.XOR_LONG_2ADDR, Opcode.XOR_LONG);
        m.put(Opcode.SHL_LONG_2ADDR, Opcode.SHL_LONG);
        m.put(Opcode.SHR_LONG_2ADDR, Opcode.SHR_LONG);
        m.put(Opcode.USHR_LONG_2ADDR, Opcode.USHR_LONG);
        m.put(Opcode.ADD_FLOAT_2ADDR, Opcode.ADD_FLOAT);
        m.put(Opcode.SUB_FLOAT_2ADDR, Opcode.SUB_FLOAT);
        m.put(Opcode.MUL_FLOAT_2ADDR, Opcode.MUL_FLOAT);
        m.put(Opcode.DIV_FLOAT_2ADDR, Opcode.DIV_FLOAT);
        m.put(Opcode.REM_FLOAT_2ADDR, Opcode.REM_FLOAT);
        m.put(Opcode.ADD_DOUBLE_2ADDR, Opcode.ADD_DOUBLE);
        m.put(Opcode.SUB_DOUBLE_2ADDR, Opcode.SUB_DOUBLE);
        m.put(Opcode.MUL_DOUBLE_2ADDR, Opcode.MUL_DOUBLE);
        m.put(Opcode.DIV_DOUBLE_2ADDR, Opcode.DIV_DOUBLE);
        m.put(Opcode.REM_DOUBLE_2ADDR, Opcode.REM_DOUBLE);
        return m;
    }
}
