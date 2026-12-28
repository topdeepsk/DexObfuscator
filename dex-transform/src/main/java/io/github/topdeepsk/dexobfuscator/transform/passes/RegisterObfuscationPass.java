package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.RegisterAccess;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 阶段 9 Pass 9：寄存器混淆（RegisterObfuscationPass，固定作为流水线最后一道 Pass）。
 * 1. 对非参数单槽局部寄存器进行确定性洗牌重映射，严格保留 p0..pN 末尾对齐、宽寄存器连续配对与 range 调用连续性；
 * 2. 在死寄存器槽位注入无害常量/算术干扰写入；
 * 3. 在安全块边界插入等价自搬移（不破坏参数、宽寄存器与类型状态）。
 */
public final class RegisterObfuscationPass implements MethodPass {

    public static final String PASS_NAME = "register-obfuscation";

    @Override
    public String getName() {
        return PASS_NAME;
    }

    @Override
    public String getDescription() {
        return "寄存器混淆（末置执行）：非参数局部寄存器确定性洗牌、死槽位无害干扰写入与等价搬移";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getRegisterObfuscation());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR method, PassContext context) {
        ObfuscationConfig.PassOption opt = context.getConfig().getPasses().getRegisterObfuscation();
        DeterministicRandom rng = context.deriveRandom(PASS_NAME, method.getSignature());
        if (!rng.chance(opt.getProbability())) {
            return PassResult.unchanged();
        }

        // 先规范化寄存器布局，确保参数严格位于末尾
        method.canonicalizeRegisterLayout();
        int totalRegs = method.getRegisterCount();
        int firstParam = totalRegs - method.getParameterRegisterCount();
        int changes = 0;

        // 1. 收集不可洗牌的局部寄存器（宽寄存器对的两个槽位、range 指令涵盖的连续槽位）
        Set<Integer> pinnedLocals = new HashSet<>();
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR ins : block.getInstructions()) {
                if (ins.isRange()) {
                    for (int i = 0; i < ins.getRangeCount(); i++) {
                        pinnedLocals.add(ins.getRangeStart() + i);
                    }
                }
                for (RegisterAccess acc : ins.getRegisterAccesses()) {
                    if (acc.isWide()) {
                        pinnedLocals.add(acc.getRegister());
                        pinnedLocals.add(acc.getRegister() + 1);
                    }
                }
            }
        }

        // 2. 收集可自由洗牌的非参数单槽局部寄存器
        List<Integer> shufflable = new ArrayList<>();
        for (int r = 0; r < firstParam; r++) {
            if (!pinnedLocals.contains(r)) {
                shufflable.add(r);
            }
        }

        if (shufflable.size() >= 2) {
            List<Integer> targetOrder = new ArrayList<>(shufflable);
            Collections.shuffle(targetOrder, new java.util.Random(rng.nextLong()));
            // 若洗牌后恰好与原顺序一致，做一次循环移位确保发生真实洗牌
            if (targetOrder.equals(shufflable)) {
                Collections.rotate(targetOrder, 1);
            }

            Map<Integer, Integer> remap = new HashMap<>();
            for (int r = 0; r < totalRegs; r++) {
                remap.put(r, r);
            }
            for (int i = 0; i < shufflable.size(); i++) {
                remap.put(shufflable.get(i), targetOrder.get(i));
            }
            method.applyRegisterRemapping(remap, totalRegs);
            changes += shufflable.size();
        }

        // 3. 在安全块边界的死寄存器槽位注入无害干扰写入（若无现有死槽位，则分配一个独立死槽）
        LivenessAnalyzer.LivenessResult liveness = context.getAnalysisManager().getLiveness(method);
        int junkCount = 0;
        int maxJunk = Math.max(1, opt.getIntensity());
        int dedicatedJunkReg = -1;

        for (BasicBlock block : method.getBasicBlocks()) {
            if (junkCount >= maxJunk) {
                break;
            }
            int safeStart = block.getSafeInsertStartIndex();
            if (block.getInstructions().isEmpty() || safeStart >= block.getInstructions().size()) {
                continue;
            }
            // 在块安全起始处查找死局部寄存器
            BitSet liveAtStart = liveness.getInstructionLiveIn(block.getId(), safeStart);
            int deadReg = -1;
            for (int r = 0; r < firstParam; r++) {
                if (!pinnedLocals.contains(r) && !liveAtStart.get(r)) {
                    deadReg = r;
                    break;
                }
            }
            if (deadReg < 0) {
                if (dedicatedJunkReg < 0) {
                    dedicatedJunkReg = method.allocateVirtualRegister(false);
                }
                deadReg = dedicatedJunkReg;
            }
            // 注入无害常量加载 + 自异或/搬移干扰
            int val = rng.nextInt(1000) + 1;
            List<InstructionIR> junk = List.of(
                    InstructionIR.constInt(deadReg, val),
                    InstructionIR.simple(Opcode.MOVE, deadReg, deadReg)
            );
            block.getInstructions().addAll(safeStart, junk);
            junkCount++;
            changes++;
        }

        if (changes == 0) {
            return PassResult.unchanged();
        }
        return PassResult.changed(changes, PreservedAnalyses.preserveControlFlow(),
                "完成寄存器洗牌与死槽干扰注入，共变更 " + changes + " 处");
    }
}
