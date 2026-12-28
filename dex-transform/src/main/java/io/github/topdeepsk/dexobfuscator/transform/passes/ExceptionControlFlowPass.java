package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.analysis.monitor.MonitorAnalyzer;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 阶段 9 Pass 8：异常控制流混淆（ExceptionControlFlowPass）。
 * 利用 LoopAnalyzer 避开高频循环、利用 MonitorAnalyzer 保护同步锁平衡，
 * 注入无栈追踪单例自定义异常 throw 与精准 TryRegion/CatchHandler 路由，
 * 严格保证 move-exception 位于 catch 块首指令且不破坏 FusedInvoke。
 */
public final class ExceptionControlFlowPass implements MethodPass {

    public static final String PASS_NAME = "exception-control-flow";

    @Override
    public String getName() {
        return PASS_NAME;
    }

    @Override
    public String getDescription() {
        return "异常控制流混淆：注入无栈单例异常 throw 与精准 TryRegion/CatchHandler 跳转路由";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getExceptionControlFlow());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR method, PassContext context) {
        ObfuscationConfig.PassOption opt = context.getConfig().getPasses().getExceptionControlFlow();
        DeterministicRandom rng = context.deriveRandom(PASS_NAME, method.getSignature());

        // 避开构造方法与已有同步锁的方法，确保未初始化 this 与 monitor-enter/exit 绝对平衡
        if (method.isConstructor()) {
            return PassResult.unchanged();
        }
        MonitorAnalyzer.MonitorAnalysisResult monRes = MonitorAnalyzer.analyze(method);
        if (monRes.hasMonitors()) {
            return PassResult.unchanged();
        }

        LoopNestTree loops = context.getAnalysisManager().getLoopNestTree(method);
        int intensity = Math.max(1, opt.getIntensity());
        int maxInjections = Math.max(1, intensity * 2);

        Set<Integer> existingTryBlocks = collectTryBlockIds(method);
        FieldReference excField = context.getSyntheticInjector().ensureStacklessException();
        String excType = context.getSyntheticInjector().getStacklessExceptionType();

        // 检测方法是否含 switch 分发器（如刚被控制流平坦化），若是则允许对少量 depth=1 的 GOTO 回边做异常路由耦合
        boolean hasSwitchDispatcher = false;
        for (BasicBlock b : method.getBasicBlocks()) {
            for (InstructionIR ins : b.getInstructions()) {
                Opcode op = ins.getOpcode();
                if (op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
                    hasSwitchDispatcher = true;
                    break;
                }
            }
            if (hasSwitchDispatcher) {
                break;
            }
        }

        List<BasicBlock> snapshot = new ArrayList<>(method.getBasicBlocks());
        int injected = 0;
        int cffEdgeInjected = 0;
        int maxCffEdges = intensity >= 2 ? Math.min(2, intensity) : 0;

        for (BasicBlock block : snapshot) {
            if (injected >= maxInjections) {
                break;
            }
            if (block.isCatchHandler()) {
                continue;
            }
            // 收集原块所属的外层 TryRegion（跳过已被 ControlFlowSignal 精准包裹的块，避免无意义嵌套）
            List<TryRegion> outerRegions = new ArrayList<>();
            boolean insideSignalTry = false;
            for (TryRegion tr : method.getTryRegions()) {
                if (tr.getProtectedBlockIds().contains(block.getId())) {
                    if (tr.getHandlers().size() == 1
                            && excType.equals(tr.getHandlers().get(0).getExceptionType())) {
                        insideSignalTry = true;
                        break;
                    }
                    outerRegions.add(tr);
                }
            }
            if (insideSignalTry) {
                continue;
            }
            int depth = loops.getLoopDepth(block.getId());
            List<InstructionIR> instrs = block.getInstructions();

            // 高强度 + CFF 耦合：将平坦化块尾部的真实状态转移指令与回边一并迁入 catch 块执行，彻底杜绝空 catch {}
            if (hasSwitchDispatcher && depth == 1 && cffEdgeInjected < maxCffEdges && !instrs.isEmpty()) {
                int safeStart = block.getSafeInsertStartIndex();
                InstructionIR last = instrs.get(instrs.size() - 1);
                Opcode lastOp = last.getOpcode();
                if ((lastOp == Opcode.GOTO || lastOp == Opcode.GOTO_16 || lastOp == Opcode.GOTO_32)
                        && (instrs.size() - safeStart) >= 3
                        && rng.chance(opt.getProbability())) {
                    int splitIdx = Math.max(safeStart + 1, instrs.size() - 3);
                    List<InstructionIR> suffix = new ArrayList<>(instrs.subList(splitIdx, instrs.size()));
                    instrs.subList(splitIdx, instrs.size()).clear();

                    BasicBlock throwBlock = method.createBasicBlock();
                    int excReg = method.allocateVirtualRegister(false);
                    throwBlock.addInstruction(InstructionIR.withReference(Opcode.SGET_OBJECT, excField, excReg));
                    throwBlock.addInstruction(InstructionIR.simple(Opcode.THROW, excReg));

                    BasicBlock catchBlock = method.createBasicBlock();
                    catchBlock.setCatchHandler(true);
                    int caughtReg = method.allocateVirtualRegister(false);
                    catchBlock.addInstruction(InstructionIR.simple(Opcode.MOVE_EXCEPTION, caughtReg));
                    catchBlock.getInstructions().addAll(suffix);

                    instrs.add(InstructionIR.gotoBlock(throwBlock.getId()));
                    // throwBlock 仅归属最内层 ControlFlowSignal 的精准 TryRegion（绝不加入外层 catch (Exception)）
                    method.getTryRegions().add(new TryRegion(
                            Set.of(throwBlock.getId()),
                            List.of(new CatchHandler(excType, catchBlock.getId()))
                    ));
                    // catchBlock 继承原块所属的外层 TryRegion，确保后缀中的业务异常仍被外层捕获
                    for (TryRegion outer : outerRegions) {
                        outer.getProtectedBlockIds().add(catchBlock.getId());
                    }
                    cffEdgeInjected++;
                    injected++;
                    continue;
                }
            }

            // 非 CFF 场景严格避开循环内（depth >= 1），防止异常路径引入热点循环性能回退
            if (depth > 0) {
                continue;
            }
            int safeStart = block.getSafeInsertStartIndex();
            if (instrs.size() - safeStart < 2) {
                continue;
            }
            if (!rng.chance(opt.getProbability())) {
                continue;
            }

            // 选取安全切分点（绝不拆断 FusedInvoke，因为 FusedInvoke 已内聚于单条 InstructionIR）
            int splitIdx = safeStart + Math.max(1, (instrs.size() - safeStart) / 2);
            if (splitIdx >= instrs.size()) {
                continue;
            }

            // 拆分：原 block 保留前缀并跳转到 throwBlock；catchBlock 以 move-exception 为首指令承接后缀
            List<InstructionIR> suffix = new ArrayList<>(instrs.subList(splitIdx, instrs.size()));
            instrs.subList(splitIdx, instrs.size()).clear();

            BasicBlock throwBlock = method.createBasicBlock();
            int excReg = method.allocateVirtualRegister(false);
            throwBlock.addInstruction(InstructionIR.withReference(Opcode.SGET_OBJECT, excField, excReg));
            throwBlock.addInstruction(InstructionIR.simple(Opcode.THROW, excReg));

            BasicBlock catchBlock = method.createBasicBlock();
            catchBlock.setCatchHandler(true);
            int caughtReg = method.allocateVirtualRegister(false);
            // 硬性不变量 5：move-exception 必须位于 catch 块第一条指令
            catchBlock.addInstruction(InstructionIR.simple(Opcode.MOVE_EXCEPTION, caughtReg));
            catchBlock.getInstructions().addAll(suffix);

            // 原 block 末尾显式跳转到 throwBlock
            instrs.add(InstructionIR.gotoBlock(throwBlock.getId()));

            // 将 catchBlock 调整至紧邻原 block 之后（即原 nextBlock 之前），确保 suffix 末尾的直落或条件分支目标严格保持不变；
            // throwBlock 以 throw 终结指令收尾，留在末尾绝不发生越界直落。
            insertBlockAfter(method, block, catchBlock);

            // 注册精准单块 TryRegion，仅捕获合成无栈异常类型（throwBlock 不进入外层 TryRegion，绝不被外层误捕获）
            TryRegion tryRegion = new TryRegion(
                    Set.of(throwBlock.getId()),
                    List.of(new CatchHandler(excType, catchBlock.getId()))
            );
            method.getTryRegions().add(tryRegion);
            // catchBlock 继承原块所属的外层 TryRegion，确保后缀里的业务异常照常被外层 catch 捕获
            for (TryRegion outer : outerRegions) {
                outer.getProtectedBlockIds().add(catchBlock.getId());
            }

            injected++;
        }

        if (injected == 0) {
            return PassResult.unchanged();
        }
        method.invalidateCfg();
        return PassResult.changed(injected, PreservedAnalyses.none(),
                "注入 " + injected + " 处无栈异常控制流路由");
    }

    private Set<Integer> collectTryBlockIds(MethodIR method) {
        Set<Integer> ids = new HashSet<>();
        for (TryRegion tr : method.getTryRegions()) {
            ids.addAll(tr.getProtectedBlockIds());
        }
        return ids;
    }

    private void insertBlockAfter(MethodIR method, BasicBlock anchor, BasicBlock toMove) {
        List<BasicBlock> blocks = method.getBasicBlocks();
        blocks.remove(toMove);
        int idx = blocks.indexOf(anchor);
        if (idx >= 0 && idx + 1 <= blocks.size()) {
            blocks.add(idx + 1, toMove);
        } else {
            blocks.add(toMove);
        }
    }
}
