package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import io.github.topdeepsk.dexobfuscator.analysis.liveness.LivenessAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.analysis.monitor.MonitorAnalyzer;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeAnalysisResult;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeEnvironment;
import io.github.topdeepsk.dexobfuscator.analysis.type.TypeState;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.CatchHandler;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.model.SwitchCaseEntry;
import io.github.topdeepsk.dexobfuscator.ir.model.TryRegion;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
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
        List<SplitSite> sites = new ArrayList<>();
        int cffEdgeCount = 0;
        int maxCffEdges = intensity >= 2 ? Math.min(2, intensity) : 0;

        for (BasicBlock block : snapshot) {
            if (sites.size() >= maxInjections) {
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

            // 高强度 + CFF 耦合：将平坦化块尾部的真实状态转移指令与回边一并迁入 catch/hub 路由执行，彻底杜绝空 catch {}
            if (hasSwitchDispatcher && depth == 1 && cffEdgeCount < maxCffEdges && !instrs.isEmpty()) {
                int safeStart = block.getSafeInsertStartIndex();
                InstructionIR last = instrs.get(instrs.size() - 1);
                Opcode lastOp = last.getOpcode();
                if ((lastOp == Opcode.GOTO || lastOp == Opcode.GOTO_16 || lastOp == Opcode.GOTO_32)
                        && (instrs.size() - safeStart) >= 3
                        && rng.chance(opt.getProbability())) {
                    int splitIdx = Math.max(safeStart + 1, instrs.size() - 3);
                    sites.add(new SplitSite(block, splitIdx, true, outerRegions));
                    cffEdgeCount++;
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
            sites.add(new SplitSite(block, splitIdx, false, outerRegions));
        }

        if (sites.isEmpty()) {
            return PassResult.unchanged();
        }

        // V8 反反编译：高强度且存在 >= 2 处非外层 try 保护的切分点时，筛选类型完全兼容的站点汇聚到同一个
        // Shared Catch Dispatcher Hub（单 catch + sparse-switch 多路分发），破坏反编译器的 try/catch 块还原。
        List<SplitSite> hubSites = List.of();
        if (intensity >= 2) {
            List<SplitSite> noOuterTrySites = new ArrayList<>();
            for (SplitSite s : sites) {
                if (s.outerRegions.isEmpty()) {
                    noOuterTrySites.add(s);
                }
            }
            if (noOuterTrySites.size() >= 2) {
                TypeAnalysisResult typeRes = context.getAnalysisManager().getTypeAnalysis(method);
                LivenessAnalyzer.LivenessResult liveness = context.getAnalysisManager().getLiveness(method);
                if (!typeRes.hasConflicts()) {
                    hubSites = selectCompatibleHubSites(noOuterTrySites, typeRes, liveness);
                }
            }
        }

        Set<SplitSite> hubSiteSet = new HashSet<>(hubSites);
        int injected = 0;

        // 1. 若成功筛选出 >= 2 个类型兼容站点，构建共享异常分发中心（Shared Catch Dispatcher Hub）
        if (hubSites.size() >= 2) {
            int routeReg = method.allocateVirtualRegister(false);
            int caughtReg = method.allocateVirtualRegister(false);
            BasicBlock sharedCatchHub = method.createBasicBlock();
            sharedCatchHub.setCatchHandler(true);
            BasicBlock hubFallback = method.createBasicBlock();

            // 硬性不变量 5：move-exception 必须位于共享 catch 块第一条指令
            sharedCatchHub.addInstruction(InstructionIR.simple(Opcode.MOVE_EXCEPTION, caughtReg));
            InstructionIR hubSwitch = InstructionIR.simple(Opcode.SPARSE_SWITCH, routeReg);
            List<SwitchCaseEntry> hubCases = new ArrayList<>();
            Set<Integer> hubThrowBlockIds = new HashSet<>();
            Set<Integer> usedRouteKeys = new HashSet<>();

            for (SplitSite site : hubSites) {
                List<InstructionIR> instrs = site.block.getInstructions();
                List<InstructionIR> suffix = new ArrayList<>(instrs.subList(site.splitIdx, instrs.size()));
                instrs.subList(site.splitIdx, instrs.size()).clear();

                int routeKey;
                do {
                    routeKey = rng.nextInt();
                } while (!usedRouteKeys.add(routeKey));

                BasicBlock throwBlock = method.createBasicBlock();
                int excReg = method.allocateVirtualRegister(false);
                // 先写路由键再抛异常，确保 throwBlock 内任何可能抛异常的指令前 routeReg 均已合法初始化为 int
                throwBlock.addInstruction(InstructionIR.constInt(routeReg, routeKey));
                throwBlock.addInstruction(InstructionIR.withReference(Opcode.SGET_OBJECT, excField, excReg));
                throwBlock.addInstruction(InstructionIR.simple(Opcode.THROW, excReg));

                BasicBlock resumeBlock = method.createBasicBlock();
                resumeBlock.getInstructions().addAll(suffix);

                instrs.add(InstructionIR.gotoBlock(throwBlock.getId()));
                if (!site.isCffEdge) {
                    // 将 resumeBlock 紧邻原 block 之后，严格保持 suffix 末尾直落或条件分支语义不变
                    insertBlockAfter(method, site.block, resumeBlock);
                }

                hubCases.add(new SwitchCaseEntry(routeKey, resumeBlock.getId()));
                hubThrowBlockIds.add(throwBlock.getId());
                injected++;
            }

            hubCases.sort(Comparator.comparingInt(SwitchCaseEntry::getKey));
            hubSwitch.getSwitchCases().addAll(hubCases);
            sharedCatchHub.addInstruction(hubSwitch);
            hubFallback.addInstruction(InstructionIR.simple(Opcode.THROW, caughtReg));
            insertBlockAfter(method, sharedCatchHub, hubFallback);

            method.getTryRegions().add(new TryRegion(
                    hubThrowBlockIds,
                    List.of(new CatchHandler(excType, sharedCatchHub.getId()))
            ));
        }

        // 2. 其余站点（位于外层 TryRegion 内或类型不兼容共享合流）继续采用独立精准单块 TryRegion
        for (SplitSite site : sites) {
            if (hubSiteSet.contains(site)) {
                continue;
            }
            List<InstructionIR> instrs = site.block.getInstructions();
            List<InstructionIR> suffix = new ArrayList<>(instrs.subList(site.splitIdx, instrs.size()));
            instrs.subList(site.splitIdx, instrs.size()).clear();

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

            instrs.add(InstructionIR.gotoBlock(throwBlock.getId()));
            if (!site.isCffEdge) {
                insertBlockAfter(method, site.block, catchBlock);
            }

            // 注册精准单块 TryRegion，仅捕获合成无栈异常类型（throwBlock 不进入外层 TryRegion，绝不被外层误捕获）
            method.getTryRegions().add(new TryRegion(
                    Set.of(throwBlock.getId()),
                    List.of(new CatchHandler(excType, catchBlock.getId()))
            ));
            // catchBlock 继承原块所属的外层 TryRegion，确保后缀里的业务异常照常被外层 catch 捕获
            for (TryRegion outer : site.outerRegions) {
                outer.getProtectedBlockIds().add(catchBlock.getId());
            }
            injected++;
        }

        if (injected == 0) {
            return PassResult.unchanged();
        }
        method.invalidateCfg();
        String hubDesc = hubSites.size() >= 2 ? "（含 " + hubSites.size() + " 路共享 Catch 分发中心）" : "";
        return PassResult.changed(injected, PreservedAnalyses.none(),
                "注入 " + injected + " 处无栈异常控制流路由" + hubDesc);
    }

    private record SplitSite(BasicBlock block, int splitIdx, boolean isCffEdge, List<TryRegion> outerRegions) {
    }

    private record HubCandidate(SplitSite site, TypeEnvironment blockIn, BitSet writtenInPrefix, BitSet liveAtSplit) {
    }

    /**
     * 筛选可安全汇聚至同一 Shared Catch Dispatcher Hub 的切分点集合：
     * 要求所有合流站点在各自切分点处活跃寄存器的类型在 ART 验证器合并规则下严格兼容，
     * 且任一站点前缀未覆写任意合流活跃寄存器，杜绝共享 catch 入口出现 Conflict 或 Uninitialized。
     */
    private List<SplitSite> selectCompatibleHubSites(
            List<SplitSite> candidates,
            TypeAnalysisResult typeRes,
            LivenessAnalyzer.LivenessResult liveness
    ) {
        List<HubCandidate> eligible = new ArrayList<>();
        for (SplitSite site : candidates) {
            TypeEnvironment inEnv = typeRes.getBlockIn(site.block.getId());
            if (inEnv == null || hasUninitializedReg(inEnv)) {
                continue;
            }
            List<InstructionIR> instrs = site.block.getInstructions();
            BitSet writtenInPrefix = computeWrittenRegisters(instrs, 0, site.splitIdx);
            BitSet liveAtSplit = computeLiveAtSplit(instrs, site.splitIdx, liveness.getBlockLiveOut(site.block.getId()));

            boolean ok = true;
            for (int r = liveAtSplit.nextSetBit(0); r >= 0; r = liveAtSplit.nextSetBit(r + 1)) {
                if (writtenInPrefix.get(r)) {
                    ok = false;
                    break;
                }
                TypeState st = inEnv.get(r);
                if (st == null || st.getKind() == TypeState.Kind.UNKNOWN
                        || st.getKind() == TypeState.Kind.CONFLICT || st.isUninitialized()) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                eligible.add(new HubCandidate(site, inEnv, writtenInPrefix, liveAtSplit));
            }
        }
        if (eligible.size() < 2) {
            return List.of();
        }

        List<HubCandidate> selected = new ArrayList<>();
        BitSet unionLive = new BitSet();
        for (HubCandidate cand : eligible) {
            if (selected.isEmpty()) {
                selected.add(cand);
                unionLive.or(cand.liveAtSplit);
                continue;
            }
            BitSet mergedLive = (BitSet) unionLive.clone();
            mergedLive.or(cand.liveAtSplit);
            if (isGroupCompatible(selected, cand, mergedLive)) {
                selected.add(cand);
                unionLive = mergedLive;
            }
        }
        if (selected.size() < 2) {
            return List.of();
        }
        List<SplitSite> result = new ArrayList<>(selected.size());
        for (HubCandidate hc : selected) {
            result.add(hc.site);
        }
        return result;
    }

    private boolean isGroupCompatible(List<HubCandidate> existing, HubCandidate cand, BitSet unionLive) {
        for (int r = unionLive.nextSetBit(0); r >= 0; r = unionLive.nextSetBit(r + 1)) {
            if (cand.writtenInPrefix.get(r)) {
                return false;
            }
            TypeState acc = cand.blockIn.get(r);
            if (acc == null || acc.getKind() == TypeState.Kind.UNKNOWN
                    || acc.getKind() == TypeState.Kind.CONFLICT || acc.isUninitialized()) {
                return false;
            }
            for (HubCandidate prev : existing) {
                if (prev.writtenInPrefix.get(r)) {
                    return false;
                }
                TypeState prevSt = prev.blockIn.get(r);
                if (prevSt == null || prevSt.getKind() == TypeState.Kind.UNKNOWN
                        || prevSt.getKind() == TypeState.Kind.CONFLICT || prevSt.isUninitialized()) {
                    return false;
                }
                if (acc.getKind() == TypeState.Kind.LONG_HI || acc.getKind() == TypeState.Kind.DOUBLE_HI) {
                    if (prevSt.getKind() != acc.getKind()) {
                        return false;
                    }
                    continue;
                }
                acc = mergeStrictForHub(acc, prevSt);
                if (acc == null) {
                    return false;
                }
            }
        }
        return true;
    }

    private boolean hasUninitializedReg(TypeEnvironment env) {
        for (int r = 0; r < env.size(); r++) {
            TypeState st = env.get(r);
            if (st != null && st.isUninitialized()) {
                return true;
            }
        }
        return false;
    }

    private BitSet computeWrittenRegisters(List<InstructionIR> instrs, int from, int to) {
        BitSet written = new BitSet();
        for (int i = from; i < to; i++) {
            InstructionIR ins = instrs.get(i);
            if (ins.getOpcodeInfo().setsRegisterA() && !ins.getRegisters().isEmpty()) {
                int dst = ins.getRegisters().get(0);
                written.set(dst);
                if (ins.getOpcodeInfo().isRegisterAWide()) {
                    written.set(dst + 1);
                }
            }
            if (ins.hasFusedMoveResult()) {
                int mr = ins.getFusedMoveResult().getResultRegister();
                written.set(mr);
                if (ins.getFusedMoveResult().getMoveResultOpcode() == Opcode.MOVE_RESULT_WIDE) {
                    written.set(mr + 1);
                }
            }
        }
        return written;
    }

    private BitSet computeLiveAtSplit(List<InstructionIR> instrs, int splitIdx, BitSet blockLiveOut) {
        BitSet live = blockLiveOut != null ? (BitSet) blockLiveOut.clone() : new BitSet();
        for (int i = instrs.size() - 1; i >= splitIdx; i--) {
            InstructionIR ins = instrs.get(i);
            if (ins.hasFusedMoveResult()) {
                int mr = ins.getFusedMoveResult().getResultRegister();
                live.clear(mr);
                if (ins.getFusedMoveResult().getMoveResultOpcode() == Opcode.MOVE_RESULT_WIDE) {
                    live.clear(mr + 1);
                }
            }
            boolean setsA = ins.getOpcodeInfo().setsRegisterA();
            if (setsA && !ins.getRegisters().isEmpty()) {
                int dst = ins.getRegisters().get(0);
                live.clear(dst);
                if (ins.getOpcodeInfo().isRegisterAWide()) {
                    live.clear(dst + 1);
                }
            }
            if (ins.isRange()) {
                int start = ins.getRangeStart();
                int count = ins.getRangeCount();
                for (int k = 0; k < count; k++) {
                    live.set(start + k);
                }
            } else {
                List<Integer> regs = ins.getRegisters();
                int readStart = setsA ? 1 : 0;
                String opName = ins.getOpcode().name;
                boolean maybeWideRead = opName.contains("wide") || opName.contains("long") || opName.contains("double");
                for (int k = readStart; k < regs.size(); k++) {
                    int r = regs.get(k);
                    live.set(r);
                    if (maybeWideRead) {
                        live.set(r + 1);
                    }
                }
            }
        }
        return live;
    }

    private TypeState mergeStrictForHub(TypeState a, TypeState b) {
        if (a.getKind() == TypeState.Kind.ZERO) {
            return (b.getKind() == TypeState.Kind.ZERO || b.isStrictlyPrimitiveInt() || b.getKind() == TypeState.Kind.FLOAT) ? b : null;
        }
        if (b.getKind() == TypeState.Kind.ZERO) {
            return (a.getKind() == TypeState.Kind.ZERO || a.isStrictlyPrimitiveInt() || a.getKind() == TypeState.Kind.FLOAT) ? a : null;
        }
        if (a.getKind() == TypeState.Kind.NULL) {
            return (b.getKind() == TypeState.Kind.NULL || b.getKind() == TypeState.Kind.REFERENCE) ? b : null;
        }
        if (b.getKind() == TypeState.Kind.NULL) {
            return (a.getKind() == TypeState.Kind.NULL || a.getKind() == TypeState.Kind.REFERENCE) ? a : null;
        }
        if (a.isStrictlyPrimitiveInt() && b.isStrictlyPrimitiveInt()) {
            return TypeState.INT;
        }
        if (a.getKind() != b.getKind()) {
            return null;
        }
        if (a.getKind() == TypeState.Kind.REFERENCE) {
            String da = a.getReferenceDescriptor();
            String db = b.getReferenceDescriptor();
            if (da == null || !da.equals(db)) {
                return null;
            }
        }
        return a;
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
