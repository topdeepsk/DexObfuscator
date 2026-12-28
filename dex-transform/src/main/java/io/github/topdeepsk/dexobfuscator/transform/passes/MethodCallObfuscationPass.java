package io.github.topdeepsk.dexobfuscator.transform.passes;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableTypeReference;
import io.github.topdeepsk.dexobfuscator.analysis.loop.LoopNestTree;
import io.github.topdeepsk.dexobfuscator.core.config.ObfuscationConfig;
import io.github.topdeepsk.dexobfuscator.core.random.DeterministicRandom;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.FusedInvoke;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.transform.framework.MethodPass;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassConfiguration;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassContext;
import io.github.topdeepsk.dexobfuscator.transform.framework.PassResult;
import io.github.topdeepsk.dexobfuscator.transform.framework.PreservedAnalyses;
import io.github.topdeepsk.dexobfuscator.transform.primitives.CryptoPrimitives;
import io.github.topdeepsk.dexobfuscator.transform.synth.SyntheticInjector;

import java.util.List;

/**
 * 方法调用混淆 Pass（MethodCallObfuscationPass）：
 * 支持三种调用隐藏模式：
 * 1. TRAMPOLINE（默认，API 21+）：将可公开调用的 invoke-static / invoke-virtual 重定向至中心跳板分发类；
 * 2. REFLECTION_PROXY：对零参静态返回引用方法采用加密类名+方法名反射代理调用（其余安全回退至跳板模式）；
 * 3. INVOKE_CUSTOM（仅 minSdk >= 26）：将公共静态调用改写为 invoke-custom + BootstrapMethod，
 *    当 minSdk < 26 时自动安全回退至 TRAMPOLINE 模式。
 */
public final class MethodCallObfuscationPass implements MethodPass {

    public static final String NAME = "method-call-obfuscation";

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public String getDescription() {
        return "通过跳板分发、加密反射代理或 invoke-custom（API 26+）隐藏方法调用目标";
    }

    @Override
    public PassConfiguration getConfiguration(ObfuscationConfig config) {
        return new PassConfiguration(config.getPasses().getMethodCallObfuscation());
    }

    @Override
    public PassResult runOnMethod(ClassIR classIR, MethodIR methodIR, PassContext context) {
        PassConfiguration cfg = getConfiguration(context.getConfig());
        DeterministicRandom rng = context.deriveRandom(NAME, methodIR.getSignature());

        ObfuscationConfig.CallObfuscationMode mode = resolveMode(cfg.getMode(), context);
        LoopNestTree loops = cfg.getIntensity() >= 2
                ? context.getAnalysisManager().getLoopNestTree(methodIR)
                : null;
        int transformed = 0;

        for (BasicBlock block : methodIR.getBasicBlocks()) {
            List<InstructionIR> instrs = block.getInstructions();
            for (int i = 0; i < instrs.size(); i++) {
                InstructionIR instr = instrs.get(i);
                Opcode op = instr.getOpcode();
                if (!isCandidateInvoke(op) || !(instr.getReference() instanceof MethodReference target)) {
                    continue;
                }
                if (!isSafeTarget(target, classIR, context)) {
                    continue;
                }
                if (!rng.chance(cfg.getProbability())) {
                    continue;
                }

                boolean isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE;
                if (mode == ObfuscationConfig.CallObfuscationMode.INVOKE_CUSTOM && isStatic) {
                    CallSiteReference cs = context.getSyntheticInjector().createBootstrapCallSite(target, true);
                    instr.setOpcode(instr.isRange() ? Opcode.INVOKE_CUSTOM_RANGE : Opcode.INVOKE_CUSTOM);
                    instr.setReference(cs);
                    transformed++;
                } else if (mode == ObfuscationConfig.CallObfuscationMode.REFLECTION_PROXY
                        && isStatic && target.getParameterTypes().isEmpty()
                        && DexTypeUtils.isReferenceType(target.getReturnType())
                        && !instr.isRange()) {
                    // 加密类名与方法名并改写为 ReflectProxy.invoke(encCls, encMethod, key, null)
                    int key = rng.nextInt();
                    String encCls = CryptoPrimitives.encryptString(
                            DexTypeUtils.descriptorToJavaName(target.getDefiningClass()), key
                    );
                    String encMethod = CryptoPrimitives.encryptString(target.getName(), key);
                    int rCls = methodIR.allocateVirtualRegister(false);
                    int rName = methodIR.allocateVirtualRegister(false);
                    int rKey = methodIR.allocateVirtualRegister(false);
                    int rNull = methodIR.allocateVirtualRegister(false);

                    MethodReference proxyRef = context.getSyntheticInjector().ensureReflectionProxy();
                    InstructionIR loadCls = InstructionIR.withReference(
                            Opcode.CONST_STRING, new ImmutableStringReference(encCls), rCls
                    );
                    InstructionIR loadName = InstructionIR.withReference(
                            Opcode.CONST_STRING, new ImmutableStringReference(encMethod), rName
                    );
                    InstructionIR loadKey = InstructionIR.constInt(rKey, key);
                    InstructionIR loadNull = InstructionIR.constInt(rNull, 0);

                    InstructionIR callProxy = InstructionIR.withReference(
                            Opcode.INVOKE_STATIC, proxyRef, rCls, rName, rKey, rNull
                    );
                    FusedInvoke origFused = instr.getFusedMoveResult();
                    if (origFused != null) {
                        callProxy.setFusedMoveResult(origFused.deepCopy());
                    }

                    instrs.set(i, loadCls);
                    instrs.add(i + 1, loadName);
                    instrs.add(i + 2, loadKey);
                    instrs.add(i + 3, loadNull);
                    instrs.add(i + 4, callProxy);
                    i += 4;
                    if (origFused != null && !"Ljava/lang/Object;".equals(target.getReturnType())) {
                        instrs.add(i + 1, InstructionIR.withReference(
                                Opcode.CHECK_CAST,
                                new ImmutableTypeReference(target.getReturnType()),
                                origFused.getResultRegister()
                        ));
                        i++;
                    }
                    transformed++;
                } else if (cfg.getIntensity() >= 2) {
                    // 高强度 TRAMPOLINE 模式：循环外启用 2~3 层跨类状态门控接力跳板，循环内维持 1 层控制开销
                    boolean inLoop = loops != null && loops.getLoopDepth(block.getId()) > 0;
                    int relayDepth = inLoop ? 1 : (2 + rng.nextInt(2));
                    SyntheticInjector.IndirectCallPlan gated = context.getSyntheticInjector()
                            .registerMultiLayerTrampoline(target, op, relayDepth, rng);
                    int vState = methodIR.allocateVirtualRegister(false);
                    int inserted = 0;
                    for (SyntheticInjector.StateFieldSpec spec : gated.requiredWrites()) {
                        instrs.add(i + inserted, InstructionIR.constInt(vState, spec.trueValue()));
                        inserted++;
                        instrs.add(i + inserted, InstructionIR.withReference(Opcode.SPUT, spec.field(), vState));
                        inserted++;
                    }
                    i += inserted;
                    instr.setOpcode(instr.isRange() ? Opcode.INVOKE_STATIC_RANGE : Opcode.INVOKE_STATIC);
                    instr.setReference(gated.method());
                    transformed++;
                } else {
                    // TRAMPOLINE 模式：重定向到中心跳板分发类的 public static 转发方法
                    MethodReference trampoline = context.getSyntheticInjector().registerTrampoline(target, op);
                    instr.setOpcode(instr.isRange() ? Opcode.INVOKE_STATIC_RANGE : Opcode.INVOKE_STATIC);
                    instr.setReference(trampoline);
                    transformed++;
                }
            }
        }

        if (transformed == 0) {
            return PassResult.unchanged("未命中可混淆的方法调用点");
        }
        return PassResult.changed(transformed, PreservedAnalyses.preserveControlFlow(), "成功混淆 " + transformed + " 处方法调用");
    }

    private ObfuscationConfig.CallObfuscationMode resolveMode(String modeStr, PassContext context) {
        ObfuscationConfig.CallObfuscationMode mode = ObfuscationConfig.CallObfuscationMode.TRAMPOLINE;
        if (modeStr != null && !modeStr.isBlank()) {
            try {
                mode = ObfuscationConfig.CallObfuscationMode.valueOf(modeStr.trim().toUpperCase());
            } catch (IllegalArgumentException ignored) {
                mode = ObfuscationConfig.CallObfuscationMode.TRAMPOLINE;
            }
        }
        if (mode == ObfuscationConfig.CallObfuscationMode.INVOKE_CUSTOM && context.getConfig().getMinSdk() < 26) {
            context.getDiagnostics().warning(
                    "变换", "CALL_OBF_FALLBACK",
                    "当前 minSdk=" + context.getConfig().getMinSdk() + " 小于 26，invoke-custom 自动回退为 TRAMPOLINE 跳板模式",
                    null, null
            );
            return ObfuscationConfig.CallObfuscationMode.TRAMPOLINE;
        }
        return mode;
    }

    private static boolean isCandidateInvoke(Opcode op) {
        return op == Opcode.INVOKE_STATIC
                || op == Opcode.INVOKE_STATIC_RANGE
                || op == Opcode.INVOKE_VIRTUAL
                || op == Opcode.INVOKE_VIRTUAL_RANGE;
    }

    private static boolean isSafeTarget(MethodReference target, ClassIR currentClass, PassContext context) {
        String owner = target.getDefiningClass();
        if (owner.startsWith(context.getSyntheticInjector().getSyntheticPackagePrefix())) {
            return false;
        }
        if ("<init>".equals(target.getName()) || "<clinit>".equals(target.getName())) {
            return false;
        }
        // 仅转发公共可访问方法（应用内类必须为 public 且目标方法为 public，外部 JDK/Android 公共 API 可安全转发）
        ClassIR targetCls = context.getApplication().findClass(owner);
        if (targetCls != null) {
            if ((targetCls.getAccessFlags() & com.android.tools.smali.dexlib2.AccessFlags.PUBLIC.getValue()) == 0) {
                return false;
            }
            for (MethodIR m : targetCls.getMethods()) {
                if (m.getName().equals(target.getName()) && m.getReturnType().equals(target.getReturnType())
                        && m.getParameterTypes().size() == target.getParameterTypes().size()) {
                    if (!m.isPublic()) {
                        return false;
                    }
                }
            }
        }
        return true;
    }
}
