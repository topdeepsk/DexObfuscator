package io.github.topdeepsk.dexobfuscator.analysis.cha;

import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import io.github.topdeepsk.dexobfuscator.core.util.DexTypeUtils;
import io.github.topdeepsk.dexobfuscator.ir.model.ApplicationIR;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.ClassIR;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;
import io.github.topdeepsk.dexobfuscator.ir.semantics.InstructionCategory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 基于 CHA 的应用程序级调用图（CallGraph），记录调用点、正反向调用边并保守标记反射与 JNI 敏感方法。
 */
public final class CallGraph {

    /** 单个调用点位置 */
    public record CallSite(String callerSignature, int blockId, int instructionIndex, Opcode opcode, String calleeSignature) {
    }

    private final List<CallSite> allCallSites;
    private final Map<String, List<CallSite>> outgoingByCaller;
    private final Map<String, List<CallSite>> incomingByCallee;
    private final Set<String> reflectiveMethods;

    private CallGraph(
            List<CallSite> allCallSites,
            Map<String, List<CallSite>> outgoingByCaller,
            Map<String, List<CallSite>> incomingByCallee,
            Set<String> reflectiveMethods
    ) {
        this.allCallSites = Collections.unmodifiableList(allCallSites);
        this.outgoingByCaller = Collections.unmodifiableMap(outgoingByCaller);
        this.incomingByCallee = Collections.unmodifiableMap(incomingByCallee);
        this.reflectiveMethods = Collections.unmodifiableSet(reflectiveMethods);
    }

    public static CallGraph build(ApplicationIR app, ClassHierarchy hierarchy) {
        MethodResolver resolver = new MethodResolver(hierarchy);
        List<CallSite> allSites = new ArrayList<>();
        Map<String, List<CallSite>> out = new LinkedHashMap<>();
        Map<String, List<CallSite>> in = new LinkedHashMap<>();
        Set<String> reflective = new LinkedHashSet<>();

        for (ClassIR cls : app.getClasses()) {
            for (MethodIR method : cls.getMethods()) {
                String callerSig = method.getSignature();
                for (BasicBlock block : method.getBasicBlocks()) {
                    for (int i = 0; i < block.getInstructions().size(); i++) {
                        InstructionIR instr = block.getInstructions().get(i);
                        if (instr.getOpcodeInfo().getCategory() != InstructionCategory.INVOKE) {
                            continue;
                        }
                        if (!(instr.getReference() instanceof MethodReference mr)) {
                            continue;
                        }
                        List<String> params = new ArrayList<>();
                        for (CharSequence cs : mr.getParameterTypes()) {
                            params.add(cs.toString());
                        }
                        String targetSig = DexTypeUtils.formatMethodSignature(
                                mr.getDefiningClass(), mr.getName(), params, mr.getReturnType()
                        );
                        if (isReflectiveCall(mr)) {
                            reflective.add(callerSig);
                        }
                        CallSite site = new CallSite(callerSig, block.getId(), i, instr.getOpcode(), targetSig);
                        allSites.add(site);
                        out.computeIfAbsent(callerSig, k -> new ArrayList<>()).add(site);
                        in.computeIfAbsent(targetSig, k -> new ArrayList<>()).add(site);

                        // 对虚调用 / 接口调用按 CHA 补充具体覆写目标入边
                        Opcode op = instr.getOpcode();
                        if (op == Opcode.INVOKE_VIRTUAL || op == Opcode.INVOKE_VIRTUAL_RANGE
                                || op == Opcode.INVOKE_INTERFACE || op == Opcode.INVOKE_INTERFACE_RANGE) {
                            for (MethodIR resolved : resolver.resolveVirtualTargets(mr)) {
                                if (!resolved.getSignature().equals(targetSig)) {
                                    in.computeIfAbsent(resolved.getSignature(), k -> new ArrayList<>()).add(site);
                                }
                            }
                        }
                    }
                }
            }
        }
        return new CallGraph(allSites, out, in, reflective);
    }

    private static boolean isReflectiveCall(MethodReference mr) {
        String owner = mr.getDefiningClass();
        return owner.startsWith("Ljava/lang/reflect/")
                || ("Ljava/lang/Class;".equals(owner) && ("forName".equals(mr.getName())
                || mr.getName().startsWith("getDeclared") || mr.getName().startsWith("getMethod") || mr.getName().startsWith("getField")));
    }

    public List<CallSite> getAllCallSites() {
        return allCallSites;
    }

    public List<CallSite> getOutgoingCalls(String callerSignature) {
        return outgoingByCaller.getOrDefault(callerSignature, List.of());
    }

    public List<CallSite> getIncomingCalls(String calleeSignature) {
        return incomingByCallee.getOrDefault(calleeSignature, List.of());
    }

    public boolean usesReflection(String methodSignature) {
        return reflectiveMethods.contains(methodSignature);
    }
}
