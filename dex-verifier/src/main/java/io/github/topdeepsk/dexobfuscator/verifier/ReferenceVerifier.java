package io.github.topdeepsk.dexobfuscator.verifier;

import com.android.tools.smali.dexlib2.iface.reference.FieldReference;
import com.android.tools.smali.dexlib2.iface.reference.MethodReference;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.iface.reference.TypeReference;
import io.github.topdeepsk.dexobfuscator.core.diagnostic.DiagnosticCollector;
import io.github.topdeepsk.dexobfuscator.ir.model.BasicBlock;
import io.github.topdeepsk.dexobfuscator.ir.model.InstructionIR;
import io.github.topdeepsk.dexobfuscator.ir.model.MethodIR;

/**
 * 符号引用格式合法性静态验证器：检查类描述符、字段描述符与方法描述符规范性。
 */
public final class ReferenceVerifier {

    private ReferenceVerifier() {
    }

    public static boolean verify(MethodIR method, DiagnosticCollector diagnostics) {
        boolean ok = true;
        for (BasicBlock block : method.getBasicBlocks()) {
            for (InstructionIR instr : block.getInstructions()) {
                if (instr.getReference() != null) {
                    ok &= verifyRef(instr.getReference(), method, instr, diagnostics);
                }
                if (instr.getReference2() != null) {
                    ok &= verifyRef(instr.getReference2(), method, instr, diagnostics);
                }
            }
        }
        return ok;
    }

    private static boolean verifyRef(Reference ref, MethodIR method, InstructionIR instr, DiagnosticCollector diagnostics) {
        if (ref instanceof TypeReference tr) {
            if (!isValidDescriptor(tr.getType())) {
                diagnostics.error("验证", "VER_BAD_TYPE_REF", "非法的类型描述符引用：" + tr.getType(),
                        method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                return false;
            }
        } else if (ref instanceof FieldReference fr) {
            if (!isValidDescriptor(fr.getDefiningClass()) || !isValidDescriptor(fr.getType())
                    || fr.getName() == null || fr.getName().isEmpty()) {
                diagnostics.error("验证", "VER_BAD_FIELD_REF", "非法的字段引用：" + fr,
                        method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                return false;
            }
        } else if (ref instanceof MethodReference mr) {
            if (!isValidDescriptor(mr.getDefiningClass()) || !isValidReturnDescriptor(mr.getReturnType())
                    || mr.getName() == null || mr.getName().isEmpty()) {
                diagnostics.error("验证", "VER_BAD_METHOD_REF", "非法的方法引用：" + mr,
                        method.getDefiningClass(), method.getSignature(), instr.getOriginalCodeOffset(), null);
                return false;
            }
        }
        return true;
    }

    public static boolean isValidReturnDescriptor(String desc) {
        return "V".equals(desc) || isValidDescriptor(desc);
    }

    public static boolean isValidDescriptor(String desc) {
        if (desc == null || desc.isEmpty()) return false;
        int i = 0;
        while (i < desc.length() && desc.charAt(i) == '[') i++;
        if (i >= desc.length()) return false;
        char c = desc.charAt(i);
        if (c == 'L') {
            return desc.endsWith(";") && desc.length() > i + 2;
        }
        return i == desc.length() - 1 && "ZBSCIJFD".indexOf(c) >= 0;
    }
}
