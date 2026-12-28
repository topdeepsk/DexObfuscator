package io.github.topdeepsk.dexobfuscator.core.util;

import java.util.ArrayList;
import java.util.List;

/**
 * Dalvik 类型描述符与方法签名工具类，统一处理包名、类名、基本类型宽度及参数寄存器占用计算。
 */
public final class DexTypeUtils {

    private DexTypeUtils() {
    }

    /**
     * 判断 Dalvik 类型描述符是否为宽类型（J 表示 long，D 表示 double）。
     *
     * @param typeDescriptor Dalvik 类型描述符
     * @return 宽类型返回 true
     */
    public static boolean isWideType(String typeDescriptor) {
        return "J".equals(typeDescriptor) || "D".equals(typeDescriptor);
    }

    /**
     * 返回该类型在 Dalvik 寄存器帧中占用的寄存器槽位数（宽类型占 2，void 占 0，其余占 1）。
     *
     * @param typeDescriptor Dalvik 类型描述符
     * @return 占用寄存器槽位数
     */
    public static int registerWidth(String typeDescriptor) {
        if (typeDescriptor == null || typeDescriptor.isEmpty() || "V".equals(typeDescriptor)) {
            return 0;
        }
        return isWideType(typeDescriptor) ? 2 : 1;
    }

    /**
     * 判断类型描述符是否为引用类型（类对象 L...; 或数组 [...）。
     *
     * @param typeDescriptor Dalvik 类型描述符
     * @return 引用类型返回 true
     */
    public static boolean isReferenceType(String typeDescriptor) {
        if (typeDescriptor == null || typeDescriptor.isEmpty()) {
            return false;
        }
        char first = typeDescriptor.charAt(0);
        return first == 'L' || first == '[';
    }

    /**
     * 判断类型描述符是否为基本类型（含 void 以外的 8 种 JVM/Dalvik 基本类型）。
     *
     * @param typeDescriptor Dalvik 类型描述符
     * @return 基本类型返回 true
     */
    public static boolean isPrimitiveType(String typeDescriptor) {
        if (typeDescriptor == null || typeDescriptor.length() != 1) {
            return false;
        }
        return switch (typeDescriptor.charAt(0)) {
            case 'Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D' -> true;
            default -> false;
        };
    }

    /**
     * 将 Dalvik 类描述符（如 Lcom/example/Demo;）转换为标准 Java 点分全限定类名（com.example.Demo）。
     *
     * @param descriptor Dalvik 类型描述符
     * @return Java 类名
     */
    public static String descriptorToJavaName(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return "";
        }
        if (descriptor.startsWith("L") && descriptor.endsWith(";")) {
            return descriptor.substring(1, descriptor.length() - 1).replace('/', '.');
        }
        return descriptor;
    }

    /**
     * 将标准 Java 点分类名（com.example.Demo）转换为 Dalvik 类描述符（Lcom/example/Demo;）。
     *
     * @param javaClassName Java 全限定类名
     * @return Dalvik 类描述符
     */
    public static String javaNameToDescriptor(String javaClassName) {
        if (javaClassName == null || javaClassName.isEmpty()) {
            throw new IllegalArgumentException("Java 类名不能为空");
        }
        if (javaClassName.startsWith("L") && javaClassName.endsWith(";")) {
            return javaClassName;
        }
        return "L" + javaClassName.replace('.', '/') + ";";
    }

    /**
     * 从 Dalvik 类描述符中提取点分包名（默认包返回空字符串）。
     *
     * @param classDescriptor Dalvik 类描述符
     * @return 点分包名
     */
    public static String extractPackageName(String classDescriptor) {
        String javaName = descriptorToJavaName(classDescriptor);
        int lastDot = javaName.lastIndexOf('.');
        return lastDot >= 0 ? javaName.substring(0, lastDot) : "";
    }

    /**
     * 从 Dalvik 类描述符中提取简单类名。
     *
     * @param classDescriptor Dalvik 类描述符
     * @return 简单类名
     */
    public static String extractSimpleClassName(String classDescriptor) {
        String javaName = descriptorToJavaName(classDescriptor);
        int lastDot = javaName.lastIndexOf('.');
        return lastDot >= 0 ? javaName.substring(lastDot + 1) : javaName;
    }

    /**
     * 拼装规范的 Dalvik 方法完整签名：Lpkg/Cls;->name(Params)Ret。
     *
     * @param definingClass 所属类描述符
     * @param methodName    方法名
     * @param paramTypes    参数类型描述符列表
     * @param returnType    返回值类型描述符
     * @return 完整方法签名
     */
    public static String formatMethodSignature(
            String definingClass,
            String methodName,
            List<String> paramTypes,
            String returnType
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append(definingClass).append("->").append(methodName).append('(');
        if (paramTypes != null) {
            for (String p : paramTypes) {
                sb.append(p);
            }
        }
        sb.append(')').append(returnType);
        return sb.toString();
    }

    /**
     * 计算方法的入参寄存器总宽度（insSize），非静态方法自动计入隐式 this 指针占用 1 个槽位。
     *
     * @param isStatic   是否为静态方法
     * @param paramTypes 参数类型描述符列表
     * @return 参数占用的寄存器总数
     */
    public static int calculateParameterRegisterCount(boolean isStatic, List<String> paramTypes) {
        int count = isStatic ? 0 : 1;
        if (paramTypes != null) {
            for (String paramType : paramTypes) {
                count += registerWidth(paramType);
            }
        }
        return count;
    }

    /**
     * 解析方法描述符中的参数类型列表（例如 "(I[Ljava/lang/String;J)V"）。
     *
     * @param methodDescriptor 方法参数及返回值描述符
     * @return 参数类型描述符列表
     */
    public static List<String> parseParameterDescriptors(String methodDescriptor) {
        List<String> params = new ArrayList<>();
        int start = methodDescriptor.indexOf('(');
        int end = methodDescriptor.indexOf(')');
        if (start < 0 || end < 0 || end < start) {
            throw new IllegalArgumentException("非法的方法描述符：" + methodDescriptor);
        }
        int i = start + 1;
        while (i < end) {
            int begin = i;
            while (i < end && methodDescriptor.charAt(i) == '[') {
                i++;
            }
            if (i >= end) {
                throw new IllegalArgumentException("方法描述符中存在不完整的数组类型：" + methodDescriptor);
            }
            if (methodDescriptor.charAt(i) == 'L') {
                int semi = methodDescriptor.indexOf(';', i);
                if (semi < 0 || semi >= end) {
                    throw new IllegalArgumentException("方法描述符中存在未闭合的对象类型：" + methodDescriptor);
                }
                i = semi + 1;
            } else {
                i++;
            }
            params.add(methodDescriptor.substring(begin, i));
        }
        return params;
    }
}
