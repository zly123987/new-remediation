package org.remediation;
import com.opencsv.CSVWriter;
import soot.*;
import soot.jimple.*;
import soot.options.Options;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * Extracts class usage relationships from a Java JAR file using Soot 4.6.0.
 * Version 7: Adapted for Soot 4.6.0, emphasizing auto JDK detection for Java 9+.
 *
 * Dependencies:
 * - org.soot-oss:soot:4.6.0 (or your specific Soot 4.x version)
 * - com.opencsv:opencsv:5.7.1 (or latest stable)
 */
public class ClassUsageExtractor {

    private static final Set<List<String>> relationships = new HashSet<>();
    private static final List<String> JAVA_BUILTIN_PREFIXES = Arrays.asList(
            "java.", "javax.", "jdk.", "sun.", "com.sun."
    );

    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: java ClassUsageExtractorSoot <inputJarPath> <outputCsvPath> [optional: pathToOldJdkForRtJar]");
            System.err.println("Example: java ClassUsageExtractorSoot myapp.jar relationships.csv");
            System.err.println("For Java 9+ (including 22), ensure JAVA_HOME is set to your JDK root. Soot will use the runtime of the executing JVM.");
            System.err.println("The optional JDK path is mainly for finding rt.jar if analyzing with/for Java 8.");
            System.exit(1);
        }

        String inputJarPathStr = args[0];
        String outputCsvPathStr = args[1];
        // This path is now primarily for locating rt.jar if specifically needed for Java 8 mode.
        String explicitJdkPathForJava8RtJar = (args.length > 2) ? args[2] : null;

        Path inputJarPath = Paths.get(inputJarPathStr);
        if (!Files.exists(inputJarPath) || !inputJarPath.toString().endsWith(".jar")) {
            System.err.println("Error: Input JAR file not found or is not a .jar file: " + inputJarPathStr);
            System.exit(1);
        }

        System.out.println("Starting analysis of: " + inputJarPathStr);
        System.out.println("Running on Java version: " + System.getProperty("java.version") + " (from System.getProperty)");
        System.out.println("JAVA_HOME environment variable: " + System.getenv("JAVA_HOME"));
        System.out.println("java.home system property: " + System.getProperty("java.home"));


        try {
            // 1. Initialize Soot
            setupSoot(inputJarPathStr, explicitJdkPathForJava8RtJar);

            // 2. Iterate over application classes
            for (SootClass sc : Scene.v().getApplicationClasses()) {
                String sourceClassName = sc.getName();
                if (sc.isPhantom() || sc.isLibraryClass() || isJavaBuiltInClass(sourceClassName)) {
                    continue;
                }

                // Relationship: EXTENDS (Inheritance)
                if (sc.hasSuperclass()) {
                    SootClass superClass = sc.getSuperclass();
                    if (!isJavaBuiltInClass(superClass.getName()) && !superClass.isPhantom()) {
                        addRelationship(sourceClassName, superClass.getName(), "EXTENDS", superClass.getName());
                    }
                }

                // Relationship: IMPLEMENTS (Interface Implementation)
                for (SootClass implementedInterface : sc.getInterfaces()) {
                    if (!isJavaBuiltInClass(implementedInterface.getName()) && !implementedInterface.isPhantom()) {
                        addRelationship(sourceClassName, implementedInterface.getName(), "IMPLEMENTS", implementedInterface.getName());
                    }
                }

                // Analyze methods for other relationships
                for (SootMethod sm : sc.getMethods()) {
                    String sourceMethodSignature = sm.getSignature();
                    for (Type paramType : sm.getParameterTypes()) {
                        String targetClassName = getClassNameFromType(paramType);
                        if (targetClassName != null && !isJavaBuiltInClass(targetClassName)) {
                            addRelationship(sourceClassName, targetClassName, "USES_PARAMETER_TYPE",
                                    targetClassName + " as parameter in " + sourceMethodSignature);
                        }
                    }
                    Type returnType = sm.getReturnType();
                    String returnTypeName = getClassNameFromType(returnType);
                    if (returnTypeName != null && !(returnType instanceof VoidType) && !isJavaBuiltInClass(returnTypeName)) {
                        addRelationship(sourceClassName, returnTypeName, "USES_RETURN_TYPE",
                                returnTypeName + " as return type of " + sourceMethodSignature);
                    }

                    if (sm.isConcrete() && sm.hasActiveBody()) {
                        try {
                            Body body = sm.getActiveBody();
                            for (Unit unit : body.getUnits()) {
                                Stmt stmt = (Stmt) unit;
                                if (stmt.containsInvokeExpr()) {
                                    InvokeExpr invokeExpr = stmt.getInvokeExpr();
                                    SootMethodRef calledMethodRef = invokeExpr.getMethodRef();
                                    String targetClassName = calledMethodRef.getDeclaringClass().getName();
                                    if (!isJavaBuiltInClass(targetClassName)) {
                                        addRelationship(sourceClassName, targetClassName, "CALL", calledMethodRef.getSignature());
                                    }
                                }
                                if (stmt instanceof AssignStmt) {
                                    AssignStmt assignStmt = (AssignStmt) stmt;
                                    if (assignStmt.getRightOp() instanceof NewExpr) {
                                        NewExpr newExpr = (NewExpr) assignStmt.getRightOp();
                                        if (newExpr.getBaseType() instanceof RefType) {
                                            String targetClassName = ((RefType) newExpr.getBaseType()).getClassName();
                                            if (!isJavaBuiltInClass(targetClassName)) {
                                                addRelationship(sourceClassName, targetClassName, "ALLOCATES", targetClassName);
                                            }
                                        }
                                    } else if (assignStmt.getRightOp() instanceof NewArrayExpr) {
                                        NewArrayExpr newArrayExpr = (NewArrayExpr) assignStmt.getRightOp();
                                        Type baseElementType = newArrayExpr.getBaseType();
                                        String targetClassName = getClassNameFromType(baseElementType);
                                        if (targetClassName != null && !isJavaBuiltInClass(targetClassName)) {
                                            addRelationship(sourceClassName, targetClassName, "ALLOCATES_ARRAY_OF", targetClassName);
                                        }
                                    }
                                    if (assignStmt.getLeftOp() instanceof FieldRef) {
                                        FieldRef fieldRef = (FieldRef) assignStmt.getLeftOp();
                                        String targetClassName = fieldRef.getFieldRef().declaringClass().getName();
                                        if (!isJavaBuiltInClass(targetClassName)) {
                                            addRelationship(sourceClassName, targetClassName, "WRITES_FIELD", fieldRef.getFieldRef().getSignature());
                                        }
                                    }
                                    if (assignStmt.getRightOp() instanceof FieldRef) {
                                        FieldRef fieldRef = (FieldRef) assignStmt.getRightOp();
                                        String targetClassName = fieldRef.getFieldRef().declaringClass().getName();
                                        if (!isJavaBuiltInClass(targetClassName)) {
                                            addRelationship(sourceClassName, targetClassName, "READS_FIELD", fieldRef.getFieldRef().getSignature());
                                        }
                                    }
                                }
                                for (ValueBox vb : stmt.getUseBoxes()) {
                                    if (vb.getValue() instanceof FieldRef) {
                                        FieldRef fieldRef = (FieldRef) vb.getValue();
                                        boolean isRhsOfAssignment = false;
                                        if (stmt instanceof AssignStmt && ((AssignStmt) stmt).getRightOp() == fieldRef) {
                                            isRhsOfAssignment = true;
                                        }
                                        if (!isRhsOfAssignment) {
                                            String targetClassName = fieldRef.getFieldRef().declaringClass().getName();
                                            if (!isJavaBuiltInClass(targetClassName)) {
                                                addRelationship(sourceClassName, targetClassName, "READS_FIELD", fieldRef.getFieldRef().getSignature());
                                            }
                                        }
                                    }
                                }
                            }
                        } catch (Exception e) {
                            System.err.println("Warning: Could not retrieve or process body for method " + sourceMethodSignature + ": " + e.getClass().getSimpleName() + " - " + e.getMessage());
                        }
                    }
                }
            }

            writeToCsv(outputCsvPathStr);
            System.out.println("Analysis complete. Output written to: " + outputCsvPathStr);

        } catch (Exception e) {
            System.err.println("An error occurred during analysis: " + e.getMessage());
            e.printStackTrace();
        } finally {
            G.reset();
        }
    }

    private static boolean isJavaBuiltInClass(String className) {
        if (className == null) return true;
        for (String prefix : JAVA_BUILTIN_PREFIXES) {
            if (className.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static void setupSoot(String inputJar, String explicitJdkPathForJava8RtJar) {
        G.reset();

        Options.v().set_allow_phantom_refs(true);
        // Key option: Soot will try to find the JRE of the currently running JVM and prepend it.
        // This is generally preferred for Soot 4.x and Java 9+.
        Options.v().set_prepend_classpath(true);

        // Soot classpath should primarily contain the application JAR.
        List<String> sootCpParts = new ArrayList<>();
        sootCpParts.add(inputJar);

        int javaVersion = getJavaVersion();

        // If running in a Java 8 context (or analyzing for Java 8 specifically)
        // and rt.jar needs to be explicit.
        if (javaVersion <= 8) {
            String rtJarPath = findRtJarForJava8(explicitJdkPathForJava8RtJar);
            if (rtJarPath != null) {
                sootCpParts.add(0, rtJarPath); // Prepend rt.jar
                System.out.println("Explicitly prepended to Soot Classpath for Java 8 mode: " + rtJarPath);
            } else {
                System.err.println("Warning: rt.jar not found for Java 8 mode. Soot will rely on prepend_classpath and system properties.");
            }
        }
        // For Java 9+, prepend_classpath should handle the modular runtime of the executing JVM.
        // No need to explicitly add JDK root to soot_classpath if prepend_classpath=true and JAVA_HOME is correct.

        Options.v().set_soot_classpath(String.join(File.pathSeparator, sootCpParts));
        System.out.println("Soot Classpath set to: " + Options.v().soot_classpath());

        Options.v().set_src_prec(Options.src_prec_class);

        List<String> processDirs = new ArrayList<>();
        processDirs.add(inputJar);
        Options.v().set_process_dir(processDirs);

        Options.v().set_output_format(Options.output_format_none);
        Options.v().set_whole_program(true); // Recommended for comprehensive analysis

        // Set Java version hint for Soot
        // For Soot 4.6.0, constants up to java_version_17 or java_version_19 might be available.
        // If running Java 22, set to the highest available compatible version.
//        if (javaVersion >= 17 && sootSupportsJavaVersionConstant(17)) {
//            Options.v().set_java_version(Options.java_version_17);
//            System.out.println("Set Soot Java version hint to 17.");
//        } else
        if (javaVersion >= 11 && sootSupportsJavaVersionConstant(11)) {
            Options.v().set_java_version(Options.java_version_11);
            System.out.println("Set Soot Java version hint to 11.");
        } else if (javaVersion >= 9 && sootSupportsJavaVersionConstant(9)) {
            Options.v().set_java_version(Options.java_version_9);
            System.out.println("Set Soot Java version hint to 9.");
        } else if (javaVersion <= 8 && sootSupportsJavaVersionConstant(8)) {
            Options.v().set_java_version(Options.java_version_8);
            System.out.println("Set Soot Java version hint to 8.");
        } else {
            System.out.println("No specific Soot Java version constant set for detected Java version " + javaVersion +
                    ". Soot will use its default heuristics.");
        }

        if (javaVersion >= 9) {
            Options.v().set_force_overwrite(true);
            Options.v().set_output_dir("sootOutput");
            new File("sootOutput").mkdirs();
        }

        System.out.println("Attempting to load necessary classes...");
        Scene.v().loadNecessaryClasses();
        System.out.println("Successfully loaded necessary classes.");
    }

    private static boolean sootSupportsJavaVersionConstant(int version) {
        try {
            // Check for constants like Options.java_version_8, Options.java_version_9 etc.
            Options.class.getField("java_version_" + version);
            return true;
        } catch (NoSuchFieldException e) {
            System.err.println("Soot version constant for Java " + version + " not found.");
            return false;
        } catch (SecurityException e) {
            System.err.println("Security exception checking Soot version constant for Java " + version + ".");
            return false;
        }
    }

    private static String findRtJarForJava8(String explicitJdkPathUser) {
        String rtJarPath = null;
        // 1. Try explicit path if it directly points to rt.jar
        if (explicitJdkPathUser != null && !explicitJdkPathUser.isEmpty()) {
            Path userPath = Paths.get(explicitJdkPathUser);
            if (Files.isRegularFile(userPath) && userPath.getFileName().toString().equals("rt.jar")) {
                rtJarPath = userPath.toString();
                System.out.println("Using explicitly provided rt.jar: " + rtJarPath);
                return rtJarPath;
            }
            // If explicit path is a JDK_8_ROOT, look for rt.jar within it
            if(Files.isDirectory(userPath)){
                Path rtInJreLib = userPath.resolve("jre").resolve("lib").resolve("rt.jar");
                if(Files.isRegularFile(rtInJreLib)) return rtInJreLib.toString();
                Path rtInLib = userPath.resolve("lib").resolve("rt.jar"); // Less common for full JDK
                if(Files.isRegularFile(rtInLib)) return rtInLib.toString();
            }
        }

        // 2. Try JAVA_HOME for Java 8 structure
        String javaHomeEnv = System.getenv("JAVA_HOME");
        if (javaHomeEnv != null && !javaHomeEnv.isEmpty()) {
            Path javaHomePath = Paths.get(javaHomeEnv);
            Path rtPathInJre = javaHomePath.resolve("jre").resolve("lib").resolve("rt.jar");
            if (Files.isRegularFile(rtPathInJre)) {
                rtJarPath = rtPathInJre.toString();
                System.out.println("Found rt.jar via JAVA_HOME: " + rtJarPath);
                return rtJarPath;
            }
            Path rtPathInLib = javaHomePath.resolve("lib").resolve("rt.jar"); // For some JDK 8 structures
            if (Files.isRegularFile(rtPathInLib)) {
                rtJarPath = rtPathInLib.toString();
                System.out.println("Found rt.jar in JAVA_HOME/lib: " + rtJarPath);
                return rtJarPath;
            }
        }

        // 3. Try System.getProperty("java.home") (usually JRE path)
        String javaHomeSysProp = System.getProperty("java.home");
        if (javaHomeSysProp != null && !javaHomeSysProp.isEmpty()) {
            Path javaHomePropPath = Paths.get(javaHomeSysProp);
            Path rtPath = javaHomePropPath.resolve("lib").resolve("rt.jar"); // JRE's rt.jar
            if (Files.isRegularFile(rtPath)) {
                rtJarPath = rtPath.toString();
                System.out.println("Found rt.jar via System.getProperty('java.home'): " + rtJarPath);
                return rtJarPath;
            }
        }
        if (rtJarPath == null) {
            System.err.println("Warning: rt.jar could not be located for Java 8 mode. Ensure a Java 8 JDK/JRE path is available or provided if needed.");
        }
        return rtJarPath;
    }

    private static int getJavaVersion() {
        String versionStr = System.getProperty("java.version");
        if (versionStr.startsWith("1.")) {
            // For Java 1.8, 1.7 etc. version is 8, 7
            String[] parts = versionStr.split("\\.");
            if (parts.length > 1 && parts[1].matches("\\d+")) {
                return Integer.parseInt(parts[1]);
            }
        } else {
            // For Java 9, 11, 17, 22 etc.
            String[] parts = versionStr.split("\\.|_|-"); // Split by common delimiters
            if (parts[0].matches("\\d+")) {
                return Integer.parseInt(parts[0]);
            }
        }
        System.err.println("Warning: Could not accurately parse Java version from: '" + versionStr + "'. Defaulting to 8 for safety.");
        return 8; // Default if parsing fails
    }

    private static String getClassNameFromType(Type type) {
        if (type instanceof RefType) {
            return ((RefType) type).getClassName();
        } else if (type instanceof ArrayType) {
            Type currentType = type;
            while (currentType instanceof ArrayType) {
                currentType = ((ArrayType) currentType).getElementType();
            }
            if (currentType instanceof RefType) {
                return ((RefType) currentType).getClassName();
            }
        }
        return null;
    }

    private static void addRelationship(String sourceClass, String targetClass, String type, String detail) {
        if (sourceClass == null || targetClass == null || sourceClass.isEmpty() || targetClass.isEmpty()) {
            return;
        }
        if (isJavaBuiltInClass(targetClass)) {
            return;
        }
        if (isJavaBuiltInClass(sourceClass)) {
            return;
        }
        if (sourceClass.equals(targetClass) && (type.equals("EXTENDS") || type.equals("IMPLEMENTS"))) {
            return;
        }
        List<String> row = new ArrayList<>();
        row.add(sourceClass);
        row.add(targetClass);
        row.add(type);
        row.add(detail);
        relationships.add(row);
    }

    private static void writeToCsv(String filePath) throws IOException {
        try (CSVWriter writer = new CSVWriter(new FileWriter(filePath))) {
//            writer.writeNext(new String[]{"SourceClass", "TargetClass", "RelationshipType", "Detail"});
            for (List<String> row : relationships) {
                writer.writeNext(row.toArray(new String[0]));
            }
        }
    }
}
