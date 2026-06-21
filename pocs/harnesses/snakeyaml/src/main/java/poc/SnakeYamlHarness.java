package poc;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * PoC harness for SnakeYAML DoS CVE-2022-25857 (unbounded alias expansion).
 *
 * - Vulnerable snakeyaml (<=1.32): loadAll() expands aliases recursively, causing
 *   exponential blowup (OutOfMemoryError or hang).
 * - Patched snakeyaml (1.33+): throws YAMLException with message about
 *   "Number of aliases for non-scalar nodes exceeds the specified max=...".
 */
public class SnakeYamlHarness {

    static final int EXIT_BLOCKED = 0;
    static final int EXIT_EXPLOIT_REACHED = 1;
    static final int EXIT_DESERIALIZED = 2;
    static final int EXIT_USAGE = 64;

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: SnakeYamlHarness <yaml-file>");
            System.exit(EXIT_USAGE);
        }
        String yaml = new String(Files.readAllBytes(Paths.get(args[0])));

        Class<?> yamlCls = Class.forName("org.yaml.snakeyaml.Yaml");
        Object yamlObj = yamlCls.getDeclaredConstructor().newInstance();
        Method load = yamlCls.getMethod("load", String.class);

        long t0 = System.currentTimeMillis();
        try {
            Object result = load.invoke(yamlObj, yaml);
            long elapsed = System.currentTimeMillis() - t0;
            System.out.println("OUTCOME: DESERIALIZED");
            System.out.println("ELAPSED: " + elapsed + " ms");
            System.out.println("CLASS  : " + (result == null ? "null" : result.getClass().getName()));
            System.exit(EXIT_DESERIALIZED);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            String msg = cause == null ? "" : (cause.getMessage() == null ? "" : cause.getMessage());
            String fullChain = causeChain(cause).toLowerCase();
            String causeClassName = cause == null ? "" : cause.getClass().getName();

            boolean blocked =
                    fullChain.contains("number of aliases")
                 || fullChain.contains("exceeds the specified max")
                 || fullChain.contains("nesting depth exceeded")
                 || fullChain.contains("depth exceeded max")
                 || fullChain.contains("global tag is not allowed")
                 || fullChain.contains("could not determine a constructor")
                 || (fullChain.contains("alias") && fullChain.contains("exceed"));
            boolean exploitReached =
                    fullChain.contains("outofmemoryerror")
                 || fullChain.contains("stackoverflowerror");

            if (blocked) {
                System.out.println("OUTCOME: BLOCKED");
                System.out.println("CAUSE  : " + causeClassName);
                System.out.println("MSG    : " + msg);
                System.exit(EXIT_BLOCKED);
            }
            if (exploitReached) {
                System.out.println("OUTCOME: EXPLOIT_REACHED");
                System.out.println("CAUSE  : " + causeClassName);
                System.out.println("MSG    : " + msg);
                System.exit(EXIT_EXPLOIT_REACHED);
            }
            System.out.println("OUTCOME: EXPLOIT_REACHED (unclassified)");
            System.out.println("CAUSE  : " + causeClassName);
            System.out.println("MSG    : " + msg);
            System.exit(EXIT_EXPLOIT_REACHED);
        }
    }

    static String causeChain(Throwable t) {
        StringBuilder sb = new StringBuilder();
        while (t != null) {
            sb.append(t.getClass().getName()).append(": ").append(t.getMessage()).append("\n");
            t = t.getCause();
        }
        return sb.toString();
    }
}
