package poc;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/**
 * Minimal PoC harness for jackson-databind polymorphic-typing CVEs.
 *
 * Behavior:
 *   - Loads ObjectMapper via reflection (so this class compiles without jackson on the build classpath).
 *   - Enables default typing (the configuration the CVE PoCs assume).
 *   - Calls ObjectMapper.readValue(payload, Object.class).
 *   - Categorizes the outcome:
 *       BLOCKED     -> JsonMappingException / InvalidTypeIdException etc. saying type is not allowed
 *                      (i.e. SubTypeValidator rejected the gadget before instantiation)
 *       EXPLOIT_REACHED -> some other exception (most commonly ClassNotFoundException for the gadget
 *                      class, NoSuchMethodException, or actual side effects), indicating
 *                      jackson ACCEPTED the type and tried to instantiate it
 *       DESERIALIZED -> deserialization completed without exception (deep exploit reached)
 *
 * Exit codes mirror the categorization so a shell driver can branch on them.
 */
public class PocHarness {

    // Public bean target for the "bean-array" mode (CVE-2022-42004 BeanDeserializer test).
    public static class TestBean {
        public String name;
        public TestBean() {}
        public void setName(String n) { this.name = n; }
        public String getName() { return name; }
    }

    static final int EXIT_BLOCKED = 0;
    static final int EXIT_EXPLOIT_REACHED = 1;
    static final int EXIT_DESERIALIZED = 2;
    static final int EXIT_USAGE = 64;

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: PocHarness <payload-file> [--mode polymorphic|deep-json|nested-arrays]");
            System.exit(EXIT_USAGE);
        }
        String payloadPath = args[0];
        String mode = "polymorphic";
        for (int i = 1; i < args.length; i++) {
            if ("--mode".equals(args[i]) && i + 1 < args.length) {
                mode = args[++i];
            }
        }

        String payload = new String(Files.readAllBytes(Paths.get(payloadPath)));

        // Build ObjectMapper via reflection. This avoids requiring jackson on the compile classpath.
        Class<?> mapperCls = Class.forName("com.fasterxml.jackson.databind.ObjectMapper");
        Object mapper = mapperCls.getDeclaredConstructor().newInstance();

        // Enable default typing ONLY for polymorphic-gadget tests. Plain DoS tests
        // (depth-check, nested-arrays, etc.) want the default mapper with no type wrapping.
        if ("polymorphic".equals(mode)) {
            try {
                Method m = mapperCls.getMethod("enableDefaultTyping");
                m.invoke(mapper);
            } catch (NoSuchMethodException ignored) {
                // 2.10+ : enableDefaultTyping() removed; use enableDefaultTyping(DefaultTyping)
                Class<?> dtCls = Class.forName("com.fasterxml.jackson.databind.ObjectMapper$DefaultTyping");
                Object nonFinal = null;
                for (Object c : dtCls.getEnumConstants()) {
                    if ("NON_FINAL".equals(c.toString())) { nonFinal = c; break; }
                }
                Method m = mapperCls.getMethod("enableDefaultTyping", dtCls);
                m.invoke(mapper, nonFinal);
            }
        }

        // For "single-value-array" mode (CVE-2022-42003): enable UNWRAP_SINGLE_VALUE_ARRAYS
        Class<?> targetType = Object.class;
        if ("single-value-array".equals(mode) || "bean-array".equals(mode)) {
            Class<?> dfCls = Class.forName("com.fasterxml.jackson.databind.DeserializationFeature");
            Object unwrap = null;
            for (Object c : dfCls.getEnumConstants()) {
                if ("UNWRAP_SINGLE_VALUE_ARRAYS".equals(c.toString())) { unwrap = c; break; }
            }
            Method enableFeat = mapperCls.getMethod("enable", dfCls);
            enableFeat.invoke(mapper, unwrap);
            // "single-value-array" targets a primitive wrapper; "bean-array" targets a POJO bean
            // to specifically exercise BeanDeserializer._deserializeFromArray (CVE-2022-42004).
            targetType = "bean-array".equals(mode) ? TestBean.class : Boolean.class;
        }

        Class<?> readValueArg = Class.class;
        Method readValue = mapperCls.getMethod("readValue", String.class, readValueArg);

        try {
            Object result = readValue.invoke(mapper, payload, targetType);
            System.out.println("OUTCOME: DESERIALIZED");
            System.out.println("CLASS  : " + (result == null ? "null" : result.getClass().getName()));
            System.exit(EXIT_DESERIALIZED);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            String message = cause == null ? "" : (cause.getMessage() == null ? "" : cause.getMessage());
            String causeClassName = cause == null ? "" : cause.getClass().getName();
            String fullChain = causeChain(cause);

            // Discriminate by MESSAGE, not exception class:
            // jackson throws InvalidTypeIdException in BOTH the "type-blocked" and
            // "type-accepted-but-class-not-on-classpath" cases. The wording differs.
            String chainLower = fullChain.toLowerCase();

            // SubTypeValidator rejection signatures across jackson 2.9.x / 2.10+ / 2.13+
            // (jackson's actual wording when the validator blocks a class)
            boolean blocked =
                    chainLower.contains("prevented for security reasons")
                 || chainLower.contains("not allowed")
                 || chainLower.contains("illegal type")
                 || chainLower.contains("polymorphictypevalidator")
                 || chainLower.contains("denied resolution of")
                 || chainLower.contains("denied resolution");

            // Blocked signatures for DoS-type CVEs (depth check, single-value arrays, etc.)
            blocked = blocked
                 || chainLower.contains("json is too deeply nested")
                 || chainLower.contains("document nesting depth")
                 || chainLower.contains("input nesting")
                 || chainLower.contains("exceeds the maximum allowed")
                 || chainLower.contains("nesting depth")
                 || chainLower.contains("too deep")
                 || chainLower.contains("from deeply-nested")
                 || chainLower.contains("only single wrapper allowed");

            // Exploit-reached signatures: the type was accepted as a candidate but jackson
            // couldn't load the gadget class because it's not on our (deliberately empty) classpath,
            // OR a DoS pattern triggered (StackOverflowError, OutOfMemoryError).
            boolean exploitReached =
                    chainLower.contains("no such class found")
                 || chainLower.contains("classnotfoundexception")
                 || chainLower.contains("noclassdeffounderror")
                 || chainLower.contains("could not find class")
                 || chainLower.contains("stackoverflowerror")
                 || chainLower.contains("outofmemoryerror");

            if (blocked) {
                System.out.println("OUTCOME: BLOCKED");
                System.out.println("CAUSE  : " + causeClassName);
                System.out.println("MSG    : " + message);
                System.exit(EXIT_BLOCKED);
            }
            if (exploitReached) {
                System.out.println("OUTCOME: EXPLOIT_REACHED");
                System.out.println("CAUSE  : " + causeClassName);
                System.out.println("MSG    : " + message);
                System.exit(EXIT_EXPLOIT_REACHED);
            }
            // Unknown error — print and treat as exploit-reached for safety
            System.out.println("OUTCOME: EXPLOIT_REACHED (unclassified)");
            System.out.println("CAUSE  : " + causeClassName);
            System.out.println("MSG    : " + message);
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
