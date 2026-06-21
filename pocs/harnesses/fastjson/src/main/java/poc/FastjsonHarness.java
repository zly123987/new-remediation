package poc;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * Fastjson AutoType PoC harness.
 *
 * CVE-2022-25845 (fastjson <=1.2.80, fixed in 1.2.83):
 *   Fastjson's "AutoType" feature can be exploited via @type to load
 *   arbitrary classes. Even with safeMode disabled, recent versions
 *   added a denied-class list that blocks known gadget chains.
 *
 * - Vulnerable: JSON.parse(payload, Feature.SupportAutoType) accepts the
 *   gadget @type and instantiates the gadget class, often triggering a side effect.
 *
 * - Patched: throws com.alibaba.fastjson.JSONException with message about
 *   "autoType is not support" or similar.
 */
public class FastjsonHarness {
    static final int EXIT_BLOCKED = 0;
    static final int EXIT_EXPLOIT_REACHED = 1;
    static final int EXIT_USAGE = 64;

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: FastjsonHarness <payload.json>");
            System.exit(EXIT_USAGE);
        }
        String payload = new String(Files.readAllBytes(Paths.get(args[0])));

        Class<?> jsonCls = Class.forName("com.alibaba.fastjson.JSON");
        Method parseObject = jsonCls.getMethod("parseObject", String.class);

        try {
            Object result = parseObject.invoke(null, payload);
            System.out.println("OUTCOME: EXPLOIT_REACHED");
            System.out.println("DETAIL : parseObject() returned without rejecting @type");
            System.out.println("CLASS  : " + (result == null ? "null" : result.getClass().getName()));
            System.exit(EXIT_EXPLOIT_REACHED);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            String msg = cause == null ? "" : (cause.getMessage() == null ? "" : cause.getMessage());
            String fc = cause == null ? "" : cause.getClass().getName();
            String low = (msg + " " + fc).toLowerCase();
            boolean blocked =
                    low.contains("autotype is not support")
                 || low.contains("autotype is not supported")
                 || low.contains("autotypesupport")
                 || low.contains("blacklist")
                 || low.contains("autotype no support")
                 || low.contains("checkautotype error")
                 || low.contains("expect 'true' or 'false'");
            boolean exploitReached =
                    low.contains("classnotfoundexception")
                 || low.contains("nosuchmethodexception")
                 || low.contains("jdbcrowsetimpl")
                 || low.contains("naming")
                 || low.contains("javax.naming");
            if (blocked) {
                System.out.println("OUTCOME: BLOCKED");
                System.out.println("CAUSE  : " + fc);
                System.out.println("MSG    : " + msg);
                System.exit(EXIT_BLOCKED);
            }
            if (exploitReached) {
                System.out.println("OUTCOME: EXPLOIT_REACHED");
                System.out.println("CAUSE  : " + fc);
                System.out.println("MSG    : " + msg);
                System.exit(EXIT_EXPLOIT_REACHED);
            }
            System.out.println("OUTCOME: EXPLOIT_REACHED (unclassified)");
            System.out.println("CAUSE  : " + fc);
            System.out.println("MSG    : " + msg);
            System.exit(EXIT_EXPLOIT_REACHED);
        }
    }
}
