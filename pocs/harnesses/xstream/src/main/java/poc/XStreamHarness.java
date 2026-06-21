package poc;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * CVE-2020-26217 PoC: XStream RCE via dynamic proxy / EventHandler gadget.
 *
 * - Vulnerable XStream <=1.4.13: fromXML() deserializes the payload, leading to
 *   ProcessBuilder.start() (RCE) via the JDK EventHandler proxy.
 *
 * - Patched XStream 1.4.14+: ForbiddenClassException thrown for blacklisted classes.
 */
public class XStreamHarness {

    static final int EXIT_BLOCKED = 0;
    static final int EXIT_EXPLOIT_REACHED = 1;
    static final int EXIT_USAGE = 64;

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("Usage: XStreamHarness <xml-payload>");
            System.exit(EXIT_USAGE);
        }
        String xml = new String(Files.readAllBytes(Paths.get(args[0])));

        Class<?> xsCls = Class.forName("com.thoughtworks.xstream.XStream");
        Object xs = xsCls.getDeclaredConstructor().newInstance();
        Method fromXML = xsCls.getMethod("fromXML", String.class);

        try {
            Object result = fromXML.invoke(xs, xml);
            System.out.println("OUTCOME: EXPLOIT_REACHED");
            System.out.println("DETAIL : fromXML() returned without rejection; gadget deserialization completed");
            System.out.println("CLASS  : " + (result == null ? "null" : result.getClass().getName()));
            System.exit(EXIT_EXPLOIT_REACHED);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            String msg = cause == null ? "" : (cause.getMessage() == null ? "" : cause.getMessage());
            String fc = cause == null ? "" : cause.getClass().getName();
            String low = (msg + " " + fc).toLowerCase();

            boolean blocked =
                    low.contains("forbiddenclass")
                 || low.contains("forbidden class")
                 || low.contains("not whitelisted")
                 || low.contains("security framework of xstream")
                 || low.contains("xstream forbidden");
            boolean exploitReached =
                    low.contains("processbuilder")
                 || low.contains("runtime.exec")
                 || low.contains("cannot run program");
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
