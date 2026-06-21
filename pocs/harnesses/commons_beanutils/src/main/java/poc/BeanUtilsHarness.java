package poc;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.Map;

/**
 * CVE-2014-0114 PoC — direct test of class-property access suppression.
 *
 * The 1.9.4 fix (and the spirit of the CVE-2014-0114 mitigation) makes
 * BeanUtilsBean's default PropertyUtilsBean SUPPRESS the "class" property,
 * so the Struts ClassLoader-manipulation attack via "class.classLoader.*"
 * is no longer possible by default.
 *
 * Test:
 *   BeanUtils.getProperty(bean, "class.name")
 *
 * - Vulnerable (1.9.1, 1.9.2): returns the bean's class FQN
 *   (proving the "class" property is read-accessible and so the
 *   "class.classLoader.*" Struts attack path is reachable).
 *
 * - Patched (1.9.4): throws NoSuchMethodException ("Unknown property 'class'")
 */
public class BeanUtilsHarness {

    public static class DummyBean {
        private String name = "dummy";
        public String getName() { return name; }
        public void setName(String n) { this.name = n; }
    }

    static final int EXIT_BLOCKED = 0;
    static final int EXIT_EXPLOIT_REACHED = 1;

    public static void main(String[] args) throws Exception {
        DummyBean bean = new DummyBean();
        Class<?> beanUtilsCls = Class.forName("org.apache.commons.beanutils.BeanUtils");
        Method getProperty = beanUtilsCls.getMethod("getProperty", Object.class, String.class);

        try {
            Object result = getProperty.invoke(null, bean, "class.name");
            // VULNERABLE: "class" property was readable; result is the class name.
            // This proves the Struts class.classLoader.* attack surface is exposed.
            String s = result == null ? "null" : result.toString();
            if (s.contains("DummyBean") || s.contains("BeanUtilsHarness")) {
                System.out.println("OUTCOME: EXPLOIT_REACHED");
                System.out.println("DETAIL : class.name was readable; value=" + s);
                System.out.println("CONSEQ : class.classLoader.* attack path is reachable");
                System.exit(EXIT_EXPLOIT_REACHED);
            }
            System.out.println("OUTCOME: BLOCKED");
            System.out.println("DETAIL : class.name returned non-revealing value=" + s);
            System.exit(EXIT_BLOCKED);
        } catch (InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            String msg = cause == null ? "" : (cause.getMessage() == null ? "" : cause.getMessage());
            String fc = cause == null ? "" : cause.getClass().getName();
            String low = (msg + " " + fc).toLowerCase();
            boolean blocked =
                    low.contains("nosuchmethodexception")
                 || low.contains("unknown property 'class'")
                 || low.contains("unknown property");
            if (blocked) {
                System.out.println("OUTCOME: BLOCKED");
                System.out.println("CAUSE  : " + fc);
                System.out.println("MSG    : " + msg);
                System.exit(EXIT_BLOCKED);
            }
            System.out.println("OUTCOME: EXPLOIT_REACHED (unclassified)");
            System.out.println("CAUSE  : " + fc);
            System.out.println("MSG    : " + msg);
            System.exit(EXIT_EXPLOIT_REACHED);
        }
    }
}
