package poc;

import java.lang.reflect.Method;

/**
 * CVE-2023-46750 PoC: Apache Shiro InvalidRequestFilter URL-encoded path-traversal bypass.
 *
 * - Vulnerable shiro-web <=1.13.0: the filter checks decoded URI for traversal but does
 *   NOT check for percent-encoded period (%2e) / forward-slash (%2f), and does not
 *   reject /..; or /.; path-rewrite traversal patterns. An attacker can bypass
 *   authentication by encoding the path with %2e or appending /.; to a path.
 *
 * - Patched shiro-web 1.13.1+ / 2.0.0+: containsEncodedPeriods, containsEncodedForwardSlash,
 *   and blockRewriteTraversal checks reject these URIs.
 *
 * Test:
 *   Two test URIs: "/admin/%2e%2e/secret" and "/api/.;jsessionid=abc/admin"
 *   For each: call InvalidRequestFilter.containsTraversal(uri) and similar private methods
 *   via reflection. Vulnerable returns false (allows). Patched returns true (rejects).
 */
public class ShiroHarness {
    static final int EXIT_BLOCKED = 0;
    static final int EXIT_EXPLOIT_REACHED = 1;

    public static void main(String[] args) throws Exception {
        Class<?> filterCls = Class.forName("org.apache.shiro.web.filter.InvalidRequestFilter");
        Object filter = filterCls.getDeclaredConstructor().newInstance();

        // Two attack URIs that the vulnerable filter SHOULD have caught:
        String[] uris = {
            "/admin/%2e%2e/secret",          // encoded period traversal
            "/api/.;jsessionid=abc/admin",   // rewrite-traversal pattern /.;
        };

        int blockedCount = 0;
        int allowedCount = 0;
        StringBuilder detail = new StringBuilder();

        for (String uri : uris) {
            // Probe the private check methods via reflection. We call the methods
            // that the fix introduced/extended: containsTraversal, containsEncodedPeriods.
            boolean trav = invokePrivate(filterCls, filter, "containsTraversal", uri);
            boolean encPeriod = false;
            try {
                encPeriod = invokePrivate(filterCls, filter, "containsEncodedPeriods", uri);
            } catch (NoSuchMethodException e) {
                // Vulnerable version does not have this method at all
                encPeriod = false;
            }
            boolean blocked = trav || encPeriod;
            detail.append("  uri=").append(uri)
                  .append(" containsTraversal=").append(trav)
                  .append(" containsEncodedPeriods=").append(encPeriod)
                  .append("\n");
            if (blocked) blockedCount++; else allowedCount++;
        }

        System.out.println("RESULT:");
        System.out.print(detail.toString());
        if (allowedCount == 0) {
            System.out.println("OUTCOME: BLOCKED  (filter rejected all " + uris.length + " attack URIs)");
            System.exit(EXIT_BLOCKED);
        } else {
            System.out.println("OUTCOME: EXPLOIT_REACHED  (filter accepted " + allowedCount + " of " + uris.length + " attack URIs)");
            System.exit(EXIT_EXPLOIT_REACHED);
        }
    }

    static boolean invokePrivate(Class<?> cls, Object instance, String name, String arg) throws Exception {
        Method m = cls.getDeclaredMethod(name, String.class);
        m.setAccessible(true);
        return (Boolean) m.invoke(instance, arg);
    }
}
