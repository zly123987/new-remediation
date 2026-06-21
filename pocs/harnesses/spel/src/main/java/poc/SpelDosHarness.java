package poc;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/**
 * SpEL DoS variants:
 *   --kind=expr-length   : huge expression (CVE-2023-20863, MAX_EXPRESSION_LENGTH)
 *   --kind=regex-length  : matches operator with huge regex (CVE-2023-20861, MAX_REGEX_LENGTH)
 *   --kind=repeated-text : 'x' * N (CVE-2023-20861, MAX_REPEATED_TEXT_SIZE)
 */
public class SpelDosHarness {
    public static void main(String[] args) throws Exception {
        String kind = "expr-length";
        for (int i = 0; i < args.length; i++) {
            if ("--kind".equals(args[i]) && i + 1 < args.length) kind = args[++i];
        }
        Class<?> parserCls = Class.forName("org.springframework.expression.spel.standard.SpelExpressionParser");
        Object parser = parserCls.getDeclaredConstructor().newInstance();
        Method parseExpr = parserCls.getMethod("parseExpression", String.class);

        String expr;
        switch (kind) {
            case "regex-length":
                StringBuilder sbR = new StringBuilder("'aaa' matches '");
                for (int i = 0; i < 200000; i++) sbR.append('a');
                sbR.append("'");
                expr = sbR.toString();
                break;
            case "repeated-text":
                expr = "'aa'.repeat(200000)";
                break;
            case "expr-length":
            default:
                StringBuilder sb = new StringBuilder("1");
                for (int i = 0; i < 100000; i++) sb.append("+1");
                expr = sb.toString();
                break;
        }

        try {
            Object e = parseExpr.invoke(parser, expr);
            Method getValue = e.getClass().getMethod("getValue");
            Object result = getValue.invoke(e);
            System.out.println("OUTCOME: DESERIALIZED");
            System.out.println("CLASS  : " + (result == null ? "null" : result.getClass().getName()));
            System.exit(2);
        } catch (InvocationTargetException ite) {
            Throwable c = ite.getCause();
            String msg = c == null ? "" : (c.getMessage() == null ? "" : c.getMessage());
            String fc = c == null ? "" : c.getClass().getName();
            String low = (msg + " " + fc).toLowerCase();
            boolean blocked = low.contains("max_expression_length")
                 || low.contains("max_regex_length")
                 || low.contains("max_repeated_text")
                 || low.contains("max_concatenated_string")
                 || low.contains("max_array_elements")
                 || low.contains("exceeding the threshold")
                 || low.contains("el107") || low.contains("el108");
            boolean exploit = low.contains("outofmemoryerror") || low.contains("stackoverflowerror");
            if (blocked) { System.out.println("OUTCOME: BLOCKED"); System.out.println("CAUSE  : " + fc); System.out.println("MSG    : " + msg); System.exit(0); }
            if (exploit) { System.out.println("OUTCOME: EXPLOIT_REACHED"); System.out.println("CAUSE  : " + fc); System.out.println("MSG    : " + msg); System.exit(1); }
            System.out.println("OUTCOME: EXPLOIT_REACHED (unclassified)");
            System.out.println("CAUSE  : " + fc);
            System.out.println("MSG    : " + msg);
            System.exit(1);
        }
    }
}
