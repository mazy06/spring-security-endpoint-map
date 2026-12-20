package endpoints;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import endpoints.Project.*;
import java.util.*;
import java.util.regex.*;
import java.util.stream.Collectors;

/** Reads the filter chains and the annotations of Spring Security, and decides who may call each address. */
final class Security {
    private static final String MATCHERS = "requestMatchers|antMatchers|mvcMatchers|regexMatchers|pathMatchers|anyRequest|anyExchange";
    private static final String DECISIONS = "permitAll|anonymous|authenticated|fullyAuthenticated|rememberMe|denyAll|hasRole|hasAnyRole|hasAllRoles|hasAuthority|hasAnyAuthority|hasAllAuthorities|hasIpAddress|hasScope|hasAnyScope|access";
    private static final Pattern ROLE = Pattern.compile("has(?:Any|All)?(Role|Authority|Scope|Roles|Authorities)\\(([^)]*)\\)");

    /** One line of a filter chain. @param method null for every method; @param unknown a matcher the tool cannot read */
    record Rule(String method, List<String> patterns, boolean any, boolean regex, boolean unknown, Access access, Source source, MethodCallExpr node, int line, List<Endpoint> reached) {
        boolean matches(Endpoint e) {
            if (method != null && !method.equals(e.method())) return false;
            return any || patterns.stream().anyMatch(p -> regex ? e.path().replaceAll("\\{[^/]*}", "1").matches(p) : Security.matches(p, e.path()));
        }
        String label() { return (method == null ? "" : method + " ") + (any ? "toutes les autres adresses" : unknown ? node.getArguments().stream().map(Object::toString).collect(Collectors.joining(", ")) : String.join(", ", patterns)); }
    }

    /** @param scope addresses handled by the chain, null for all; @param legacy authorizeRequests(), which lets unknown addresses through */
    record Chain(String name, Source source, MethodDeclaration node, List<String> scope, int order, boolean legacy, boolean rules, List<Rule> list) {
        boolean covers(Endpoint e) { return scope == null || scope.stream().anyMatch(p -> Security.matches(p, e.path())); }
    }

    record Verdict(Access access, Access filter, Access annotation, Chain chain, Rule rule) {}

    final Project p;
    final List<Chain> chains = new ArrayList<>();
    final List<Rule> ignoring = new ArrayList<>();
    final Map<Endpoint, Verdict> verdicts = new LinkedHashMap<>();
    /** Annotations that Spring really reads. */
    boolean prePost, secured, jsr250;

    Security(Project p) {
        this.p = p;
        for (Source s : p.sources) {
            for (AnnotationExpr a : s.unit().findAll(AnnotationExpr.class)) {
                String n = a.getName().getIdentifier(), text = a.toString().replace(" ", "");
                if (n.equals("EnableMethodSecurity") || n.equals("EnableReactiveMethodSecurity")) { prePost |= !text.contains("prePostEnabled=false"); secured |= text.contains("securedEnabled=true"); jsr250 |= text.contains("jsr250Enabled=true"); }
                if (n.equals("EnableGlobalMethodSecurity")) { prePost |= text.contains("prePostEnabled=true"); secured |= text.contains("securedEnabled=true"); jsr250 |= text.contains("jsr250Enabled=true"); }
            }
            for (MethodDeclaration m : s.unit().findAll(MethodDeclaration.class)) {
                if (m.getBody().isEmpty()) continue;
                String type = m.getType().asString();
                boolean adapter = m.getNameAsString().equals("configure") && m.getParameters().stream().anyMatch(x -> x.getType().asString().equals("HttpSecurity"));
                if (type.matches("SecurityFilterChain|DefaultSecurityFilterChain|SecurityWebFilterChain") && m.getAnnotationByName("Bean").isPresent() || adapter) chain(s, m);
                if (type.equals("WebSecurityCustomizer") || m.getParameters().stream().anyMatch(x -> x.getType().asString().equals("WebSecurity"))) ignoring(s, m);
            }
        }
        chains.sort(Comparator.comparingInt(Chain::order));
        for (Endpoint e : p.endpoints) verdicts.put(e, verdict(e));
    }

    private Verdict verdict(Endpoint e) {
        Access annotation = annotation(e);
        for (Rule r : ignoring) if (r.matches(e)) { r.reached.add(e); return new Verdict(r.access.and(annotation), r.access, annotation, null, r); }
        if (chains.isEmpty()) { Access a = p.security ? Access.signedIn("réglage par défaut de Spring Boot") : Access.open("Spring Security absent"); return new Verdict(a.and(annotation), a, annotation, null, null); }
        for (Chain c : chains) {
            if (!c.covers(e)) continue;
            for (Rule r : c.list) if (r.matches(e)) { r.reached.add(e); return new Verdict(r.access.and(annotation), r.access, annotation, c, r); }
            Access a = c.rules && !c.legacy ? Access.denied("aucune règle dans " + c.name) : Access.open("aucune règle dans " + c.name);
            return new Verdict(a.and(annotation), a, annotation, c, null);
        }
        Access a = Access.open("aucun filtre ne couvre cette adresse");
        return new Verdict(a.and(annotation), a, annotation, null, null);
    }

    // ---- Filter chains ---------------------------------------------------------------------

    private void chain(Source s, MethodDeclaration m) {
        AnnotationExpr profile = m.getAnnotationByName("Profile").or(() -> m.findAncestor(ClassOrInterfaceDeclaration.class).flatMap(c -> c.getAnnotationByName("Profile"))).orElse(null);
        if (profile != null && profile.toString().matches("(?i).*\"(dev|local|test|e2e|h2|!prod)[\\w-]*\".*")) { p.warnings.add("Filtre ignoré, réservé au profil " + profile.toString().replaceAll("^.*\\((.*)\\)$", "$1") + " : " + m.getNameAsString()); return; }
        AnnotationExpr o = m.getAnnotationByName("Order").or(() -> m.findAncestor(ClassOrInterfaceDeclaration.class).flatMap(c -> c.getAnnotationByName("Order"))).orElse(null);
        int order = o == null ? Integer.MAX_VALUE : order(Project.member(o, "value"));
        List<String> scope = null;
        List<Rule> rules = new ArrayList<>();
        boolean legacy = false, has = false;
        for (MethodCallExpr c : m.findAll(MethodCallExpr.class)) {
            String n = c.getNameAsString();
            if (n.matches("securityMatcher|antMatcher|mvcMatcher|regexMatcher") && c.getScope().map(x -> !x.toString().matches("\\w*RequestMatcher")).orElse(false) || n.equals("securityMatchers")) {
                List<String> found = new ArrayList<>();
                List<Expression> args = n.equals("securityMatchers") ? c.findAll(MethodCallExpr.class).stream().filter(x -> x != c && x.getNameAsString().matches(MATCHERS)).flatMap(x -> x.getArguments().stream()).toList() : c.getArguments();
                for (Expression a : args) { Pattern2 x = pattern(a); if (x != null && x.paths != null) found.addAll(x.paths); }
                if (found.isEmpty()) p.warnings.add("Filtre ignoré, sa portée dépend de la requête : " + m.getNameAsString());
                // Without its addresses, the chain must not be taken for the one that handles everything.
                scope = scope == null ? found : scope;
                if (!found.isEmpty()) { scope = new ArrayList<>(scope); scope.addAll(found); }
            }
            if (n.matches("authorizeHttpRequests|authorizeRequests|authorizeExchange")) { has = true; legacy |= n.equals("authorizeRequests"); }
            Rule r = rule(s, c);
            if (r != null) rules.add(r);
        }
        // Calls of a chain are nested: the position of the name gives the order of the source.
        rules.sort(Comparator.comparingInt(Rule::line).thenComparing(r -> r.node.getName().getBegin().map(b -> b.column).orElse(0)));
        chains.add(new Chain(m.getNameAsString(), s, m, scope, order, legacy, has || !rules.isEmpty(), rules));
    }

    private static int order(Expression e) {
        String t = e == null ? "" : e.toString().replace(" ", "");
        if (t.matches("-?\\d+")) return Integer.parseInt(t);
        Matcher m = Pattern.compile("HIGHEST_PRECEDENCE(?:\\+(\\d+))?").matcher(t);
        return m.find() ? Integer.MIN_VALUE + (m.group(1) == null ? 0 : Integer.parseInt(m.group(1))) : Integer.MAX_VALUE - 5;
    }

    /** A matcher followed by its decision, as in requestMatchers("/a").permitAll(). */
    private Rule rule(Source s, MethodCallExpr decision) {
        if (!decision.getNameAsString().matches(DECISIONS) || !(decision.getScope().orElse(null) instanceof MethodCallExpr matcher) || !matcher.getNameAsString().matches(MATCHERS)) return null;
        return rule(s, matcher, access(decision, s));
    }

    private Rule rule(Source s, MethodCallExpr matcher, Access access) {
        boolean any = matcher.getNameAsString().matches("anyRequest|anyExchange"), unknown = false;
        String method = null;
        List<String> patterns = new ArrayList<>();
        for (Expression a : matcher.getArguments()) {
            Matcher h = Pattern.compile("^(?:HttpMethod\\.)?(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)$").matcher(a.toString());
            if (h.matches()) { method = h.group(1); continue; }
            Pattern2 x = pattern(a);
            if (x == null || x.paths == null) { unknown = true; continue; }
            patterns.addAll(x.paths);
            if (x.method != null) method = x.method;
        }
        if (method != null && patterns.isEmpty() && !unknown) any = true;
        int line = matcher.getName().getBegin().map(b -> b.line).orElse(1);
        if (unknown) p.warnings.add("Adresses inconnues dans " + s.file() + ":" + line + " : " + matcher.getArguments());
        return new Rule(method, patterns, any, matcher.getNameAsString().equals("regexMatchers"), unknown, access, s, matcher, line, new ArrayList<>());
    }

    private record Pattern2(String method, List<String> paths) {}

    /** Addresses named by an argument: a string, a constant, an array or a RequestMatcher. */
    private Pattern2 pattern(Expression a) {
        List<String> v = p.values(a);
        if (v != null) return new Pattern2(null, v.stream().map(p::resolve).map(x -> x.startsWith("/") || x.startsWith("*") || x.startsWith("^") ? x : "/" + x).toList());
        String t = a.toString();
        if (t.contains("EndpointRequest")) return new Pattern2(null, List.of("/actuator/**"));
        if (t.contains("toStaticResources")) return new Pattern2(null, List.of("/css/**", "/js/**", "/images/**", "/webjars/**", "/favicon.*"));
        if (t.contains("toH2Console")) return new Pattern2(null, List.of("/h2-console/**"));
        List<Expression> args = a instanceof ObjectCreationExpr o && o.getType().getNameAsString().matches("AntPathRequestMatcher|MvcRequestMatcher|PathPatternParserServerWebExchangeMatcher") ? o.getArguments()
            : a instanceof MethodCallExpr c && c.getNameAsString().matches("antMatcher|pattern|matcher|pathPattern") ? c.getArguments() : List.of();
        String method = null;
        List<String> paths = new ArrayList<>();
        for (Expression x : args) {
            if (x.toString().matches("\"?(HttpMethod\\.)?(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)(\\.name\\(\\))?\"?")) { method = x.toString().replaceAll("\"|HttpMethod\\.|\\.name\\(\\)", ""); continue; }
            List<String> y = p.values(x);
            if (y != null) paths.addAll(y);
        }
        return paths.isEmpty() ? null : new Pattern2(method, paths);
    }

    private Access access(MethodCallExpr c, Source s) {
        String by = s.file().replaceAll("^.*/", "") + ":" + c.getName().getBegin().map(b -> b.line).orElse(1), n = c.getNameAsString();
        return switch (n) {
            case "permitAll", "anonymous" -> Access.open(by);
            case "authenticated", "fullyAuthenticated", "rememberMe" -> Access.signedIn(by);
            case "denyAll" -> Access.denied(by);
            case "access" -> { String t = c.getArguments().stream().map(a -> { List<String> v = p.values(a); return v == null ? a.toString() : String.join(" ", v); }).collect(Collectors.joining(" ")); yield expression(t, by); }
            case "hasIpAddress" -> Access.roles(List.of("adresse IP"), by);
            default -> Access.roles(c.getArguments().stream().flatMap(a -> names(a).stream()).toList(), by);
        };
    }

    private List<String> names(Expression a) {
        List<String> v = p.values(a);
        return v != null ? v : List.of(a.toString().replaceAll("\\.(name|toString|getAuthority|getName)\\(\\)$", "").replaceAll("^.*\\.", ""));
    }

    private void ignoring(Source s, MethodDeclaration m) {
        String by = s.file().replaceAll("^.*/", "");
        for (MethodCallExpr c : m.findAll(MethodCallExpr.class)) if (c.getNameAsString().matches(MATCHERS) && c.toString().contains("ignoring()")) ignoring.add(rule(s, c, Access.open(by + ":" + c.getName().getBegin().map(b -> b.line).orElse(1) + ", hors de Spring Security")));
    }

    // ---- Annotations -----------------------------------------------------------------------

    /** What the expression of @PreAuthorize asks for. */
    static Access expression(String text, String by) {
        String t = text.strip();
        if (t.matches("permitAll(\\(\\))?|true|isAnonymous\\(\\)")) return Access.open(by);
        if (t.matches("denyAll(\\(\\))?|false")) return Access.denied(by);
        if (t.matches("is(Fully)?Authenticated\\(\\)|.*AuthenticatedAuthorizationManager.*")) return Access.signedIn(by);
        List<String> roles = new ArrayList<>();
        for (Matcher m = ROLE.matcher(t); m.find(); ) for (Matcher q = Pattern.compile("['\"]([^'\"]+)['\"]").matcher(m.group(2)); q.find(); ) roles.add(q.group(1));
        return Access.roles(roles.isEmpty() ? List.of("règle personnalisée") : roles, by);
    }

    record Guard(AnnotationExpr node, String name, Access access, boolean active) {}

    private Access annotation(Endpoint e) { return guards(e).stream().filter(Guard::active).map(Guard::access).reduce(Access::and).orElse(null); }

    /** Security annotations of the handler; without any, those of its class and parents. */
    List<Guard> guards(Endpoint e) {
        List<Guard> own = read(e.node().getAnnotations(), new HashSet<>());
        if (!own.isEmpty()) return own;
        for (ClassOrInterfaceDeclaration t : p.family(e.type())) {
            List<Guard> g = t.getMethods().stream().filter(m -> m != e.node() && m.getNameAsString().equals(e.handler()) && m.getParameters().size() == e.node().getParameters().size()).flatMap(m -> read(m.getAnnotations(), new HashSet<>()).stream()).toList();
            if (!g.isEmpty()) return g;
        }
        for (ClassOrInterfaceDeclaration t : p.family(e.type())) { List<Guard> g = read(t.getAnnotations(), new HashSet<>()); if (!g.isEmpty()) return g; }
        return List.of();
    }

    private List<Guard> read(List<AnnotationExpr> all, Set<String> seen) {
        List<Guard> out = new ArrayList<>();
        for (AnnotationExpr a : all) {
            String n = a.getName().getIdentifier(), by = "@" + n;
            Expression v = Project.member(a, "value");
            List<String> text = v == null ? null : p.values(v);
            switch (n) {
                case "PreAuthorize" -> out.add(new Guard(a, by, expression(text == null ? String.valueOf(v) : String.join("", text), by), prePost));
                case "Secured" -> out.add(new Guard(a, by, Access.roles(text == null ? names(v) : text, by), secured));
                case "RolesAllowed" -> out.add(new Guard(a, by, Access.roles(text == null ? names(v) : text, by), jsr250));
                case "DenyAll" -> out.add(new Guard(a, by, Access.denied(by), jsr250));
                default -> { AnnotationDeclaration m = p.meta.get(n); if (m != null && seen.add(n)) read(m.getAnnotations(), seen).forEach(g -> out.add(new Guard(a, "@" + n, new Access(g.access.kind(), g.access.roles(), "@" + n), g.active))); }
            }
        }
        return out;
    }

    // ---- Addresses -------------------------------------------------------------------------

    /** Ant and PathPattern matching; a variable of the endpoint counts as one segment. */
    static boolean matches(String pattern, String path) {
        if (pattern.equals("/**") || pattern.equals("**") || pattern.equals("*")) return true;
        return match(pattern.replaceAll("^/|/$", "").split("/"), 0, path.replaceAll("^/|/$", "").split("/"), 0);
    }

    private static boolean match(String[] p, int i, String[] s, int j) {
        if (i == p.length) return j == s.length;
        if (p[i].equals("**") || p[i].matches("\\{\\*\\w+}")) { for (int k = j; k <= s.length; k++) if (match(p, i + 1, s, k)) return true; return false; }
        return j < s.length && segment(p[i], s[j]) && match(p, i + 1, s, j + 1);
    }

    private static boolean segment(String p, String s) {
        Matcher named = Pattern.compile("\\{\\w+(?::(.*))?}").matcher(p);
        if (named.matches()) return named.group(1) == null || s.startsWith("{") || s.matches(named.group(1));
        if (p.equals("*")) return true;
        StringBuilder r = new StringBuilder();
        for (char c : p.toCharArray()) r.append(c == '*' ? ".*" : c == '?' ? "." : Pattern.quote(String.valueOf(c)));
        return s.matches(r.toString());
    }

    /** Is every address of b also matched by a? */
    static boolean covers(Rule a, Rule b) {
        if (a.unknown || a.regex || b.regex || a.method != null && !a.method.equals(b.method)) return false;
        if (a.any) return true;
        return !b.any && !b.unknown && b.patterns.stream().allMatch(x -> a.patterns.stream().anyMatch(y -> y.equals(x) || matches(y, x.replace("**", "a/b").replace("*", "a"))
            && (!x.contains("**") || y.contains("**"))));
    }
}
