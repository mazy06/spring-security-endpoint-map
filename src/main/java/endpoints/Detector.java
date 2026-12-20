package endpoints;

import static endpoints.Finding.Severity.*;

import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.comments.Comment;
import com.github.javaparser.ast.expr.*;
import endpoints.Finding.Step;
import endpoints.Project.*;
import endpoints.Security.*;
import java.util.*;
import java.util.regex.*;
import java.util.stream.Collectors;

/** Compares what each address allows with what its name and its neighbours suggest. */
final class Detector {
    private static final Pattern IGNORE = Pattern.compile("endpoint-ignore:?\\s+((?:SE\\d{3}[,\\s]*)+)");
    /** Addresses that must be reachable before signing in. */
    private static final Pattern PUBLIC = Pattern.compile("(?i)(log-?in|log-?out|sign-?(in|up|out)|auth|register|registration|inscription|connexion|token|refresh|forgot|reset|password|verify|activate|confirm|callback|oauth|sso|contact|newsletter|health|error|csrf)");
    private static final Pattern WEBHOOK = Pattern.compile("(?i)(web-?hooks?|ipn|notify-url)");
    private static final Pattern ADMIN = Pattern.compile("(?i)(^|[/-])(admin\\w*|actuator|internal|management|backoffice|back-office|superadmin|debug)([/-]|$)");
    private static final Pattern PERSONAL = Pattern.compile("(?i)(^|[/-])(users?|customers?|clients?|accounts?|orders?|invoices?|payments?|factures?|commandes?|comptes?|utilisateurs?|paiements?|exports?|backups?|audit\\w*|logs?|documents?|messages?|contracts?|contrats?)([/-]|$)");
    private static final Pattern TECHNICAL = Pattern.compile("(?i)^(/\\*\\*?|/|/(error|login|logout|oauth2?|saml2?|actuator|swagger\\S*|v[23]/api-docs|api-docs|webjars|css|js|img|images|assets|static|public|resources|fonts|favicon\\S*|robots\\S*|index\\S*|h2-console|ws|websocket|graphql|graphiql|\\.well-known|sitemap\\S*|media|uploads|files)(/.*)?|.*\\*\\.\\w+|.*(swagger|api-docs|openapi|login/oauth2).*)$");

    private final Project p;
    private final Security s;
    private final List<Finding> findings = new ArrayList<>();

    Detector(Security s) { this.s = s; this.p = s.p; }

    List<Finding> run() {
        p.endpoints.forEach(this::endpoint);
        neighbours();
        ignoredAnnotations();
        s.chains.forEach(this::chain);
        names();
        configuration();
        findings.sort(Comparator.comparing(Finding::severity).thenComparing(Finding::rule).thenComparing(Finding::file).thenComparing(Finding::line));
        return findings;
    }

    // ---- Addresses -------------------------------------------------------------------------

    private void endpoint(Endpoint e) {
        Verdict v = s.verdicts.get(e);
        String handler = e.controller() + "." + e.handler();
        if (v.access().kind() == Access.Kind.OPEN) {
            // An explicit address in the configuration is a choice; a catch-all is often an oversight.
            boolean chosen = v.rule() != null && !v.rule().any() && v.rule().patterns().stream().noneMatch(x -> x.matches("(/\\w+)?/\\*\\*"));
            String how = v.rule() == null ? v.access().by() : "la règle « " + v.rule().label() + " » (" + v.access().by() + ")";
            List<Step> steps = List.of(new Step("Visiteur non connecté", "", false, false), new Step(v.rule() == null ? "Aucune règle" : v.rule().label(), "ouvert à tous", true, false), new Step(e.label(), handler, true, true));
            if (WEBHOOK.matcher(e.path()).find()) add(e, e.node(), "SE002", LOW, "Webhook ouvert : vérifie sa signature", e.label(), "Un webhook doit accepter des appels sans connexion. N'importe qui peut donc en envoyer un faux, par " + how + ".", "Vérifie la signature de l'appel avant de le traiter, puis ignore la règle.", steps);
            else if (ADMIN.matcher(e.path()).find()) add(e, e.node(), "SE001", HIGH, "Adresse d'administration ouverte à tous", e.label(), "Elle est accessible sans connexion, par " + how + ".", "Exige un rôle, par exemple : .requestMatchers(\"" + area(e.path()) + "/**\").hasRole(\"ADMIN\")", steps);
            else if (e.writes() && !e.method().equals("TOUTES") && !PUBLIC.matcher(e.path()).find()) add(e, e.node(), "SE001", e.path().matches("(?i).*/public(/.*|$)") ? LOW : chosen ? MEDIUM : HIGH, "Écriture ouverte à tous", e.label(), "N'importe qui peut appeler cette adresse sans connexion, par " + how + ".", chosen ? "Si c'est voulu, limite le nombre d'appels et ignore la règle. Sinon, retire-la des adresses ouvertes." : "Ouvre seulement les adresses qui doivent l'être, et termine par .anyRequest().authenticated().", steps);
            else if (!e.writes() && PERSONAL.matcher(e.path()).find() && !PUBLIC.matcher(e.path()).find() && !e.path().matches("(?i).*/public(/.*|$)")) add(e, e.node(), "SE003", chosen ? LOW : MEDIUM, "Lecture ouverte sur des données peut-être privées", e.label(), "Son nom évoque des données personnelles ou financières, et elle répond sans connexion, par " + how + ".", "Vérifie ce qu'elle renvoie. Exige une connexion si la réponse dépend d'un client ou d'un utilisateur.", steps);
        } else if (v.access().kind() == Access.Kind.RESTRICTED && v.annotation() == null && v.access().roles().size() > 3 && ADMIN.matcher(e.path()).find() && (v.rule().any() || v.rule().patterns().stream().noneMatch(x -> ADMIN.matcher(x).find())))
            add(e, e.node(), "SE004", MEDIUM, "Administration accessible à presque tous les rôles", e.label(), v.access().roles().size() + " rôles peuvent l'appeler, par la règle générale « " + v.rule().label() + " » (" + v.access().by() + "). Rien ne la réserve aux administrateurs.", "Ajoute @PreAuthorize(\"hasRole('ADMIN')\") sur la méthode ou la classe, ou une règle plus précise dans la configuration.",
                List.of(new Step("Utilisateur ordinaire", "", false, false), new Step(v.rule().label(), v.access().roles().size() + " rôles acceptés", true, false), new Step(e.label(), handler, true, true)));
        else if (v.access().kind() == Access.Kind.AUTHENTICATED && ADMIN.matcher(e.path()).find())
            add(e, e.node(), "SE004", MEDIUM, "Administration accessible à tout utilisateur connecté", e.label(), "Aucun rôle n'est exigé : un compte ordinaire suffit. La seule vérification vient de " + v.access().by() + ".", "Ajoute @PreAuthorize(\"hasRole('ADMIN')\") sur la méthode ou la classe, ou une règle .hasRole(…) dans la configuration.",
                List.of(new Step("Utilisateur ordinaire", "", false, false), new Step(v.rule() == null ? "Connexion" : v.rule().label(), "connexion suffisante", true, false), new Step(e.label(), handler, true, true)));
        else if (v.access().kind() == Access.Kind.DENIED && v.rule() == null && v.filter().kind() == Access.Kind.DENIED)
            add(e, e.node(), "SE007", MEDIUM, "Adresse refusée à tout le monde", e.label(), "Aucune règle de " + v.chain().name() + " ne parle de cette adresse. Depuis authorizeHttpRequests, Spring Security la refuse.", "Ajoute une règle pour elle, ou termine par .anyRequest().authenticated().",
                List.of(new Step("Utilisateur connecté", "", false, false), new Step("Aucune règle", "refus par défaut", false, true)));
    }

    private static String shortly(Access a) { return a.roles().size() > 3 ? a.roles().size() + " rôles acceptés" : a.label().toLowerCase(Locale.ROOT); }

    private static String area(String path) { Matcher m = ADMIN.matcher(path); return m.find() ? path.substring(0, m.end(2)) : path; }

    /** One method without a role, in a controller where the others ask for one. */
    private void neighbours() {
        p.endpoints.stream().collect(Collectors.groupingBy(Endpoint::type, LinkedHashMap::new, Collectors.toList())).forEach((type, all) -> {
            List<Endpoint> guarded = all.stream().filter(e -> s.verdicts.get(e).annotation() != null && s.verdicts.get(e).annotation().kind() == Access.Kind.RESTRICTED).toList();
            List<Endpoint> bare = all.stream().filter(e -> s.verdicts.get(e).annotation() == null && Set.of(Access.Kind.AUTHENTICATED, Access.Kind.RESTRICTED).contains(s.verdicts.get(e).access().kind()) && s.verdicts.get(e).access().roles().size() != 1 && !ADMIN.matcher(e.path()).find()).toList();
            if (guarded.size() < 3 || guarded.size() < 3 * bare.size()) return;
            String role = guarded.stream().map(e -> s.verdicts.get(e).annotation().label()).collect(Collectors.groupingBy(x -> x, LinkedHashMap::new, Collectors.counting())).entrySet().stream().max(Map.Entry.comparingByValue()).orElseThrow().getKey();
            for (Endpoint e : bare) add(e, e.node(), "SE005", e.writes() ? MEDIUM : LOW, "Oubli possible : ses voisines exigent un droit", e.label(), guarded.size() + " adresses de " + e.controller() + " exigent un droit, le plus souvent " + role + ". Celle-ci n'a que la règle générale : " + shortly(s.verdicts.get(e).access()) + ".", "Ajoute la même annotation, ou ignore la règle si l'accès est volontairement plus large.",
                List.of(new Step("Utilisateur connecté", "", false, false), new Step("Aucune annotation", guarded.size() + " voisines en ont une", true, false), new Step(e.label(), e.controller() + "." + e.handler(), true, true)));
        });
    }

    private void ignoredAnnotations() {
        Set<Node> seen = new HashSet<>();
        for (Endpoint e : p.endpoints) for (Guard g : s.guards(e)) {
            if (g.active() || !seen.add(g.node())) continue;
            String fix = g.name().equals("@Secured") ? "@EnableMethodSecurity(securedEnabled = true)" : g.name().matches("@(RolesAllowed|DenyAll)") ? "@EnableMethodSecurity(jsr250Enabled = true)" : "@EnableMethodSecurity";
            add(e, g.node(), "SE006", HIGH, g.name() + " ignorée : elle n'est pas activée", e.controller() + "." + e.handler(), "L'annotation est écrite, mais rien ne l'active dans le projet. Spring ne la lit pas, et l'accès reste : " + s.verdicts.get(e).access().label() + ".", "Ajoute " + fix + " sur une classe @Configuration.",
                List.of(new Step("Utilisateur sans le droit", "", false, false), new Step(g.name(), "jamais lue", true, true), new Step(e.label(), "accès accordé", true, true)));
        }
    }

    // ---- Rules -----------------------------------------------------------------------------

    private void chain(Chain c) {
        for (int i = 0; i < c.list().size(); i++) {
            Rule r = c.list().get(i);
            Rule before = c.list().subList(0, i).stream().filter(x -> Security.covers(x, r)).findFirst().orElse(null);
            if (before != null) {
                if (before.access().label().equals(r.access().label())) continue;
                boolean weaker = before.access().kind().compareTo(r.access().kind()) < 0;
                add(r, "SE008", weaker ? HIGH : MEDIUM, "Règle jamais atteinte", r.label(), "Spring s'arrête à la première règle qui correspond. « " + before.label() + " », à la ligne " + before.line() + ", couvre déjà ces adresses : elles sont donc en accès « " + before.access().label() + " », et non « " + r.access().label() + " ».", "Place la règle la plus précise avant la plus large.",
                    List.of(new Step(before.label(), before.access().label() + ", ligne " + before.line(), true, false), new Step(r.label(), "jamais lue, ligne " + r.line(), false, true)));
            } else if (!r.any() && !r.unknown() && r.reached().isEmpty() && r.method() == null | r.method() != null && !"OPTIONS".equals(r.method()) && r.patterns().stream().noneMatch(x -> TECHNICAL.matcher(x).matches()) && r.patterns().stream().noneMatch(x -> p.endpoints.stream().anyMatch(e -> Security.matches(x, e.path()) && (r.method() == null || r.method().equals(e.method()))))) {
                boolean protects = r.access().kind() == Access.Kind.RESTRICTED;
                add(r, "SE009", protects ? MEDIUM : LOW, protects ? "Règle qui ne protège aucune adresse" : "Règle sans adresse correspondante", r.label(), "Aucune adresse des contrôleurs ne correspond. " + (protects ? "Une faute de frappe, ou une adresse renommée, peut laisser la vraie sans protection." : "Elle est peut-être restée après une suppression, et ouvrirait une future adresse du même nom."), "Corrige l'adresse ou supprime la règle.",
                    List.of(new Step(r.label(), r.access().label(), true, false), new Step("Aucune adresse", "", false, true)));
            }
        }
    }

    /** hasRole("ADMIN") asks for ROLE_ADMIN, hasAuthority("ADMIN") for ADMIN. */
    private void names() {
        Map<String, Node> roles = new HashMap<>(), authorities = new LinkedHashMap<>();
        Map<Node, Source> where = new HashMap<>();
        for (Source src : p.sources) for (Expression e : src.unit().findAll(Expression.class)) {
            String kind, args;
            if (e instanceof MethodCallExpr c && c.getNameAsString().matches("has(Any|All)?(Roles?|Authorit(y|ies))") && !c.getArguments().isEmpty()) { kind = c.getNameAsString(); args = c.getArguments().toString(); collect(kind, args, e, roles, authorities); }
            else if (e instanceof AnnotationExpr a && a.getName().getIdentifier().equals("PreAuthorize")) for (Matcher m = Pattern.compile("(has(?:Any|All)?(?:Roles?|Authorit(?:y|ies)))\\(([^)]*)\\)").matcher(a.toString()); m.find(); ) collect(m.group(1), m.group(2), e, roles, authorities);
            else continue;
            where.put(e, src);
        }
        authorities.forEach((name, node) -> {
            if (!roles.containsKey(name)) return;
            Source src = where.get(node);
            add(src, node, "SE010", MEDIUM, "Rôle et droit confondus : " + name, name, "hasRole(\"" + name + "\") cherche « ROLE_" + name + " », alors que hasAuthority(\"" + name + "\") cherche « " + name + " » tel quel. Les deux sont utilisés : l'un des deux refuse tout le monde.", "Choisis une seule forme. hasRole(\"" + name + "\") équivaut à hasAuthority(\"ROLE_" + name + "\").",
                List.of(new Step("hasRole", "ROLE_" + name, true, false), new Step("hasAuthority", name, false, true)));
        });
    }

    private static void collect(String kind, String args, Node at, Map<String, Node> roles, Map<String, Node> authorities) {
        for (Matcher m = Pattern.compile("['\"]([\\w:.-]+)['\"]").matcher(args); m.find(); ) (kind.contains("Role") ? roles : authorities).putIfAbsent(kind.contains("Role") ? m.group(1).replaceFirst("^ROLE_", "") : m.group(1), at);
    }

    private void configuration() {
        for (Chain c : s.chains) {
            String text = c.node().toString().replaceAll("\\s+", "");
            boolean csrf = text.matches("(?s).*csrf\\(\\)\\.disable\\(\\).*|.*csrf\\((\\w+->\\w+\\.disable\\(\\)|\\w+::disable)\\).*");
            if (csrf && text.contains("formLogin(") && !text.contains("STATELESS")) add(c.source(), c.node(), "SE011", HIGH, "Protection CSRF désactivée avec une session", c.name(), "La connexion par formulaire garde l'utilisateur dans un cookie, que le navigateur envoie tout seul. Sans protection CSRF, un autre site peut agir à sa place.", "Garde la protection CSRF. Pour une application à page unique : csrf(c -> c.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())).",
                List.of(new Step("Site malveillant", "formulaire caché", false, false), new Step("Cookie de session", "envoyé par le navigateur", true, false), new Step("Ton API", "accepte la demande", true, true)));
        }
        for (Source src : p.sources) for (MethodDeclaration m : src.unit().findAll(MethodDeclaration.class)) {
            if (m.findAll(MethodCallExpr.class).stream().noneMatch(c -> c.getNameAsString().matches("setAllowCredentials|allowCredentials") && c.getArguments().toString().equals("[true]") && everyOrigin(m, c))) continue;
            add(src, m, "SE012", HIGH, "CORS ouvert à tous les sites, avec les cookies", m.getNameAsString(), "N'importe quel site peut appeler l'API au nom de l'utilisateur connecté, et lire la réponse.", "Donne la liste exacte des sites autorisés : allowedOrigins(\"https://mon-site.fr\").",
                List.of(new Step("N'importe quel site", "", false, false), new Step("CORS « * »", "avec les cookies", true, true), new Step("Ton API", "réponse lisible", true, true)));
        }
    }

    /** The "*" must be on the same object, or in the same chain of calls. */
    private static boolean everyOrigin(MethodDeclaration m, MethodCallExpr credentials) {
        String on = credentials.getScope().map(Object::toString).orElse("");
        boolean fluent = credentials.getNameAsString().equals("allowCredentials");
        Node whole = fluent ? credentials.findAncestor(com.github.javaparser.ast.stmt.Statement.class).map(Node.class::cast).orElse(m) : m;
        return whole.findAll(MethodCallExpr.class).stream().anyMatch(c -> c.getNameAsString().matches("(setA|addA|a)llowedOriginPatterns?") && c.findAll(StringLiteralExpr.class).stream().anyMatch(x -> x.asString().equals("*") && x.findAncestor(MethodCallExpr.class).map(p -> p == c || p.getNameAsString().matches("of|asList|singletonList")).orElse(false)) && (fluent || c.getScope().map(Object::toString).orElse("").equals(on)));
    }

    // ---- Findings --------------------------------------------------------------------------

    private void add(Endpoint e, Node at, String rule, Finding.Severity severity, String title, String where, String why, String fix, List<Step> steps) { add(e.source(), at, rule, severity, title, where, why, fix, steps); }

    private void add(Rule r, String rule, Finding.Severity severity, String title, String where, String why, String fix, List<Step> steps) { add(r.source(), r.node(), rule, severity, title, where, why, fix, steps); }

    private void add(Source src, Node at, String rule, Finding.Severity severity, String title, String where, String why, String fix, List<Step> steps) {
        int line = at instanceof MethodDeclaration m ? m.getName().getBegin().map(b -> b.line).orElse(1) : at instanceof MethodCallExpr c ? c.getName().getBegin().map(b -> b.line).orElse(1) : at.getBegin().map(b -> b.line).orElse(1);
        if (ignored(src, at, line, rule)) return;
        // Source lines, not the syntax tree: a long chain of calls keeps its layout.
        List<String> all = src.unit().getStorage().map(x -> { try { return java.nio.file.Files.readAllLines(x.getPath()); } catch (java.io.IOException | java.io.UncheckedIOException ex) { return List.<String>of(); } }).orElse(List.of());
        int from = at instanceof MethodDeclaration m ? m.getBegin().map(b -> b.line).orElse(line) : Math.max(1, line - 2), to = at instanceof MethodDeclaration m ? Math.min(from + 14, m.getEnd().map(b -> b.line).orElse(line)) : Math.min(all.size(), line + 2);
        String code = all.isEmpty() ? at.toString() : String.join("\n", all.subList(Math.max(0, from - 1), Math.min(all.size(), to))).stripIndent().strip();
        findings.add(new Finding(rule, severity, title, src.file(), line, where, why, fix, code.length() > 1800 ? code.substring(0, 1800) + "…" : code, steps));
    }

    /** A comment "endpoint-ignore SE001" in the method, or just above the line, silences the rule. */
    private static boolean ignored(Source src, Node at, int line, String rule) {
        Node member = at;
        while (!(member instanceof BodyDeclaration<?>) && member.getParentNode().isPresent()) member = member.getParentNode().get();
        int from = at instanceof MethodCallExpr ? line : member.getBegin().map(b -> b.line).orElse(0), to = at instanceof MethodCallExpr ? line : member instanceof ClassOrInterfaceDeclaration c ? c.getName().getBegin().map(b -> b.line).orElse(0) : member.getEnd().map(b -> b.line).orElse(0);
        for (Comment c : src.comments()) {
            int start = c.getBegin().map(b -> b.line).orElse(0), end = c.getEnd().map(b -> b.line).orElse(0);
            if (end < from - 1 || start > to) continue;
            Matcher x = IGNORE.matcher(c.getContent());
            if (x.find() && List.of(x.group(1).trim().split("[,\\s]+")).contains(rule)) return true;
        }
        return false;
    }
}
