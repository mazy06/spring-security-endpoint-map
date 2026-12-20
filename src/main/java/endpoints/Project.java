package endpoints;

import com.github.javaparser.*;
import com.github.javaparser.ast.*;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.comments.Comment;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.nodeTypes.NodeWithAnnotations;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.stream.*;

/** Source code of a Spring application: its controllers, its constants and its settings. */
final class Project {
    record Source(String file, CompilationUnit unit, List<Comment> comments) {}

    /** One address of the API. */
    record Endpoint(String method, String path, String controller, String handler, Source source, MethodDeclaration node, ClassOrInterfaceDeclaration type) {
        int line() { return node.getName().getBegin().map(b -> b.line).orElse(1); }
        boolean writes() { return method.matches("POST|PUT|PATCH|DELETE|TOUTES"); }
        String label() { return method + " " + path; }
    }

    private static final Map<String, String> MAPPINGS = Map.of("GetMapping", "GET", "PostMapping", "POST", "PutMapping", "PUT", "PatchMapping", "PATCH", "DeleteMapping", "DELETE", "RequestMapping", "");

    final Path base;
    final List<Source> sources = new ArrayList<>();
    final Map<String, ClassOrInterfaceDeclaration> types = new HashMap<>();
    final List<Endpoint> endpoints = new ArrayList<>();
    final List<String> warnings = new ArrayList<>();
    final Map<String, String> settings = new HashMap<>();
    /** Annotations declared in the project, such as @AdminOnly. */
    final Map<String, AnnotationDeclaration> meta = new HashMap<>();
    /** Is Spring Security among the dependencies? */
    boolean security;

    private final Map<String, Expression> constants = new HashMap<>();

    Project(Path root) throws IOException {
        base = root.toRealPath();
        List<Path> all;
        try (Stream<Path> walk = Files.walk(base)) { all = walk.filter(p -> !skip(base.relativize(p)) && Files.isRegularFile(p)).sorted().toList(); }
        for (Object o : all.stream().filter(p -> p.toString().endsWith(".java")).toList().parallelStream().map(this::parse).toList()) if (o instanceof Source s) sources.add(s); else warnings.add((String) o);
        for (Path p : all) {
            String name = p.getFileName().toString();
            if (name.matches("application\\.(properties|ya?ml)")) settings(p);
            if (name.matches("pom\\.xml|build\\.gradle(\\.kts)?|libs\\.versions\\.toml") && read(p).matches("(?s).*spring-?(boot-starter-)?security.*")) security = true;
        }
        for (Source s : sources) {
            if (s.unit.getImports().stream().anyMatch(i -> i.getNameAsString().startsWith("org.springframework.security."))) security = true;
            s.unit.findAll(ClassOrInterfaceDeclaration.class).forEach(c -> types.putIfAbsent(c.getNameAsString(), c));
            s.unit.findAll(AnnotationDeclaration.class).forEach(a -> meta.putIfAbsent(a.getNameAsString(), a));
            s.unit.findAll(FieldDeclaration.class).forEach(f -> f.getVariables().forEach(v -> v.getInitializer().ifPresent(i -> {
                String owner = f.findAncestor(TypeDeclaration.class).map(t -> ((TypeDeclaration<?>) t).getNameAsString()).orElse("");
                constants.put(owner + "." + v.getNameAsString(), i);
                constants.putIfAbsent(v.getNameAsString(), i);
            })));
        }
        for (Source s : sources) for (ClassOrInterfaceDeclaration c : s.unit.findAll(ClassOrInterfaceDeclaration.class)) if (!c.isInterface() && !c.isAbstract() && (annotation(c, "RestController") != null || annotation(c, "Controller") != null)) controller(s, c);
        endpoints.sort(Comparator.comparing(Endpoint::path).thenComparing(e -> List.of("GET", "POST", "PUT", "PATCH", "DELETE", "TOUTES").indexOf(e.method)));
    }

    private Object parse(Path f) {
        String name = base.relativize(f).toString().replace('\\', '/');
        try {
            ParseResult<CompilationUnit> r = new JavaParser(new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_21).setAttributeComments(false)).parse(f);
            if (r.isSuccessful() && r.getResult().isPresent()) return new Source(name, r.getResult().get(), r.getCommentsCollection().map(c -> List.copyOf(c.getComments())).orElse(List.of()));
        } catch (IOException e) { return "Fichier illisible, ignoré : " + name + " (" + e.getMessage() + ")"; }
        return "Fichier illisible, ignoré : " + name;
    }

    private static boolean skip(Path rel) {
        for (Path p : rel) if (p.toString().matches("target|build|out|node_modules|\\.git|\\.gradle|test|generated.*")) return true;
        return false;
    }

    private static String read(Path p) throws IOException { return new String(Files.readAllBytes(p), java.nio.charset.StandardCharsets.UTF_8); }

    /** Only the plain keys are needed: no list, no document per profile. */
    private void settings(Path p) throws IOException {
        if (p.toString().endsWith(".properties")) {
            Properties x = new Properties();
            x.load(new java.io.StringReader(read(p)));
            x.forEach((k, v) -> settings.putIfAbsent(k.toString(), v.toString()));
            return;
        }
        List<String> path = new ArrayList<>();
        List<Integer> depth = new ArrayList<>();
        for (String line : read(p).split("\\R---", 2)[0].split("\\R")) {
            Matcher m = Pattern.compile("^( *)([\\w.-]+):\\s*(.*?)\\s*(?:#.*)?$").matcher(line);
            if (!m.matches()) continue;
            while (!depth.isEmpty() && depth.get(depth.size() - 1) >= m.group(1).length()) { depth.remove(depth.size() - 1); path.remove(path.size() - 1); }
            depth.add(m.group(1).length());
            path.add(m.group(2));
            if (!m.group(3).isEmpty()) settings.putIfAbsent(String.join(".", path), m.group(3).replaceAll("^([\"'])(.*)\\1$", "$2"));
        }
    }

    String resolve(String s) {
        for (int i = 0; i < 5 && s.contains("${"); i++) s = Pattern.compile("\\$\\{([^${}:]+)(?::([^${}]*))?}").matcher(s).replaceAll(m -> Matcher.quoteReplacement(settings.getOrDefault(m.group(1), m.group(2) == null ? "" : m.group(2))));
        return s;
    }

    /** Added by the server in front of every address; Spring Security does not see it. */
    String prefix() {
        String c = resolve(settings.getOrDefault("server.servlet.context-path", settings.getOrDefault("spring.webflux.base-path", "")));
        return c.equals("/") ? "" : c;
    }

    // ---- Expressions -----------------------------------------------------------------------

    static AnnotationExpr annotation(NodeWithAnnotations<?> n, String name) { return n.getAnnotations().stream().filter(a -> a.getName().getIdentifier().equals(name)).findFirst().orElse(null); }

    /** Value of an annotation member; "value" also covers the short form. */
    static Expression member(AnnotationExpr a, String key) {
        if (a instanceof SingleMemberAnnotationExpr s) return key.equals("value") ? s.getMemberValue() : null;
        if (a instanceof NormalAnnotationExpr n) return n.getPairs().stream().filter(p -> p.getNameAsString().equals(key)).map(MemberValuePair::getValue).findFirst().orElse(null);
        return null;
    }

    /** Every string this expression stands for, following constants, arrays and List.of; null when one is unknown. */
    List<String> values(Expression e) { return values(e, 0); }

    private List<String> values(Expression e, int depth) {
        if (depth > 12) return null;
        if (e instanceof StringLiteralExpr s) return List.of(s.asString());
        if (e instanceof TextBlockLiteralExpr t) return List.of(t.asString());
        if (e instanceof EnclosedExpr x) return values(x.getInner(), depth + 1);
        if (e instanceof CastExpr x) return values(x.getExpression(), depth + 1);
        if (e instanceof ArrayInitializerExpr a) return join(a.getValues(), depth);
        if (e instanceof ArrayCreationExpr a) return a.getInitializer().map(i -> values(i, depth + 1)).orElse(null);
        if (e instanceof BinaryExpr b && b.getOperator() == BinaryExpr.Operator.PLUS) {
            List<String> l = values(b.getLeft(), depth + 1), r = values(b.getRight(), depth + 1);
            return l == null || r == null || l.size() != 1 || r.size() != 1 ? null : List.of(l.get(0) + r.get(0));
        }
        if (e instanceof NameExpr || e instanceof FieldAccessExpr) {
            String full = e.toString().replace("this.", ""), name = full.substring(full.lastIndexOf('.') + 1);
            if (e instanceof NameExpr) for (Node p = e; p != null; p = p.getParentNode().orElse(null)) if (p instanceof ForEachStmt f && f.getVariableDeclarator().getNameAsString().equals(name)) return values(f.getIterable(), depth + 1);
            String owner = e.findAncestor(TypeDeclaration.class).map(t -> ((TypeDeclaration<?>) t).getNameAsString()).orElse("");
            Expression c = full.contains(".") ? constants.get(full.replaceAll("^.*\\.(\\w+\\.\\w+)$", "$1")) : constants.containsKey(owner + "." + name) ? constants.get(owner + "." + name) : constants.get(name);
            return c == null ? null : values(c, depth + 1);
        }
        if (e instanceof MethodCallExpr m) {
            if (m.getNameAsString().matches("of|asList|concat") && m.getScope().isPresent() && m.getScope().get().toString().matches("List|Set|Arrays|Stream|ArrayUtils")) return join(m.getArguments(), depth);
            if (m.getNameAsString().matches("toArray|stream|toList") && m.getScope().isPresent()) return values(m.getScope().get(), depth + 1);
            if (m.getNameAsString().equals("addAll") && m.getScope().map(Object::toString).orElse("").equals("ArrayUtils")) return join(m.getArguments(), depth);
        }
        return null;
    }

    private List<String> join(List<Expression> all, int depth) {
        List<String> out = new ArrayList<>();
        for (Expression x : all) { List<String> v = values(x, depth + 1); if (v == null) return null; out.addAll(v); }
        return out;
    }

    // ---- Controllers -----------------------------------------------------------------------

    /** The class, then its parents and interfaces known in the project. */
    List<ClassOrInterfaceDeclaration> family(ClassOrInterfaceDeclaration c) {
        Set<ClassOrInterfaceDeclaration> seen = new LinkedHashSet<>(List.of(c));
        Deque<ClassOrInterfaceDeclaration> todo = new ArrayDeque<>(seen);
        while (!todo.isEmpty()) {
            ClassOrInterfaceDeclaration x = todo.remove();
            List<ClassOrInterfaceType> parents = new ArrayList<>(x.getExtendedTypes());
            parents.addAll(x.getImplementedTypes());
            for (ClassOrInterfaceType p : parents) { ClassOrInterfaceDeclaration t = types.get(p.getNameAsString()); if (t != null && seen.add(t)) todo.add(t); }
        }
        return List.copyOf(seen);
    }

    private void controller(Source s, ClassOrInterfaceDeclaration c) {
        List<ClassOrInterfaceDeclaration> family = family(c);
        List<String> prefixes = family.stream().map(t -> annotation(t, "RequestMapping")).filter(Objects::nonNull).findFirst().map(a -> paths(a, c.getNameAsString())).orElse(List.of(""));
        Set<String> done = new HashSet<>();
        for (ClassOrInterfaceDeclaration t : family) for (MethodDeclaration m : t.getMethods()) {
            String signature = m.getNameAsString() + m.getParameters().stream().map(p -> p.getType().asString()).toList();
            // The method of the class wins; its mapping may stand on the interface.
            MethodDeclaration own = c.getMethods().stream().filter(x -> x.getNameAsString().equals(m.getNameAsString()) && x.getParameters().size() == m.getParameters().size()).findFirst().orElse(m);
            for (AnnotationExpr a : m.getAnnotations()) {
                String kind = a.getName().getIdentifier();
                if (!MAPPINGS.containsKey(kind) || !done.add(signature + kind)) continue;
                List<String> methods = new ArrayList<>();
                if (kind.equals("RequestMapping")) {
                    Expression x = member(a, "method");
                    if (x == null) methods.add("TOUTES");
                    else for (Expression v : x instanceof ArrayInitializerExpr i ? i.getValues() : List.of(x)) methods.add(v.toString().replaceAll("^.*\\.", ""));
                } else methods.add(MAPPINGS.get(kind));
                Source at = own == m && t != c ? sources.stream().filter(x -> x.unit == t.findCompilationUnit().orElse(null)).findFirst().orElse(s) : s;
                for (String method : methods) for (String prefix : prefixes) for (String path : paths(a, c.getNameAsString())) endpoints.add(new Endpoint(method, clean(prefix + "/" + path), c.getNameAsString(), own.getNameAsString(), at, own, c));
            }
        }
    }

    private static String clean(String path) { String p = ("/" + path).replaceAll("/{2,}", "/"); return p.length() > 1 && p.endsWith("/") ? p.substring(0, p.length() - 1) : p; }

    private List<String> paths(AnnotationExpr a, String where) {
        Expression e = member(a, "value") != null ? member(a, "value") : member(a, "path");
        if (e == null) return List.of("");
        List<String> v = values(e);
        if (v == null) { warnings.add("Adresse inconnue dans " + where + " : " + e); return List.of("/?"); }
        return v.isEmpty() ? List.of("") : v.stream().map(this::resolve).toList();
    }
}
