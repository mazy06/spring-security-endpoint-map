package endpoints;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;

public final class Main {
    private static final String HELP = """
        Spring Security Endpoint Map : montre toutes les adresses d'une API Spring et qui peut les appeler.

          java -jar spring-security-endpoint-map.jar [PROJET] [options]

        --format F       text (par défaut), html, json, csv ou github
        --output FICHIER écrit le rapport dans un fichier
        --since REF      n'affiche que les problèmes des fichiers modifiés depuis cette branche ou ce commit Git
        --fail-on N      code de sortie 1 à partir de high (par défaut), medium, low, ou never
        --ignore REGLES  règles à ignorer, séparées par des virgules

        csv donne la liste des adresses et de leurs accès. Les autres formats donnent aussi les problèmes.
        Pour ignorer une règle sur une méthode, ajoute un commentaire : endpoint-ignore SE001
        """;

    public static void main(String[] args) {
        System.exit(run(args, new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8), new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8)));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        try {
            String path = ".", format = "text", output = null, since = null, failOn = "high";
            Set<String> ignore = Set.of();
            for (int i = 0; i < args.length; i++) {
                if (args[i].matches("-h|--help")) { out.print(HELP); return 0; }
                if (!args[i].startsWith("--")) { path = args[i]; continue; }
                if (i + 1 == args.length) throw new IllegalArgumentException("Valeur manquante après " + args[i]);
                String v = args[++i];
                switch (args[i - 1]) {
                    case "--format" -> format = v;
                    case "--output" -> output = v;
                    case "--since" -> since = v;
                    case "--fail-on" -> failOn = v.toLowerCase(Locale.ROOT);
                    case "--ignore" -> ignore = Set.of(v.split("\\s*,\\s*"));
                    default -> throw new IllegalArgumentException("Option inconnue : " + args[i - 1]);
                }
            }
            if (!failOn.matches("high|medium|low|never")) throw new IllegalArgumentException("--fail-on attend high, medium, low ou never");
            Project project = new Project(Path.of(path));
            if (project.endpoints.isEmpty()) throw new IllegalArgumentException("Aucun contrôleur Spring trouvé dans " + path);
            Set<String> skipped = ignore;
            Security security = new Security(project);
            List<Finding> findings = new Detector(security).run().stream().filter(f -> !skipped.contains(f.rule())).toList();
            if (since != null) { Set<String> changed = changed(Path.of(path), since); findings = findings.stream().filter(f -> changed.stream().anyMatch(c -> c.equals(f.file()) || c.endsWith("/" + f.file()))).toList(); }
            project.warnings.forEach(w -> err.println("Attention : " + w));
            String report = format.equals("csv") ? csv(security) : (format.equals("text") ? list(security) : "") + Report.render(format, summary(security) + (since == null ? "" : ", problèmes depuis " + since), overview(security, since), findings);
            if (output == null) out.print(report);
            else { Files.writeString(Path.of(output), report); out.println("Rapport : " + output + "\n" + Report.counts(findings)); }
            if (failOn.equals("never")) return 0;
            int limit = Finding.Severity.valueOf(failOn.toUpperCase(Locale.ROOT)).ordinal();
            return findings.stream().anyMatch(f -> f.severity().ordinal() <= limit) ? 1 : 0;
        } catch (IOException | RuntimeException e) {
            err.println("Erreur : " + (e instanceof NoSuchFileException ? "introuvable : " : "") + e.getMessage());
            return 2;
        }
    }

    private static String summary(Security s) {
        return Report.count(s.p.endpoints.size(), "adresse", "adresses") + " : " + Arrays.stream(Access.Kind.values()).map(k -> k.label.toLowerCase(Locale.ROOT) + " " + s.verdicts.values().stream().filter(v -> v.access().kind() == k).count()).collect(Collectors.joining(", "));
    }

    private static String list(Security s) {
        StringBuilder out = new StringBuilder();
        s.verdicts.forEach((e, v) -> out.append(String.format("%-7s %-55s %-22s %s%n", e.method(), s.p.prefix() + e.path(), v.access().label(), v.access().by())));
        return out.append('\n').toString();
    }

    private static String csv(Security s) {
        StringBuilder out = new StringBuilder("methode;adresse;acces;droits;origine;controleur;fichier;ligne\n");
        s.verdicts.forEach((e, v) -> out.append(java.util.stream.Stream.of(e.method(), s.p.prefix() + e.path(), v.access().kind().label, String.join(", ", v.access().roles()), v.access().by(), e.controller() + "." + e.handler(), e.source().file(), String.valueOf(e.line()))
            // A cell that starts like a formula would run in a spreadsheet.
            .map(c -> "\"" + (c.matches("(?s)[=+@-].*") ? "'" : "") + c.replace("\"", "\"\"") + "\"").collect(Collectors.joining(";"))).append('\n'));
        return out.toString();
    }

    private static String access(Access a) { return a == null ? "null" : "{\"kind\":" + Report.quote(a.kind().name()) + ",\"label\":" + Report.quote(a.label()) + ",\"roles\":" + a.roles().stream().map(Report::quote).collect(Collectors.joining(",", "[", "]")) + ",\"by\":" + Report.quote(a.by()) + "}"; }

    private static String overview(Security s, String since) {
        Project p = s.p;
        String name = p.base.getFileName() == null ? "" : p.base.getFileName().toString();
        Map<Security.Rule, String> ids = new IdentityHashMap<>();
        for (int i = 0; i < s.chains.size(); i++) for (int j = 0; j < s.chains.get(i).list().size(); j++) ids.put(s.chains.get(i).list().get(j), i + "-" + j);
        return "\"project\":" + Report.quote(name) + ",\"since\":" + Report.quote(since == null ? "" : since) + ",\"prefix\":" + Report.quote(p.prefix()) + ",\"security\":" + p.security
            + ",\"warnings\":" + p.warnings.stream().map(Report::quote).collect(Collectors.joining(",", "[", "]"))
            + ",\"endpoints\":" + s.verdicts.entrySet().stream().map(x -> "{\"method\":" + Report.quote(x.getKey().method()) + ",\"path\":" + Report.quote(x.getKey().path()) + ",\"controller\":" + Report.quote(x.getKey().controller()) + ",\"handler\":" + Report.quote(x.getKey().handler()) + ",\"file\":" + Report.quote(x.getKey().source().file())
                + ",\"line\":" + x.getKey().line() + ",\"access\":" + access(x.getValue().access()) + ",\"filter\":" + access(x.getValue().filter()) + ",\"annotation\":" + access(x.getValue().annotation()) + ",\"rule\":" + (ids.containsKey(x.getValue().rule()) ? Report.quote(ids.get(x.getValue().rule())) : "null") + "}").collect(Collectors.joining(",", "[", "]"))
            + ",\"chains\":" + s.chains.stream().map(c -> "{\"name\":" + Report.quote(c.name()) + ",\"file\":" + Report.quote(c.source().file()) + ",\"scope\":" + (c.scope() == null ? "null" : Report.quote(String.join(", ", c.scope()))) + ",\"legacy\":" + c.legacy()
                + ",\"rules\":" + c.list().stream().map(r -> "{\"label\":" + Report.quote(r.label()) + ",\"line\":" + r.line() + ",\"access\":" + access(r.access()) + ",\"count\":" + r.reached().size() + "}").collect(Collectors.joining(",", "[", "]")) + "}").collect(Collectors.joining(",", "[", "]"));
    }

    private static Set<String> changed(Path path, String ref) throws IOException {
        if (ref.startsWith("-")) throw new IllegalArgumentException("Référence Git invalide : " + ref);
        File dir = (Files.isDirectory(path) ? path : path.toAbsolutePath().getParent()).toFile();
        Set<String> all = new HashSet<>(git(dir, "diff", "--name-only", "--diff-filter=d", ref, "--"));
        all.addAll(git(dir, "ls-files", "--others", "--exclude-standard", "--full-name"));
        return all;
    }

    private static Set<String> git(File dir, String... args) throws IOException {
        List<String> cmd = new ArrayList<>(List.of("git", "-c", "core.quotePath=false"));
        cmd.addAll(List.of(args));
        Process p = new ProcessBuilder(cmd).directory(dir).redirectErrorStream(true).start();
        String s = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        try { if (p.waitFor() != 0) throw new IOException("git : " + s.strip()); } catch (InterruptedException e) { throw new IOException(e); }
        return s.lines().filter(l -> !l.isBlank()).collect(Collectors.toSet());
    }
}
