package endpoints;

import static org.junit.jupiter.api.Assertions.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SecurityTest {
    private static final String API = "@RestController @RequestMapping(\"/api/items\") class Items { @GetMapping List<Item> all() { return null; } @PostMapping(\"/{id}\") void save(@PathVariable Long id) { } }";

    @TempDir Path dir;

    private Security read(String... classes) throws IOException {
        Path folder = Files.createTempDirectory(dir, "p");
        for (int i = 0; i < classes.length; i++) Files.writeString(folder.resolve("C" + i + (classes[i].contains(": ") && !classes[i].contains("class") && !classes[i].contains("interface") ? ".x" : ".java")), classes[i]);
        return new Security(new Project(folder));
    }

    private static String config(String rules) { return "import org.springframework.security.web.SecurityFilterChain; @Configuration @EnableMethodSecurity class Config { private static final String[] OPEN = {\"/api/items\", \"/health\"}; @Bean SecurityFilterChain api(HttpSecurity http) { return http.authorizeHttpRequests(a -> a" + rules + ").build(); } }"; }

    /** "GET /api/items" → "Ouvert à tous" */
    private Map<String, String> access(String... classes) throws IOException {
        return read(classes).verdicts.entrySet().stream().collect(Collectors.toMap(e -> e.getKey().label(), e -> e.getValue().access().label(), (a, b) -> a, TreeMap::new));
    }

    private List<String> rules(String... classes) throws IOException { return new Detector(read(classes)).run().stream().map(f -> f.rule() + " " + f.severity()).sorted().toList(); }

    private static final String GET = "GET /api/items", POST = "POST /api/items/{id}";

    @Test void patterns() {
        assertTrue(Security.matches("/api/**", "/api"));
        assertTrue(Security.matches("/api/**", "/api/a/b"));
        assertFalse(Security.matches("/api/*", "/api/a/b"));
        assertFalse(Security.matches("/api", "/api/a"));
        assertTrue(Security.matches("/api/*/photo", "/api/{id}/photo"));
        assertTrue(Security.matches("/api/{id}", "/api/1"));
        assertFalse(Security.matches("/api/{id:\\d+}", "/api/list"));
        assertTrue(Security.matches("/**/export", "/a/b/export"));
        assertTrue(Security.matches("/files/*.pdf", "/files/a.pdf"));
        assertFalse(Security.matches("/api/**", "/apis"));
    }

    @Test void firstRuleWins() throws IOException {
        assertEquals(Map.of(GET, "Ouvert à tous", POST, "Connecté"), access(API, config(".requestMatchers(OPEN).permitAll().anyRequest().authenticated()")));
        assertEquals(Map.of(GET, "Ouvert à tous", POST, "ADMIN"), access(API, config(".requestMatchers(HttpMethod.GET, \"/api/**\").permitAll().requestMatchers(\"/api/**\").hasRole(\"ADMIN\").anyRequest().denyAll()")));
        assertEquals(Map.of(GET, "Refusé", POST, "Refusé"), access(API, config(".requestMatchers(\"/other\").permitAll()")));
        assertEquals(Map.of(GET, "Ouvert à tous", POST, "Ouvert à tous"), access(API, config(".requestMatchers(\"/other\").permitAll()").replace("authorizeHttpRequests", "authorizeRequests")));
        assertEquals("A, B", access(API, config(".anyRequest().access(new WebExpressionAuthorizationManager(\"hasAnyRole('A','B')\"))")).get(GET));
    }

    @Test void withoutConfiguration() throws IOException {
        assertEquals("Ouvert à tous", access(API).get(GET));
        assertEquals("Connecté", access(API, "import org.springframework.security.core.Authentication; class X {}").get(GET));
    }

    @Test void severalChains() throws IOException {
        String first = "@Configuration class First { @Bean @Order(1) SecurityFilterChain items(HttpSecurity http) { return http.securityMatcher(\"/api/items/**\").authorizeHttpRequests(a -> a.anyRequest().hasRole(\"ONE\")).build(); } }";
        assertEquals("ONE", access(API, config(".anyRequest().permitAll()"), first).get(GET));
        assertEquals("Ouvert à tous", access(API, config(".anyRequest().permitAll()"), first.replace("\"/api/items/**\"", "r -> r.getHeader(\"x\") != null")).get(GET));
        assertEquals("Ouvert à tous", access(API, config(".anyRequest().permitAll()"), first.replace("@Bean", "@Bean @Profile({\"dev\", \"local\"})")).get(GET));
        assertEquals("Ouvert à tous", access(API, config(".anyRequest().authenticated()"), "class W { @Bean WebSecurityCustomizer w() { return web -> web.ignoring().requestMatchers(\"/api/items\"); } }").get(GET));
    }

    @Test void annotations() throws IOException {
        String secured = API.replace("@PostMapping", "@PreAuthorize(\"hasRole('ADMIN') and #id > 0\") @PostMapping"), any = config(".anyRequest().authenticated()");
        assertEquals(Map.of(GET, "Connecté", POST, "ADMIN"), access(secured, any));
        assertEquals("Connecté", access(secured, any.replace("@EnableMethodSecurity", "")).get(POST));
        assertEquals("ADMIN", access(secured, config(".anyRequest().permitAll()")).get(POST));
        assertEquals("ADMIN", access(API.replace("@PostMapping", "@AdminOnly @PostMapping"), any, "@PreAuthorize(\"hasRole('ADMIN')\") @interface AdminOnly {}").get(POST));
        assertEquals("ADMIN", access(API.replace("@RestController", "@RestController @PreAuthorize(\"hasRole('ADMIN')\")"), any).get(GET));
        assertEquals("règle personnalisée", access(API.replace("@PostMapping", "@PreAuthorize(\"@access.owns(#id)\") @PostMapping"), any).get(POST));
        assertEquals(List.of("SE006 HIGH"), rules(API.replace("@PostMapping", "@Secured(\"ROLE_A\") @PostMapping"), any));
        assertEquals(List.of(), rules(API.replace("@PostMapping", "@Secured(\"ROLE_A\") @PostMapping"), any.replace("@EnableMethodSecurity", "@EnableMethodSecurity(securedEnabled = true)")));
    }

    @Test void controllers() throws IOException {
        String contract = "@RequestMapping(Paths.BASE) interface Contract { @GetMapping({\"/a\", \"/b\"}) String a(); @RequestMapping(value = \"/c\", method = {RequestMethod.PUT, RequestMethod.PATCH}) void c(); }";
        assertEquals(Set.of("GET /v1/x/a", "GET /v1/x/b", "PUT /v1/x/c", "PATCH /v1/x/c"), access(contract, "class Paths { static final String V = \"/v1\"; static final String BASE = V + \"/x\"; }", "@RestController class Impl implements Contract { public String a() { return null; } public void c() { } }").keySet());
        assertEquals(Set.of("TOUTES /page"), access("@Controller class Page { @RequestMapping(\"page/\") String page() { return null; } }").keySet());
    }

    @Test void contextPath() throws IOException {
        Path p = Files.createDirectories(dir.resolve("ctx"));
        Files.writeString(p.resolve("application.yml"), "server:\n  port: 80\n  servlet:\n    context-path: ${BASE:/shop}\napi:\n  root: /v2 # version\n");
        Files.writeString(p.resolve("A.java"), "@RestController @RequestMapping(\"${api.root}/a\") class A { @GetMapping void a() { } }");
        Project x = new Project(p);
        assertEquals("/shop", x.prefix());
        assertEquals("/v2/a", x.endpoints.get(0).path());
    }

    @Test void openAddresses() throws IOException {
        String open = config(".anyRequest().permitAll()");
        assertEquals(List.of("SE001 HIGH"), rules(API, open));
        assertEquals(List.of("SE001 MEDIUM"), rules(API, config(".requestMatchers(\"/api/items/**\").permitAll().anyRequest().authenticated()")));
        assertEquals(List.of("SE001 LOW"), rules(API.replace("/api/items", "/api/public/items"), open));
        assertEquals(List.of("SE001 HIGH", "SE001 HIGH"), rules(API.replace("/api/items", "/admin/items"), open));
        assertEquals(List.of("SE002 LOW", "SE002 LOW"), rules(API.replace("/api/items", "/webhooks/bank"), open));
        assertEquals(List.of(), rules(API.replace("/api/items", "/auth/login"), open));
        assertEquals(List.of("SE001 HIGH", "SE003 MEDIUM"), rules(API.replace("/api/items", "/api/invoices"), open));
        assertEquals(List.of(), rules("@RestController class I { // endpoint-ignore SE001 : formulaire public\n@PostMapping(\"/i\") void i() { } }", open));
    }

    @Test void administration() throws IOException {
        String admin = API.replace("/api/items", "/api/admin/items");
        assertEquals(List.of("SE004 MEDIUM", "SE004 MEDIUM"), rules(admin, config(".anyRequest().authenticated()")));
        assertEquals(List.of("SE004 MEDIUM", "SE004 MEDIUM"), rules(admin, config(".anyRequest().hasAnyRole(\"A\", \"B\", \"C\", \"D\")")));
        assertEquals(List.of(), rules(admin, config(".requestMatchers(\"/api/admin/**\").hasRole(\"ADMIN\").anyRequest().authenticated()")));
    }

    @Test void forgottenNeighbour() throws IOException {
        String guard = "@PreAuthorize(\"hasRole('A')\") ";
        assertEquals(List.of("SE005 MEDIUM"), rules("@RestController class N { " + guard + "@GetMapping(\"/1\") void a() { } " + guard + "@GetMapping(\"/2\") void b() { } " + guard + "@GetMapping(\"/3\") void c() { } @DeleteMapping(\"/4\") void d() { } }", config(".anyRequest().authenticated()")));
    }

    @Test void uselessRules() throws IOException {
        assertEquals(List.of("SE008 HIGH"), rules(API, config(".requestMatchers(\"/api/**\").authenticated().requestMatchers(\"/api/items/*\").hasRole(\"A\").anyRequest().authenticated()")));
        assertEquals(List.of(), rules(API, config(".requestMatchers(HttpMethod.GET, \"/api/**\").authenticated().requestMatchers(\"/api/items/*\").hasRole(\"A\").anyRequest().authenticated()")));
        assertEquals(List.of("SE009 MEDIUM"), rules(API, config(".requestMatchers(\"/api/item/**\").hasRole(\"A\").anyRequest().authenticated()")));
        assertEquals(List.of("SE009 LOW"), rules(API, config(".requestMatchers(\"/api/item/**\").permitAll().anyRequest().authenticated()")));
        assertEquals(List.of(), rules(API, config(".requestMatchers(\"/swagger-ui/**\", \"/v3/api-docs/**\").permitAll().anyRequest().authenticated()")));
        assertEquals(List.of("SE007 MEDIUM", "SE007 MEDIUM"), rules(API, config(".requestMatchers(\"/error\").permitAll()")));
    }

    @Test void confusedNames() throws IOException {
        assertEquals(List.of("SE010 MEDIUM"), rules(API.replace("@PostMapping", "@PreAuthorize(\"hasAuthority('ADMIN')\") @PostMapping"), config(".anyRequest().hasRole(\"ADMIN\")")));
        assertEquals(List.of(), rules(API.replace("@PostMapping", "@PreAuthorize(\"hasAuthority('ROLE_ADMIN')\") @PostMapping"), config(".anyRequest().hasRole(\"ADMIN\")")));
    }

    @Test void csrfAndCors() throws IOException {
        String any = config(".anyRequest().authenticated()");
        assertEquals(List.of("SE011 HIGH"), rules(API, any.replace(".build()", ".csrf(c -> c.disable()).formLogin(f -> {}).build()")));
        assertEquals(List.of(), rules(API, any.replace(".build()", ".csrf(c -> c.disable()).build()")));
        String cors = "class Cors { CorsConfigurationSource s() { CorsConfiguration a = new CorsConfiguration(), b = new CorsConfiguration(); a.setAllowedOriginPatterns(List.of(\"*\")); %s.setAllowCredentials(true); return null; } }";
        assertEquals(List.of("SE012 HIGH"), rules(API, any, cors.formatted("a")));
        assertEquals(List.of(), rules(API, any, cors.formatted("b")));
        assertEquals(List.of("SE012 HIGH"), rules(API, any, "class C { void addCorsMappings(CorsRegistry r) { r.addMapping(\"/**\").allowedOriginPatterns(\"*\").allowCredentials(true); } }"));
    }

    @Test void commandLine() throws IOException {
        Path html = dir.resolve("r.html");
        assertEquals(1, run("examples"));
        assertEquals(0, run("examples", "--format", "html", "--output", html.toString(), "--fail-on", "never"));
        String page = Files.readString(html);
        assertFalse(page.contains("{{data}}"));
        assertTrue(page.contains("\"path\":\"/api/orders/{id}/refund\""));
        assertEquals(2, run("src/main/java"));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Main.run(new String[]{"examples", "--format", "csv"}, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(OutputStream.nullOutputStream()));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("\"DELETE\";\"/api/invoices/{id}\";\"Ouvert à tous\""));
    }

    private static int run(String... args) { PrintStream none = new PrintStream(OutputStream.nullOutputStream()); return Main.run(args, none, none); }
}
