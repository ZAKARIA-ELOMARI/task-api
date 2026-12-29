// Tests unitaires des règles Semgrep du projet : semgrep --test .semgrep/
// Ce fichier contient volontairement du code vulnérable ; il est exclu de l'analyse
// du dépôt (.semgrepignore) et n'est pas compilé (hors de src/).
class SemgrepRuleTests {

    void csrf(HttpSecurity http) throws Exception {
        // ruleid: spring-csrf-protection-disabled
        http.csrf(AbstractHttpConfigurer::disable);
        // ruleid: spring-csrf-protection-disabled
        http.csrf(c -> c.disable());
        // ok: spring-csrf-protection-disabled
        http.csrf(csrf -> csrf.csrfTokenRepository(new HttpSessionCsrfTokenRepository()));
    }

    void sql(EntityManager em, JdbcTemplate jdbc, String title, Long id) {
        // ruleid: sql-built-by-string-concatenation
        em.createNativeQuery("SELECT * FROM tickets WHERE title = '" + title + "'");
        // ruleid: sql-built-by-string-concatenation
        jdbc.queryForList(String.format("SELECT * FROM tickets WHERE id = %s", id));
        // ruleid: sql-built-by-string-concatenation
        em.createQuery("SELECT t FROM Ticket t WHERE t.title = '%s'".formatted(title));
        // ok: sql-built-by-string-concatenation
        em.createQuery("SELECT t FROM Ticket t WHERE t.title = :title").setParameter("title", title);
        // ok: sql-built-by-string-concatenation
        jdbc.queryForList("SELECT * FROM tickets WHERE id = ?", id);
    }

    void routes(AuthorizeHttpRequestsConfigurer.AuthorizationManagerRequestMatcherRegistry a) {
        // ruleid: api-routes-permit-all
        a.requestMatchers("/api/**").permitAll();
        // ok: api-routes-permit-all
        a.requestMatchers("/api/auth/login").permitAll();
    }

    PasswordEncoder encoders() throws Exception {
        // ruleid: weak-password-encoder
        PasswordEncoder weak = NoOpPasswordEncoder.getInstance();
        // ruleid: weak-password-encoder
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        // ok: weak-password-encoder
        return Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }

    SemgrepRuleTests(
            // ruleid: secret-default-value-in-config
            @Value("${APP_ADMIN_PASSWORD:admin123456}") String password,
            // ok: secret-default-value-in-config
            @Value("${APP_ADMIN_PASSWORD:}") String noDefault) {
    }

    void literals() {
        // ruleid: hardcoded-password-literal
        String dbPassword = "SuperSecret2026";
        // ok: hardcoded-password-literal
        String passwordField = "";
        // ok: hardcoded-password-literal
        String title = "Imprimante en panne";
    }
}
