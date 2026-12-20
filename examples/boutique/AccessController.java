package boutique;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class AccessController {
    @PostMapping("/auth/login")
    public Token login(@RequestBody Credentials credentials) { return access.login(credentials); }

    @PostMapping("/webhooks/payment")
    public void payment(@RequestBody String event) { access.payment(event); }

    @GetMapping("/health")
    public String health() { return "ok"; }

    private AccessService access;
}
