package boutique;

import java.util.List;
import org.springframework.security.access.annotation.Secured;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/admin")
public class AdminController {
    @GetMapping("/users")
    public List<User> users() { return users.all(); }

    @Secured("ROLE_ADMIN")
    @DeleteMapping("/users/{id}")
    public void delete(@PathVariable Long id) { users.delete(id); }

    private UserService users;
}
