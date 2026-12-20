package boutique;

import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/products")
public class ProductController {
    @GetMapping
    public List<Product> list() { return products.all(); }

    @GetMapping("/{id}")
    public Product get(@PathVariable Long id) { return products.get(id); }

    @PostMapping
    @PreAuthorize("hasRole('SELLER')")
    public Product create(@RequestBody Product product) { return products.save(product); }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('SELLER')")
    public Product update(@PathVariable Long id, @RequestBody Product product) { return products.update(id, product); }

    @PatchMapping("/{id}/price")
    @PreAuthorize("hasRole('SELLER')")
    public void price(@PathVariable Long id, @RequestParam long cents) { products.price(id, cents); }

    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) { products.delete(id); }

    private ProductService products;
}
