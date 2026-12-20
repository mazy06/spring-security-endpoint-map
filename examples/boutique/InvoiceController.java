package boutique;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/invoices")
public class InvoiceController {
    @GetMapping
    public List<Invoice> list() { return invoices.all(); }

    @GetMapping("/{id}")
    public Invoice get(@PathVariable Long id) { return invoices.get(id); }

    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) { invoices.delete(id); }

    private InvoiceService invoices;
}
