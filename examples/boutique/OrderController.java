package boutique;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    @GetMapping
    public List<Order> list() { return orders.mine(); }

    @GetMapping("/{id}")
    public Order get(@PathVariable Long id) { return orders.get(id); }

    @PostMapping
    public Order create(@RequestBody Cart cart) { return orders.create(cart); }

    @PostMapping("/{id}/refund")
    public void refund(@PathVariable Long id) { orders.refund(id); }

    private OrderService orders;
}
