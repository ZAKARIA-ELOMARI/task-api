package ma.enset.taskapi.controller;

import jakarta.validation.Valid;
import ma.enset.taskapi.dto.TicketRequest;
import ma.enset.taskapi.dto.TicketResponse;
import ma.enset.taskapi.dto.UserResponse;
import ma.enset.taskapi.model.User;
import ma.enset.taskapi.model.UserRole;
import ma.enset.taskapi.repository.UserRepository;
import ma.enset.taskapi.service.TicketService;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api")
public class TicketController {

    private final TicketService ticketService;
    private final UserRepository userRepository;

    public TicketController(TicketService ticketService, UserRepository userRepository) {
        this.ticketService = ticketService;
        this.userRepository = userRepository;
    }

    @GetMapping("/tickets")
    public List<TicketResponse> findAll(@AuthenticationPrincipal User user) {
        return ticketService.findAll(user);
    }

    @GetMapping("/tickets/search")
    public List<TicketResponse> search(@RequestParam("q") String keyword, @AuthenticationPrincipal User user) {
        return ticketService.search(keyword, user);
    }

    @GetMapping("/tickets/{id}")
    public TicketResponse findById(@PathVariable Long id, @AuthenticationPrincipal User user) {
        return ticketService.findById(id, user);
    }

    @PostMapping("/tickets")
    @ResponseStatus(HttpStatus.CREATED)
    public TicketResponse create(
            @Valid @RequestBody TicketRequest request,
            @AuthenticationPrincipal User user) {
        return ticketService.create(request, user);
    }

    @PutMapping("/tickets/{id}")
    public TicketResponse update(
            @PathVariable Long id,
            @Valid @RequestBody TicketRequest request,
            @AuthenticationPrincipal User user) {
        return ticketService.update(id, request, user);
    }

    @DeleteMapping("/tickets/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable Long id, @AuthenticationPrincipal User user) {
        ticketService.delete(id, user);
    }

    @GetMapping("/technicians")
    public List<UserResponse> technicians(@AuthenticationPrincipal User user) {
        if (user.getRole() != UserRole.ADMIN) {
            throw new AccessDeniedException("Accès réservé à l'administrateur");
        }
        return userRepository.findAllByRoleOrderByEmail(UserRole.TECHNICIAN)
                .stream().map(UserResponse::from).toList();
    }
}
