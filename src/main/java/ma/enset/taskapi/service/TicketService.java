package ma.enset.taskapi.service;

import ma.enset.taskapi.dto.TicketRequest;
import ma.enset.taskapi.dto.TicketResponse;
import ma.enset.taskapi.exception.TicketNotFoundException;
import ma.enset.taskapi.exception.UserNotFoundException;
import ma.enset.taskapi.model.Ticket;
import ma.enset.taskapi.model.User;
import ma.enset.taskapi.model.UserRole;
import ma.enset.taskapi.repository.TicketRepository;
import ma.enset.taskapi.repository.UserRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional
public class TicketService {

    private final TicketRepository ticketRepository;
    private final UserRepository userRepository;

    @PersistenceContext
    private EntityManager entityManager;

    public TicketService(TicketRepository ticketRepository, UserRepository userRepository) {
        this.ticketRepository = ticketRepository;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public List<TicketResponse> findAll(User actor) {
        List<Ticket> tickets = actor.getRole() == UserRole.ADMIN
                ? ticketRepository.findAllByOrderByCreatedAtDesc()
                : ticketRepository.findAllByCreatedByIdOrAssignedToIdOrderByCreatedAtDesc(actor.getId(), actor.getId());
        return tickets.stream().map(TicketResponse::from).toList();
    }

    @Transactional(readOnly = true)
    public TicketResponse findById(Long id, User actor) {
        return TicketResponse.from(getVisibleTicket(id, actor));
    }

    public TicketResponse create(TicketRequest request, User actor) {
        Ticket ticket = new Ticket(request.title(), request.description(), actor);
        if (request.assignedTechnicianId() != null || Boolean.TRUE.equals(request.clearAssignment())) {
            requireAdmin(actor);
            ticket.assignTo(Boolean.TRUE.equals(request.clearAssignment())
                    ? null : getTechnician(request.assignedTechnicianId()));
        }
        if (request.status() != null) {
            ticket.update(request.title(), request.description(), request.status());
        }
        return TicketResponse.from(ticketRepository.save(ticket));
    }

    public TicketResponse update(Long id, TicketRequest request, User actor) {
        Ticket ticket = getVisibleTicket(id, actor);
        if (request.assignedTechnicianId() != null || Boolean.TRUE.equals(request.clearAssignment())) {
            requireAdmin(actor);
            ticket.assignTo(Boolean.TRUE.equals(request.clearAssignment())
                    ? null : getTechnician(request.assignedTechnicianId()));
        }
        ticket.update(request.title(), request.description(), request.status());
        return TicketResponse.from(ticket);
    }

    public void delete(Long id, User actor) {
        Ticket ticket = getVisibleTicket(id, actor);
        if (actor.getRole() != UserRole.ADMIN && !ticket.getCreatedBy().getId().equals(actor.getId())) {
            throw new AccessDeniedException("Seul le créateur du ticket ou un administrateur peut le supprimer");
        }
        ticketRepository.delete(ticket);
    }

    @Transactional(readOnly = true)
    public List<TicketResponse> search(String keyword, User actor) {
        // CORRECTION (scénario S1) : requête JPQL paramétrée, la saisie n'est jamais interprétée comme du SQL
        List<Ticket> tickets = entityManager.createQuery(
                        "SELECT t FROM Ticket t WHERE LOWER(t.title) LIKE LOWER(:pattern)", Ticket.class)
                .setParameter("pattern", "%" + keyword + "%")
                .getResultList();
        return tickets.stream().filter(ticket -> isVisible(ticket, actor)).map(TicketResponse::from).toList();
    }

    private boolean isVisible(Ticket ticket, User actor) {
        return actor.getRole() == UserRole.ADMIN
                || ticket.getCreatedBy().getId().equals(actor.getId())
                || (ticket.getAssignedTo() != null && ticket.getAssignedTo().getId().equals(actor.getId()));
    }

    private Ticket getVisibleTicket(Long id, User actor) {
        if (actor.getRole() == UserRole.ADMIN) {
            return ticketRepository.findById(id).orElseThrow(() -> new TicketNotFoundException(id));
        }
        return ticketRepository.findByIdAndCreatedByIdOrIdAndAssignedToId(id, actor.getId(), id, actor.getId())
                .orElseThrow(() -> new TicketNotFoundException(id));
    }

    private User getTechnician(Long id) {
        User technician = userRepository.findById(id).orElseThrow(() -> new UserNotFoundException(id));
        if (technician.getRole() != UserRole.TECHNICIAN) {
            throw new UserNotFoundException(id);
        }
        return technician;
    }

    private void requireAdmin(User actor) {
        if (actor.getRole() != UserRole.ADMIN) {
            throw new AccessDeniedException("Seul un administrateur peut assigner un ticket");
        }
    }
}
