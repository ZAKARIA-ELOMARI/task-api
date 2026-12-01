package ma.enset.taskapi.repository;

import ma.enset.taskapi.model.Ticket;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface TicketRepository extends JpaRepository<Ticket, Long> {
    List<Ticket> findAllByOrderByCreatedAtDesc();

    List<Ticket> findAllByCreatedByIdOrAssignedToIdOrderByCreatedAtDesc(Long createdById, Long assignedToId);

    Optional<Ticket> findByIdAndCreatedByIdOrIdAndAssignedToId(
            Long createdId, Long createdById, Long assignedId, Long assignedToId);
}
