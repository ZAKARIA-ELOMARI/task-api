package ma.enset.taskapi.dto;

import ma.enset.taskapi.model.Ticket;
import ma.enset.taskapi.model.TicketStatus;

import java.time.Instant;

public record TicketResponse(
        Long id,
        String title,
        String description,
        TicketStatus status,
        Long createdById,
        String createdByEmail,
        Long assignedTechnicianId,
        String assignedTechnicianEmail,
        Instant createdAt
) {
    public static TicketResponse from(Ticket ticket) {
        return new TicketResponse(
                ticket.getId(),
                ticket.getTitle(),
                ticket.getDescription(),
                ticket.getStatus(),
                ticket.getCreatedBy().getId(),
                ticket.getCreatedBy().getEmail(),
                ticket.getAssignedTo() == null ? null : ticket.getAssignedTo().getId(),
                ticket.getAssignedTo() == null ? null : ticket.getAssignedTo().getEmail(),
                ticket.getCreatedAt());
    }
}
