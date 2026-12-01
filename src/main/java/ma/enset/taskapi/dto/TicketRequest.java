package ma.enset.taskapi.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import ma.enset.taskapi.model.TicketStatus;

public record TicketRequest(
        @NotBlank(message = "Le titre est obligatoire")
        @Size(max = 100, message = "Le titre ne doit pas dépasser 100 caractères")
        String title,

        @Size(max = 1000, message = "La description ne doit pas dépasser 1000 caractères")
        String description,

        TicketStatus status,
        Long assignedTechnicianId,
        Boolean clearAssignment
) {
}
