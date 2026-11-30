package ma.enset.taskapi.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import ma.enset.taskapi.model.TaskStatus;

/**
 * Données acceptées en entrée. Le client ne peut pas fixer l'id ni la date de
 * création (protection contre l'affectation de masse).
 */
public record TaskRequest(
        @NotBlank(message = "Le titre est obligatoire")
        @Size(max = 100, message = "Le titre ne doit pas dépasser 100 caractères")
        String title,

        @Size(max = 500, message = "La description ne doit pas dépasser 500 caractères")
        String description,

        TaskStatus status
) {
}
