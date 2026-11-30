package ma.enset.taskapi.exception;

public class TaskNotFoundException extends RuntimeException {

    public TaskNotFoundException(Long id) {
        super("Tâche introuvable : " + id);
    }
}
