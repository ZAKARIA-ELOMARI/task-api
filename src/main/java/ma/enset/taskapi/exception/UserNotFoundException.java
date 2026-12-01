package ma.enset.taskapi.exception;

public class UserNotFoundException extends RuntimeException {
    public UserNotFoundException(Long id) {
        super("Technicien " + id + " introuvable");
    }
}
