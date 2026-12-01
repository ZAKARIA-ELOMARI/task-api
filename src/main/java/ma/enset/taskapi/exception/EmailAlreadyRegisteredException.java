package ma.enset.taskapi.exception;

public class EmailAlreadyRegisteredException extends RuntimeException {
    public EmailAlreadyRegisteredException() {
        super("Cette adresse e-mail est déjà utilisée");
    }
}
