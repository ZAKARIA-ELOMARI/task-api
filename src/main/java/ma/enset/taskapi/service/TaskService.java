package ma.enset.taskapi.service;

import ma.enset.taskapi.dto.TaskRequest;
import ma.enset.taskapi.dto.TaskResponse;
import ma.enset.taskapi.exception.TaskNotFoundException;
import ma.enset.taskapi.model.Task;
import ma.enset.taskapi.model.TaskStatus;
import ma.enset.taskapi.repository.TaskRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional
public class TaskService {

    private final TaskRepository repository;

    public TaskService(TaskRepository repository) {
        this.repository = repository;
    }

    @Transactional(readOnly = true)
    public List<TaskResponse> findAll() {
        return repository.findAll().stream()
                .map(TaskResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public TaskResponse findById(Long id) {
        return TaskResponse.from(getOrThrow(id));
    }

    public TaskResponse create(TaskRequest request) {
        TaskStatus status = request.status() != null ? request.status() : TaskStatus.TODO;
        Task task = new Task(request.title(), request.description(), status);
        return TaskResponse.from(repository.save(task));
    }

    public TaskResponse update(Long id, TaskRequest request) {
        Task task = getOrThrow(id);
        // Un statut absent de la requête conserve le statut actuel.
        TaskStatus status = request.status() != null ? request.status() : task.getStatus();
        task.update(request.title(), request.description(), status);
        return TaskResponse.from(task);
    }

    public void delete(Long id) {
        repository.delete(getOrThrow(id));
    }

    private Task getOrThrow(Long id) {
        return repository.findById(id)
                .orElseThrow(() -> new TaskNotFoundException(id));
    }
}
