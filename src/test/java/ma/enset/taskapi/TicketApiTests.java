package ma.enset.taskapi;

import ma.enset.taskapi.model.User;
import ma.enset.taskapi.model.UserRole;
import ma.enset.taskapi.repository.TicketRepository;
import ma.enset.taskapi.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;

@SpringBootTest
@AutoConfigureMockMvc
class TicketApiTests {

    // Faux positif Semgrep (exception limitée à cette ligne, voir docs/sast-semgrep.md) :
    // mot de passe fictif d'un utilisateur de test créé dans une base H2 en mémoire.
    private static final String PASSWORD = "Secure-test-password-2026"; // nosemgrep: semgrep.hardcoded-password-literal

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TicketRepository ticketRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void cleanDatabase() {
        ticketRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void signupAlwaysCreatesTechnicianAndHashesPassword() throws Exception {
        mockMvc.perform(post("/api/auth/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"tech@example.test","password":"Secure-test-password-2026","role":"ADMIN"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("TECHNICIAN"));

        User user = userRepository.findByEmailIgnoreCase("tech@example.test").orElseThrow();
        org.junit.jupiter.api.Assertions.assertNotEquals(PASSWORD, user.getPassword());
        org.junit.jupiter.api.Assertions.assertTrue(passwordEncoder.matches(PASSWORD, user.getPassword()));
    }

    @Test
    void unauthenticatedUsersCannotListTickets() throws Exception {
        mockMvc.perform(get("/api/tickets"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutReturnsNoContent() throws Exception {
        MockHttpSession session = signupAndLogin("logout@example.test");
        mockMvc.perform(post("/api/auth/logout")
                        .session(session)
                        .with(csrf()))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));
    }

    @Test
    void techniciansCanOnlySeeTicketsTheyCreatedOrAreAssigned() throws Exception {
        MockHttpSession ownerSession = signupAndLogin("owner@example.test");
        mockMvc.perform(post("/api/tickets")
                        .session(ownerSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Accès au compte","description":"Impossible de se connecter"}
                                """))
                .andExpect(status().isCreated());
        long ticketId = ticketRepository.findAll().get(0).getId();

        mockMvc.perform(get("/api/tickets")
                        .session(ownerSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)));

        MockHttpSession otherSession = signupAndLogin("other@example.test");
        mockMvc.perform(get("/api/tickets")
                        .session(otherSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
        mockMvc.perform(get("/api/tickets/{id}", ticketId)
                        .session(otherSession))
                .andExpect(status().isNotFound());
    }

    @Test
    void technicianCannotAssignTickets() throws Exception {
        MockHttpSession session = signupAndLogin("tech@example.test");
        mockMvc.perform(post("/api/tickets")
                        .session(session)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Demande","assignedTechnicianId":999}
                                """))
                .andExpect(status().isForbidden());
    }

    @Test
    void administratorCanAssignAndUnassignTickets() throws Exception {
        User admin = userRepository.save(new User(
                "admin@example.test", passwordEncoder.encode(PASSWORD), UserRole.ADMIN));
        User technician = userRepository.save(new User(
                "assigned@example.test", passwordEncoder.encode(PASSWORD), UserRole.TECHNICIAN));
        MockHttpSession adminSession = login(admin.getEmail());

        mockMvc.perform(post("/api/tickets")
                        .session(adminSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Accès VPN","assignedTechnicianId":%d}
                                """.formatted(technician.getId())))
                .andExpect(status().isCreated());
        long ticketId = ticketRepository.findAll().get(0).getId();

        MockHttpSession technicianSession = login(technician.getEmail());
        mockMvc.perform(get("/api/tickets")
                        .session(technicianSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)));

        mockMvc.perform(put("/api/tickets/{id}", ticketId)
                        .session(adminSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Accès VPN","status":"OPEN","clearAssignment":true}
                                """))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/tickets")
                        .session(technicianSession))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    void creatorCanDeleteOwnTicketButOthersCannot() throws Exception {
        MockHttpSession ownerSession = signupAndLogin("creator@example.test");
        long ticketId = createTicket(ownerSession, "Imprimante en panne");

        MockHttpSession otherSession = signupAndLogin("stranger@example.test");
        mockMvc.perform(delete("/api/tickets/{id}", ticketId)
                        .session(otherSession)
                        .with(csrf()))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/tickets/{id}", ticketId)
                        .with(csrf()))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(delete("/api/tickets/{id}", ticketId)
                        .session(ownerSession))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/tickets/{id}", ticketId)
                        .session(ownerSession)
                        .with(csrf()))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/tickets/{id}", ticketId)
                        .session(ownerSession))
                .andExpect(status().isNotFound());
    }

    @Test
    void assignedTechnicianCannotDeleteButAdministratorCan() throws Exception {
        User admin = userRepository.save(new User(
                "admin@example.test", passwordEncoder.encode(PASSWORD), UserRole.ADMIN));
        User technician = userRepository.save(new User(
                "assigned@example.test", passwordEncoder.encode(PASSWORD), UserRole.TECHNICIAN));
        MockHttpSession adminSession = login(admin.getEmail());

        mockMvc.perform(post("/api/tickets")
                        .session(adminSession)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Poste lent","assignedTechnicianId":%d}
                                """.formatted(technician.getId())))
                .andExpect(status().isCreated());
        long ticketId = ticketRepository.findAll().get(0).getId();

        mockMvc.perform(delete("/api/tickets/{id}", ticketId)
                        .session(login(technician.getEmail()))
                        .with(csrf()))
                .andExpect(status().isForbidden());

        mockMvc.perform(delete("/api/tickets/{id}", ticketId)
                        .session(adminSession)
                        .with(csrf()))
                .andExpect(status().isNoContent());
        org.junit.jupiter.api.Assertions.assertEquals(0, ticketRepository.count());
    }

    private long createTicket(MockHttpSession session, String title) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/tickets")
                        .session(session)
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"%s"}
                                """.formatted(title)))
                .andExpect(status().isCreated())
                .andReturn();
        return Long.parseLong(com.jayway.jsonpath.JsonPath.read(
                result.getResponse().getContentAsString(), "$.id").toString());
    }

    private MockHttpSession signupAndLogin(String email) throws Exception {
        mockMvc.perform(post("/api/auth/signup")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"%s"}
                                """.formatted(email, PASSWORD)))
                .andExpect(status().isOk());

        return login(email);
    }

    private MockHttpSession login(String email) throws Exception {
        MvcResult login = mockMvc.perform(post("/api/auth/login")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email":"%s","password":"%s"}
                                """.formatted(email, PASSWORD)))
                .andExpect(status().isOk())
                .andReturn();
        return (MockHttpSession) login.getRequest().getSession(false);
    }
}
