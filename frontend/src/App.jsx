import { useCallback, useEffect, useState } from 'react';

const statuses = ['OPEN', 'IN_PROGRESS', 'RESOLVED', 'CLOSED'];
const statusNames = {
  OPEN: 'Ouvert',
  IN_PROGRESS: 'En cours',
  RESOLVED: 'Résolu',
  CLOSED: 'Fermé',
};

async function request(path, options = {}) {
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...options,
    headers: {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    },
  });
  if (!response.ok) {
    let message = `Erreur ${response.status}`;
    try {
      const body = await response.json();
      message = body.detail || message;
    } catch {
      // Some authentication errors have an empty response body.
    }
    throw new Error(message);
  }
  if (response.status === 204) return null;
  return response.json();
}

async function csrfToken() {
  return (await request('/api/auth/csrf')).token;
}

function App() {
  const [user, setUser] = useState(null);
  const [tickets, setTickets] = useState([]);
  const [technicians, setTechnicians] = useState([]);
  const [mode, setMode] = useState('login');
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');

  const loadWorkspace = useCallback(async (currentUser) => {
    const [ticketData, technicianData] = await Promise.all([
      request('/api/tickets'),
      currentUser.role === 'ADMIN' ? request('/api/technicians') : Promise.resolve([]),
    ]);
    setTickets(ticketData);
    setTechnicians(technicianData);
  }, []);

  useEffect(() => {
    async function initialize() {
      try {
        await csrfToken();
        const currentUser = await request('/api/auth/me');
        setUser(currentUser);
        await loadWorkspace(currentUser);
      } catch (reason) {
        if (!reason.message.includes('401')) setError(reason.message);
      } finally {
        setBusy(false);
      }
    }
    initialize();
  }, [loadWorkspace]);

  async function submitAuth(event) {
    event.preventDefault();
    setError('');
    setNotice('');
    setBusy(true);
    try {
      const token = await csrfToken();
      if (mode === 'signup') {
        await request('/api/auth/signup', {
          method: 'POST',
          headers: { 'X-CSRF-TOKEN': token },
          body: JSON.stringify({ email, password }),
        });
        setMode('login');
        setNotice('Compte technicien créé. Vous pouvez maintenant vous connecter.');
        return;
      }
      const loggedIn = await request('/api/auth/login', {
        method: 'POST',
        headers: { 'X-CSRF-TOKEN': token },
        body: JSON.stringify({ email, password }),
      });
      setUser(loggedIn);
      await csrfToken();
      await loadWorkspace(loggedIn);
    } catch (reason) {
      setError(reason.message);
    } finally {
      setBusy(false);
    }
  }

  async function signOut() {
    setError('');
    try {
      await request('/api/auth/logout', {
        method: 'POST',
        headers: { 'X-CSRF-TOKEN': await csrfToken() },
      });
      setUser(null);
      setTickets([]);
    } catch (reason) {
      setError(reason.message);
    }
  }

  async function createTicket(event) {
    event.preventDefault();
    setError('');
    try {
      const created = await request('/api/tickets', {
        method: 'POST',
        headers: { 'X-CSRF-TOKEN': await csrfToken() },
        body: JSON.stringify({ title, description }),
      });
      setTickets((current) => [created, ...current]);
      setTitle('');
      setDescription('');
      setNotice('Ticket créé.');
    } catch (reason) {
      setError(reason.message);
    }
  }

  async function updateTicket(ticket, changes) {
    setError('');
    try {
      const updated = await request(`/api/tickets/${ticket.id}`, {
        method: 'PUT',
        headers: { 'X-CSRF-TOKEN': await csrfToken() },
        body: JSON.stringify({
          title: ticket.title,
          description: ticket.description,
          ...changes,
        }),
      });
      setTickets((current) => current.map((item) => item.id === updated.id ? updated : item));
    } catch (reason) {
      setError(reason.message);
      await loadWorkspace(user);
    }
  }

  async function deleteTicket(ticket) {
    if (!window.confirm(`Supprimer le ticket #${ticket.id} ?`)) return;
    setError('');
    try {
      await request(`/api/tickets/${ticket.id}`, {
        method: 'DELETE',
        headers: { 'X-CSRF-TOKEN': await csrfToken() },
      });
      setTickets((current) => current.filter((item) => item.id !== ticket.id));
      setNotice('Ticket supprimé.');
    } catch (reason) {
      setError(reason.message);
      await loadWorkspace(user);
    }
  }

  if (busy) return <main className="loading">Chargement…</main>;

  if (!user) {
    return (
      <main className="auth-page">
        <section className="auth-card">
          <div className="brand-mark">TD</div>
          <p className="eyebrow">ESPACE SUPPORT</p>
          <h1>{mode === 'login' ? 'Content de vous revoir' : 'Créer un compte'}</h1>
          <p className="muted">
            {mode === 'login' ? 'Connectez-vous pour suivre vos tickets.' : 'Inscription réservée aux techniciens.'}
          </p>
          {error && <p className="alert error" role="alert">{error}</p>}
          {notice && <p className="alert success" role="status">{notice}</p>}
          <form onSubmit={submitAuth} className="stack">
            <label>
              Adresse e-mail
              <input type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
            </label>
            <label>
              Mot de passe
              <input type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} minLength={mode === 'signup' ? 12 : undefined} value={password} onChange={(event) => setPassword(event.target.value)} required />
              {mode === 'signup' && <span className="hint">12 caractères minimum</span>}
            </label>
            <button className="primary-button" type="submit">{mode === 'login' ? 'Se connecter' : 'Créer mon compte'}</button>
          </form>
          <button className="text-button" onClick={() => { setError(''); setNotice(''); setMode(mode === 'login' ? 'signup' : 'login'); }}>
            {mode === 'login' ? 'Créer un compte technicien' : 'J’ai déjà un compte'}
          </button>
        </section>
      </main>
    );
  }

  return (
    <main className="app-shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="Ticket Desk, accueil"><span className="brand-mark small">TD</span> Ticket Desk</a>
        <div className="account">
          <div><strong>{user.email}</strong><span className="role">{user.role === 'ADMIN' ? 'Administrateur' : 'Technicien'}</span></div>
          <button className="secondary-button" onClick={signOut}>Déconnexion</button>
        </div>
      </header>

      <section className="welcome">
        <div>
          <p className="eyebrow">CENTRE DE SUPPORT</p>
          <h1>{user.role === 'ADMIN' ? 'Vue d’ensemble' : 'Mes tickets'}</h1>
          <p className="muted">Créez un ticket, suivez son statut et gardez le support organisé.</p>
        </div>
        <div className="ticket-count"><strong>{tickets.length}</strong><span>{tickets.length === 1 ? 'ticket visible' : 'tickets visibles'}</span></div>
      </section>

      {error && <p className="alert error" role="alert">{error}</p>}
      {notice && <p className="alert success" role="status">{notice}</p>}

      <section className="workspace">
        <form className="panel create-panel" onSubmit={createTicket}>
          <div className="panel-heading"><span className="icon">＋</span><div><h2>Nouveau ticket</h2><p>Décrivez le problème à traiter.</p></div></div>
          <label>
            Sujet
            <input maxLength="100" value={title} onChange={(event) => setTitle(event.target.value)} placeholder="Ex. Problème de connexion" required />
          </label>
          <label>
            Description
            <textarea maxLength="1000" rows="4" value={description} onChange={(event) => setDescription(event.target.value)} placeholder="Ajoutez les détails utiles…" />
          </label>
          <button className="primary-button" type="submit">Créer le ticket <span aria-hidden="true">→</span></button>
        </form>

        <section className="ticket-list" aria-labelledby="ticket-heading">
          <div className="list-heading"><div><p className="eyebrow">SUIVI</p><h2 id="ticket-heading">Tickets</h2></div><span className="count-pill">{tickets.length}</span></div>
          {tickets.length === 0 ? (
            <div className="empty panel"><span className="empty-icon">□</span><h3>Aucun ticket pour le moment</h3><p>Les tickets créés apparaîtront ici.</p></div>
          ) : (
            tickets.map((ticket) => (
              <article className="ticket-card panel" key={ticket.id}>
                <div className="ticket-top">
                  <span className="ticket-id">#{String(ticket.id).padStart(4, '0')}</span>
                  <span className={`status status-${ticket.status.toLowerCase()}`}>{statusNames[ticket.status]}</span>
                </div>
                <h3>{ticket.title}</h3>
                <p className="ticket-description">{ticket.description || 'Aucune description.'}</p>
                <div className="ticket-meta">
                  <span>Créé par {ticket.createdByEmail}</span>
                  <span>{new Date(ticket.createdAt).toLocaleDateString('fr-FR')}</span>
                </div>
                {user.role === 'ADMIN' && (
                  <label className="assign">
                    Assigné à
                    <select value={ticket.assignedTechnicianId || ''} onChange={(event) => updateTicket(ticket, { assignedTechnicianId: event.target.value ? Number(event.target.value) : null, clearAssignment: !event.target.value, status: ticket.status })}>
                      <option value="">Non assigné</option>
                      {technicians.map((technician) => <option value={technician.id} key={technician.id}>{technician.email}</option>)}
                    </select>
                  </label>
                )}
                <label className="status-control">
                  Statut
                  <select value={ticket.status} onChange={(event) => updateTicket(ticket, { status: event.target.value })}>
                    {statuses.map((status) => <option value={status} key={status}>{statusNames[status]}</option>)}
                  </select>
                </label>
                {(user.role === 'ADMIN' || ticket.createdById === user.id) && (
                  <button className="danger-button" type="button" onClick={() => deleteTicket(ticket)}>Supprimer</button>
                )}
              </article>
            ))
          )}
        </section>
      </section>
      <footer>Ticket Desk <span>·</span> Application de démonstration</footer>
    </main>
  );
}

export default App;
