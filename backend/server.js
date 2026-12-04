const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const { rateLimit } = require('express-rate-limit');
const helmet = require('helmet');
const path = require('path');
const pool = require('./db');
const { anonymize } = require('./kAnonymity');
const { validateBooking } = require('./validation');

const app = express();
const PORT = 3000;

// One switch for the whole demo: ENABLE_TLS=false is the leaky version,
// ENABLE_TLS=true is the hardened one (set in devops/deploy-settings.conf).
const hardened = process.env.ENABLE_TLS === 'true';

app.set('trust proxy', 1);


// ---------------------------------------------------------------------------
// Logging: the hardened version never prints request data or full errors,
// because database errors can contain the values that caused them.
// ---------------------------------------------------------------------------
function logError(where, err) {
    if (hardened) {
        console.error(`${where}: ${(err && (err.code || err.name)) || 'error'}`);
    } else {
        console.error(where, err);
    }
}


// ---------------------------------------------------------------------------
// Headers, CORS, body parsing, static frontend
// ---------------------------------------------------------------------------
if (hardened) {
    app.use(helmet());
} else {
    app.use((req, res, next) => {
        res.setHeader('Server', 'DentalClinic-API/1.0 (Node ' + process.version + ')');
        res.setHeader('X-App-Version', '1.0.0-dev');
        res.setHeader('X-Debug-Host', require('os').hostname());
        res.setHeader('X-Backend-Framework', 'Express 4 / express-session');
        next();
    });
}

const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'https://63.187.201.165,http://localhost:3000')
    .split(',').map(o => o.trim()).filter(Boolean);

app.use(cors(hardened
    ? { origin: (origin, cb) => cb(null, !origin || allowedOrigins.includes(origin)), credentials: true }
    : { origin: true, credentials: true }));   // leaky: any website (intentional)

app.use(bodyParser.json());

app.use(express.static(path.join(__dirname, 'public')));
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});


// ---------------------------------------------------------------------------
// Sessions: stored in Postgres so they survive deploys and don't grow in memory.
// Cookie flags follow the switch, so the leaky "before" demo still works over HTTP.
// ---------------------------------------------------------------------------
app.use(session({
    store: new PgSession({ pool, tableName: 'session', createTableIfMissing: true }),
    secret: hardened ? process.env.SESSION_SECRET : 'clinic123',
    resave: false,
    saveUninitialized: false,
    name: 'sessionid',
    cookie: {
        httpOnly: hardened,
        secure: hardened,
        sameSite: hardened ? 'strict' : false,
        maxAge: hardened ? 8 * 60 * 60 * 1000 : 7 * 24 * 60 * 60 * 1000
    }
}));


// ---------------------------------------------------------------------------
// Staff accounts
//   Leaky: plain-text passwords in the code (intentional).
//   Hardened: passwords come from SEED_ADMIN_PASSWORD / SEED_RECEPTION_PASSWORD
//   and are only kept as bcrypt hashes. An account with no password set is disabled.
// ---------------------------------------------------------------------------
const STAFF = [
    { id: 1, username: 'admin',     role: 'admin',        fullName: 'Dr. Nadia Farouk',
      leakyPassword: 'admin123',   seedVar: 'SEED_ADMIN_PASSWORD' },
    { id: 2, username: 'reception', role: 'receptionist', fullName: 'Mona Ali',
      leakyPassword: 'reception1', seedVar: 'SEED_RECEPTION_PASSWORD' }
];

const users = STAFF.map(s => {
    const base = { id: s.id, username: s.username, role: s.role, fullName: s.fullName };
    if (!hardened) return { ...base, password: s.leakyPassword };
    const seed = process.env[s.seedVar];
    if (!seed) console.warn(`${s.username}: ${s.seedVar} is not set, account disabled`);
    return { ...base, passwordHash: seed ? bcrypt.hashSync(seed, 12) : null };
});

// Compared against when the username doesn't exist, so a wrong username and a
// wrong password take the same time (no username discovery by timing).
const DUMMY_HASH = hardened ? bcrypt.hashSync('not-a-real-password', 12) : null;

const publicUser = u => ({ id: u.id, username: u.username, role: u.role, fullName: u.fullName });


function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({ error: 'Not logged in.' });
    }
    next();
}


// ---------------------------------------------------------------------------
// Who looked at which patient (accountability). Never blocks the request.
// ---------------------------------------------------------------------------
function logAccess(req, patientId, action) {
    const u = req.session.user;
    pool.query(
        'INSERT INTO patient_access_log (username, role, patient_id, action) VALUES ($1, $2, $3, $4)',
        [u.username, u.role, patientId, action]
    ).catch(err => logError('access log', err));
}


// ---------------------------------------------------------------------------
// Login / logout
// ---------------------------------------------------------------------------
const loginLimiter = hardened
    ? rateLimit({
        windowMs: 15 * 60 * 1000,
        limit: 5,
        skipSuccessfulRequests: true,     // only failed attempts count
        standardHeaders: 'draft-7',
        legacyHeaders: false,
        message: { error: 'Too many login attempts. Please try again in 15 minutes.' }
    })
    : (req, res, next) => next();

app.post('/api/login', loginLimiter, (req, res, next) => {
    const { username, password } = req.body || {};

    if (!hardened) {
        // Leaky: reveals which part was wrong and echoes the whole user, password included.
        const user = users.find(u => u.username === username && u.password === password);
        if (!user) {
            const exists = users.some(u => u.username === username);
            return res.status(401).json({
                error: exists ? 'Wrong password for this user.' : 'Unknown username.'
            });
        }
        req.session.user = { id: user.id, username: user.username, role: user.role };
        return res.json({ message: 'Login successful', user });
    }

    const user = users.find(u => u.username === username);
    const hash = (user && user.passwordHash) || DUMMY_HASH;
    const ok = typeof password === 'string' && bcrypt.compareSync(password, hash)
        && Boolean(user && user.passwordHash);
    if (!ok) {
        return res.status(401).json({ error: 'Invalid username or password.' });
    }

    // New session id at login, so a session id planted before login is useless.
    req.session.regenerate(err => {
        if (err) return next(err);
        req.session.user = { id: user.id, username: user.username, role: user.role };
        res.json({ message: 'Login successful', user: publicUser(user) });
    });
});


app.post('/api/logout', (req, res) => {
    req.session.destroy(() => {
        res.clearCookie('sessionid');
        res.json({ message: 'Logged out' });
    });
});


app.get('/api/me', requireLogin, (req, res) => {
    res.json(req.session.user);
});


// ---------------------------------------------------------------------------
// Patients
//   Leaky: everyone logged in gets every field.
//   Hardened: need-to-know. Reception gets name and phone; the doctor (admin)
//   also gets email, date of birth and notes. Nobody gets the national ID.
// ---------------------------------------------------------------------------
const PATIENT_FIELDS_ALL = `id, name, phone, email, national_id AS "nationalId",
                            to_char(dob, 'YYYY-MM-DD') AS dob, notes`;
const PATIENT_FIELDS_DOCTOR = `id, name, phone, email, to_char(dob, 'YYYY-MM-DD') AS dob, notes`;
const PATIENT_FIELDS_MIN = `id, name, phone`;

function patientFields(req) {
    if (!hardened) return PATIENT_FIELDS_ALL;
    return req.session.user.role === 'admin' ? PATIENT_FIELDS_DOCTOR : PATIENT_FIELDS_MIN;
}

function parseId(value) {
    return /^\d+$/.test(String(value)) ? parseInt(value, 10) : NaN;
}

app.get('/api/patients', requireLogin, async (req, res) => {
    try {
        const { rows } = await pool.query(`SELECT ${patientFields(req)} FROM patients ORDER BY id`);
        logAccess(req, null, 'list');
        res.json(rows);
    } catch (err) {
        logError('GET /api/patients', err);
        res.status(500).json({ error: 'Server error.' });
    }
});


app.get('/api/patients/:id', requireLogin, async (req, res) => {
    const id = parseId(req.params.id);
    if (Number.isNaN(id)) {
        return res.status(404).json({ error: 'Patient not found.' });
    }
    try {
        const { rows } = await pool.query(`SELECT ${patientFields(req)} FROM patients WHERE id = $1`, [id]);
        if (!rows[0]) {
            return res.status(404).json({ error: 'Patient not found.' });
        }
        logAccess(req, id, 'view');
        res.json(rows[0]);
    } catch (err) {
        logError('GET /api/patients/:id', err);
        res.status(500).json({ error: 'Server error.' });
    }
});


const APPT_SELECT = `
    SELECT a.id, a.patient_id AS "patientId", p.name, p.phone, a.service,
           to_char(a.appointment_date, 'YYYY-MM-DD') AS date,
           to_char(a.appointment_date, 'HH12:MI AM') AS time
    FROM appointments a
    LEFT JOIN patients p ON p.id = a.patient_id`;

app.get('/api/patients/:id/appointments', requireLogin, async (req, res) => {
    const id = parseId(req.params.id);
    if (Number.isNaN(id)) {
        return res.status(404).json({ error: 'Patient not found.' });
    }
    try {
        const { rows } = await pool.query(
            `${APPT_SELECT} WHERE a.patient_id = $1 ORDER BY a.appointment_date`, [id]);
        logAccess(req, id, 'appointments');
        res.json(rows);
    } catch (err) {
        logError('GET /api/patients/:id/appointments', err);
        res.status(500).json({ error: 'Server error.' });
    }
});


// ---------------------------------------------------------------------------
// Appointments
// ---------------------------------------------------------------------------

// Leaky: anyone can list every booking with names and phones.
// Hardened: staff only. The public page uses the k-anonymous view below.
app.get('/api/appointments', async (req, res) => {
    if (hardened && !(req.session && req.session.user)) {
        return res.status(401).json({ error: 'Not logged in.' });
    }
    try {
        const { rows } = await pool.query(`${APPT_SELECT} ORDER BY a.appointment_date`);
        res.json(rows);
    } catch (err) {
        logError('GET /api/appointments', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

app.post('/api/appointments', async (req, res) => {
    const body = req.body || {};
    const { service, date, time } = body;
    const name = typeof body.name === 'string' ? body.name.trim() : body.name;
    const phone = typeof body.phone === 'string' ? body.phone.trim() : body.phone;

    if (hardened) {
        const problem = validateBooking(body);
        if (problem) return res.status(400).json({ error: problem });
    } else if (!name || !phone || !service || !date || !time) {
        return res.status(400).json({ error: 'All fields are required.' });
    }

    const consentAt = body.consent === true ? new Date() : null;

    try {
        // Leaky: any booking with a known phone number is attached to that patient,
        // and the reply shows the stored name, so a phone number reveals who owns it.
        // Hardened: only reuse a record when name AND phone both match, and never
        // send stored patient data back.
        const match = hardened
            ? await pool.query('SELECT id FROM patients WHERE phone = $1 AND lower(name) = lower($2)', [phone, name])
            : await pool.query('SELECT id FROM patients WHERE phone = $1', [phone]);
        let patient = match.rows[0];
        if (!patient) {
            patient = (await pool.query(
                'INSERT INTO patients (name, phone) VALUES ($1, $2) RETURNING id', [name, phone]
            )).rows[0];
        }

        const inserted = await pool.query(
            `INSERT INTO appointments (patient_id, service, appointment_date, consent_at)
             VALUES ($1, $2, $3::date + $4::time, $5) RETURNING id`,
            [patient.id, service, date, time, consentAt]
        );

        if (hardened) {
            return res.status(201).json({
                message: 'Appointment booked successfully!',
                appointment: { id: inserted.rows[0].id, service, date, time }
            });
        }
        const { rows } = await pool.query(`${APPT_SELECT} WHERE a.id = $1`, [inserted.rows[0].id]);
        res.status(201).json({ message: 'Appointment booked successfully!', appointment: rows[0] });
    } catch (err) {
        logError('POST /api/appointments', err);
        res.status(400).json({ error: 'Could not book appointment. Check the date and time format.' });
    }
});

// Public, k-anonymous view. Only date, time and service are read.
// Must stay ABOVE /api/appointments/:id or Express treats "anonymized" as an id.
app.get('/api/appointments/anonymized', async (req, res) => {
    try {
        const { rows } = await pool.query(`
            SELECT to_char(appointment_date, 'YYYY-MM-DD') AS date,
                   to_char(appointment_date, 'HH24:MI')    AS time,
                   EXTRACT(HOUR FROM appointment_date)::int AS hour,
                   service
            FROM appointments
            WHERE appointment_date >= CURRENT_DATE`);
        res.set('Cache-Control', 'no-store');
        res.json(anonymize(rows, 3, 2));
    } catch (err) {
        logError('GET /api/appointments/anonymized', err);
        res.status(500).json({ error: 'Server error.' });
    }
});

app.get('/api/appointments/:id', requireLogin, async (req, res) => {
    const id = parseId(req.params.id);
    if (Number.isNaN(id)) return res.status(404).json({ error: 'Appointment not found.' });
    try {
        const { rows } = await pool.query(`${APPT_SELECT} WHERE a.id = $1`, [id]);
        if (!rows[0]) return res.status(404).json({ error: 'Appointment not found.' });
        res.json(rows[0]);
    } catch (err) {
        logError('GET /api/appointments/:id', err);
        res.status(500).json({ error: 'Server error.' });
    }
});


app.delete('/api/appointments/:id', requireLogin, async (req, res) => {
    const id = parseId(req.params.id);
    if (Number.isNaN(id)) return res.status(404).json({ error: 'Appointment not found.' });
    try {
        const { rows } = await pool.query('DELETE FROM appointments WHERE id = $1 RETURNING id', [id]);
        if (!rows[0]) return res.status(404).json({ error: 'Appointment not found.' });
        res.json({ message: 'Appointment deleted', id: rows[0].id });
    } catch (err) {
        logError('DELETE /api/appointments/:id', err);
        res.status(500).json({ error: 'Server error.' });
    }
});


app.get('/api/health', (req, res) => {
    res.status(200).json({ status: 'Server is running and healthy' });
});


// Error handler (must come after the routes)
app.use((err, req, res, next) => {
    logError(`${req.method} ${req.path}`, err);
    if (hardened) {
        const status = err.status === 400 ? 400 : 500;
        return res.status(status).json({ error: status === 400 ? 'Bad request.' : 'Internal server error.' });
    }
    res.status(500).json({ error: err.message, stack: err.stack });
});


app.listen(PORT, '0.0.0.0', () => {
    console.log(`Dental Clinic Server running on http://localhost:${PORT} (${hardened ? 'hardened' : 'leaky'} mode)`);
});
