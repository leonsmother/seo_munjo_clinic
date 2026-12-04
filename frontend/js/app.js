// Anti-clickjacking backup: if this page is loaded inside another site's frame,
// wipe it and stop, so nobody can be tricked into clicking our buttons.
if (window.top !== window.self) {
    const warning = document.createElement('p');
    warning.textContent = 'For your safety, please open SmileCare directly in your browser.';
    document.body.replaceChildren(warning);
    throw new Error('Page was loaded inside a frame. Stopped.');
}
const API_URL = '/api/appointments';
// The public list only reads the k-anonymous view (no names or phone numbers)
const PUBLIC_LIST_URL = '/api/appointments/anonymized';

const form = document.getElementById('bookingForm');
const list = document.getElementById('appointmentList');
const emptyMsg = document.getElementById('listEmpty');
const listError = document.getElementById('listError');
const submitBtn = document.getElementById('submitBtn');
const formStatus = document.getElementById('formStatus');

// Don't allow booking dates in the past (local date, not UTC)
const dateInput = document.getElementById('date');
const now = new Date();
dateInput.min = [
    now.getFullYear(),
    String(now.getMonth() + 1).padStart(2, '0'),
    String(now.getDate()).padStart(2, '0')
].join('-');

// Opening hours: Saturday to Thursday, 10:00 to 20:00 (Friday closed)
const OPEN_TIME = '10:00';
const CLOSE_TIME = '20:00';
const CLOSED_DAY = 5; // Friday (Sunday is 0)

const timeInput = document.getElementById('time');
timeInput.min = OPEN_TIME;
timeInput.max = CLOSE_TIME;

dateInput.addEventListener('input', () => {
    const [y, m, d] = dateInput.value.split('-').map(Number);
    const isClosed = dateInput.value && new Date(y, m - 1, d).getDay() === CLOSED_DAY;
    dateInput.setCustomValidity(isClosed ? 'We’re closed on Fridays. Please pick another day.' : '');
});

function setStatus(message, type) {
    formStatus.textContent = message;
    formStatus.className = 'status' + (type ? ' ' + type : '');
}

// Turn the grouped date into words, depending on how much the server had to generalize
function describeWhen(group, generalization) {
    const fmt = (s, opts) => new Date(s + 'T00:00:00').toLocaleDateString(undefined, opts);
    let when;
    if (generalization.startsWith('week')) {
        when = 'Week of ' + fmt(group.when, { weekday: 'short', day: 'numeric', month: 'short' });
    } else if (generalization === 'month') {
        when = fmt(group.when + '-01', { month: 'long', year: 'numeric' });
    } else if (generalization.startsWith('exact')) {
        when = group.when;
    } else {
        when = fmt(group.when, { weekday: 'short', day: 'numeric', month: 'short' });
    }
    return group.period ? `${when} · ${group.period}` : when;
}

// Built with textContent so nothing from the server is ever parsed as HTML
function renderGroup(group, generalization) {
    const li = document.createElement('li');

    const title = document.createElement('span');
    title.className = 'appt-title';
    title.textContent = describeWhen(group, generalization);

    const count = document.createElement('span');
    count.className = 'appt-service';
    count.textContent = ` - ${group.count} bookings`;

    const meta = document.createElement('small');
    meta.className = 'appt-meta';
    meta.textContent = group.services
        ? Object.entries(group.services).map(([s, n]) => `${s} ×${n}`).join(', ')
        : 'Services hidden to protect privacy';

    li.append(title, count, meta);
    return li;
}

// Load the k-anonymous summary of upcoming bookings
async function fetchAppointments() {
    try {
        const res = await fetch(PUBLIC_LIST_URL, { credentials: 'omit', cache: 'no-store' });
        if (!res.ok) throw new Error('Bad response: ' + res.status);
        const data = await res.json();

        list.replaceChildren(...data.classes.map(g => renderGroup(g, data.generalization)));

        emptyMsg.hidden = data.classes.length > 0;
        listError.hidden = true;
    } catch (err) {
        console.error(err);
        listError.hidden = false;
    }
}

// Handle booking form submission
form.addEventListener('submit', async (e) => {
    e.preventDefault();

    const payload = {
        name: document.getElementById('name').value.trim(),
        phone: document.getElementById('phone').value.trim(),
        service: document.getElementById('service').value,
        date: document.getElementById('date').value,
        time: document.getElementById('time').value,
        consent: document.getElementById('consent').checked
    };

    // Second lock in case someone removes "required" from the checkbox in DevTools
    if (!document.getElementById('consent').checked) {
        setStatus('Please agree to how we use your details before booking.', 'error');
        return;
    }

    if (!payload.name || payload.name.length > 100) {
        setStatus('Please enter a name up to 100 characters.', 'error');
        return;
    }

    if (!/^\+?[\d\s\-()]{6,20}$/.test(payload.phone)) {
        setStatus('Please enter a valid phone number (digits, spaces, + - ( ) only).', 'error');
        return;
    }

    submitBtn.disabled = true;
    setStatus('Sending your request…');

    try {
        const res = await fetch(API_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        if (!res.ok) throw new Error('Bad response: ' + res.status);

        form.reset();
        setStatus('Appointment booked. We’ll call you to confirm.', 'ok');
        fetchAppointments();
    } catch (err) {
        console.error(err);
        setStatus('Couldn’t book the appointment. Please try again.', 'error');
    } finally {
        submitBtn.disabled = false;
    }
});

// Initial fetch
fetchAppointments();

// Shared computer protection: never leave a patient's details in the form
// when someone leaves the page or comes back with the Back button.
window.addEventListener('pagehide', () => form.reset());
window.addEventListener('pageshow', (e) => {
    if (e.persisted) {
        form.reset();
        setStatus('');
    }
});