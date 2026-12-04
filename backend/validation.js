// Server-side checks for a booking (hardened version).
// The browser checks the same things, but anyone can skip the browser and call
// the API directly, so the server must check again.

const SERVICES = ['Teeth Cleaning', 'Tooth Extraction', 'Root Canal', 'Checkup & X-Ray'];
const OPEN = '10:00';
const CLOSE = '20:00';
const MAX_DAYS_AHEAD = 180;
const FRIDAY = 5;

function todayUTC() {
    return new Date().toISOString().slice(0, 10);
}

function addDays(isoDate, days) {
    const d = new Date(isoDate + 'T00:00:00Z');
    d.setUTCDate(d.getUTCDate() + days);
    return d.toISOString().slice(0, 10);
}

// Returns an error message, or null when the booking is valid.
function validateBooking(body, today = todayUTC()) {
    const b = body || {};

    if (typeof b.name !== 'string' || !b.name.trim() || b.name.trim().length > 100) {
        return 'Please enter a name up to 100 characters.';
    }
    if (typeof b.phone !== 'string' || !/^\+?[\d\s\-()]{6,20}$/.test(b.phone.trim())
        || b.phone.replace(/\D/g, '').length < 6) {
        return 'Please enter a valid phone number.';
    }
    if (!SERVICES.includes(b.service)) {
        return 'Please choose one of the listed services.';
    }
    if (typeof b.date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(b.date)
        || Number.isNaN(Date.parse(b.date + 'T00:00:00Z'))
        || new Date(b.date + 'T00:00:00Z').toISOString().slice(0, 10) !== b.date) {
        return 'Please enter a valid date.';
    }
    if (b.date < today || b.date > addDays(today, MAX_DAYS_AHEAD)) {
        return `Please choose a date within the next ${MAX_DAYS_AHEAD} days.`;
    }
    if (new Date(b.date + 'T00:00:00Z').getUTCDay() === FRIDAY) {
        return 'The clinic is closed on Fridays.';
    }
    if (typeof b.time !== 'string' || !/^([01]\d|2[0-3]):[0-5]\d$/.test(b.time)
        || b.time < OPEN || b.time > CLOSE) {
        return `Please choose a time between ${OPEN} and ${CLOSE}.`;
    }
    if (b.consent !== true) {
        return 'Consent is required to book.';
    }
    return null;
}

module.exports = { validateBooking, SERVICES };
