// k-anonymity for the public "How busy are we?" list, done the Lab 8 way:
//   1) Direct identifiers (name, phone)  -> removed (never read from the DB)
//   2) Quasi-identifiers (date, time)    -> generalized one step at a time
//   3) Sensitive attribute (service)     -> untouched, then checked for l-diversity
// After each step we calculate the Discernibility Metric (DM = sum of class size squared)
// and stop at the first step where every class has at least k records.
// No records are thrown away.

const LEVELS = [
    { name: 'exact date and time', key: r => `${r.date} ${r.time}` },
    { name: 'date + part of day',  key: r => `${r.date}|${partOfDay(r.hour)}` },
    { name: 'week + part of day',  key: r => `${weekStart(r.date)}|${partOfDay(r.hour)}` },
    { name: 'week',                key: r => weekStart(r.date) },
    { name: 'month',               key: r => r.date.slice(0, 7) }
];

// Clinic is open 10:00 - 20:00
function partOfDay(hour) {
    if (hour < 13) return 'Morning';
    if (hour < 17) return 'Afternoon';
    return 'Evening';
}

// Clinic week starts on Saturday
function weekStart(dateStr) {
    const d = new Date(dateStr + 'T00:00:00Z');
    d.setUTCDate(d.getUTCDate() - (d.getUTCDay() + 1) % 7);
    return d.toISOString().slice(0, 10);
}

function groupBy(rows, keyFn) {
    const groups = new Map();
    for (const r of rows) {
        const k = keyFn(r);
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(r);
    }
    return groups;
}

function anonymize(rows, k = 3, l = 2) {
    // Generalize step by step, recording k and DM at each step (like the Lab 8 tables)
    const steps = [];
    let chosen = null;

    for (const lv of LEVELS) {
        const sizes = [...groupBy(rows, lv.key).values()].map(g => g.length);
        const smallest = sizes.length ? Math.min(...sizes) : 0;
        const dm = sizes.reduce((sum, s) => sum + s * s, 0);

        steps.push({ level: lv.name, classes: sizes.length, k: smallest, dm });

        if (smallest >= k) { chosen = lv; break; }
    }

    // Even "month" wasn't enough (fewer than k bookings in total): show nothing
    if (!chosen) {
        return { k, l, generalization: null, totalRecords: rows.length, steps, classes: [] };
    }

    const classes = [];
    for (const [key, members] of groupBy(rows, chosen.key)) {
        const counts = {};
        for (const m of members) counts[m.service] = (counts[m.service] || 0) + 1;
        const distinct = Object.keys(counts).length;
        const top = Math.max(...Object.values(counts));
        const [when, period] = key.split('|');

        classes.push({
            when,
            period: period || null,
            count: members.length,
            lDiversity: distinct,
            naiveConfidence: Number((top / members.length).toFixed(2)),
            // Everyone booked the same thing = homogeneity attack, so hide it
            services: distinct >= l ? counts : null
        });
    }

    const order = { Morning: 0, Afternoon: 1, Evening: 2 };
    classes.sort((a, b) => a.when.localeCompare(b.when) ||
        (order[a.period] ?? 0) - (order[b.period] ?? 0));

    return {
        k,
        l,
        generalization: chosen.name,
        totalRecords: rows.length,
        minL: Math.min(...classes.map(c => c.lDiversity)),
        steps,
        classes
    };
}

module.exports = { anonymize };