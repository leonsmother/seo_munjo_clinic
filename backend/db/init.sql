-- Database schema + fake seed data for the clinic.
-- Safe to run more than once: it only adds what is missing and never deletes data.
-- Postgres runs it automatically on an empty database; to apply it to an existing
-- database, run it by hand (see devops/README.md or the team guide).

CREATE TABLE IF NOT EXISTS patients (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(100) UNIQUE,
    phone VARCHAR(20),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Sensitive fields (fake data only). These used to be hard-coded in server.js.
ALTER TABLE patients ADD COLUMN IF NOT EXISTS national_id VARCHAR(14) UNIQUE;
ALTER TABLE patients ADD COLUMN IF NOT EXISTS dob DATE;
ALTER TABLE patients ADD COLUMN IF NOT EXISTS notes TEXT;

CREATE TABLE IF NOT EXISTS appointments (
    id SERIAL PRIMARY KEY,
    patient_id INT REFERENCES patients(id) ON DELETE CASCADE,
    service VARCHAR(100),
    appointment_date TIMESTAMP NOT NULL,
    status VARCHAR(50) DEFAULT 'Scheduled',
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Seed patients: invented people, invented IDs. No real personal data.
INSERT INTO patients (name, phone, email, national_id, dob, notes) VALUES
    ('Jane Doe',    '555-0199', 'jane@example.com', '29801011234567', '1998-01-01', 'Allergic to penicillin'),
    ('Omar Hassan', '555-0142', 'omar@example.com', '29005051234568', '1990-05-05', 'Root canal follow-up'),
    ('Sara Ali',    '555-0177', 'sara@example.com', '30112121234569', '2001-12-12', 'Braces check every 4 weeks')
ON CONFLICT (national_id) DO NOTHING;

-- When the patient agreed to how their details are used (set by the booking form).
ALTER TABLE appointments ADD COLUMN IF NOT EXISTS consent_at TIMESTAMP;

-- Who looked at which patient, and when (accountability).
CREATE TABLE IF NOT EXISTS patient_access_log (
    id SERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    role VARCHAR(30),
    patient_id INT,
    action VARCHAR(20) NOT NULL,
    accessed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
