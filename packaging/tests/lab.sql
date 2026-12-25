-- A small lab database for the rehearsal scan: invented people and the
-- documented test card number, nothing real. The scanning role can only read.
CREATE ROLE datactl_scan LOGIN PASSWORD 'lab-scan-password-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 4;
CREATE DATABASE labapp OWNER postgres;
\connect labapp
CREATE SCHEMA crm;
CREATE TABLE crm.customers (id serial PRIMARY KEY, full_name text, email text, card_number text, note text);
INSERT INTO crm.customers (full_name, email, card_number, note) VALUES
  ('Ada Example', 'ada@example.test', '4111111111111111', 'test card'),
  ('Ben Sample', 'ben@example.test', '4242424242424242', 'test card'),
  ('Cleo Invented', 'cleo@example.test', '5555555555554444', 'test card'),
  ('Dev Fictional', 'dev@example.test', '', 'no card');
GRANT CONNECT ON DATABASE labapp TO datactl_scan;
GRANT USAGE ON SCHEMA public, crm TO datactl_scan;
GRANT SELECT ON ALL TABLES IN SCHEMA public, crm TO datactl_scan;
