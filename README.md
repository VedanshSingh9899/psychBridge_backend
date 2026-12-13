# psycBridge Backend

Decoupled Node.js (ESM) + Express + PostgreSQL + Redis backend service for psycBridge.

## Quick Start

1. **Configure environment**
   Copy [src/config/.env.example](src/config/.env.example) to `src/config/.env` and set PostgreSQL, Redis, secret keys, and SMTP credentials.
2. **Initialize PostgreSQL**
   ```powershell
   psql -U postgres -c "CREATE DATABASE psycbridge;"
   psql -U postgres -d psycbridge -f psycbridge-schema.sql
   ```
3. **Create an Admin user**
   ```powershell
   npm run create-admin -- --email admin@psycbridge.in --password "ChangeThisStrongPass#2026" --role super_admin
   ```
4. **Run the API & tests**
   ```powershell
   npm install
   npm start        # API on http://localhost:3000
   npm run worker   # Optional: BullMQ worker when KYC_WORKER_MODE=queue
   npm test         # Runs isolated contract & security suites
   ```

## Full Documentation

- **OTP Registration, Email Verification & Admin Guide:** [../docs/OTP_REGISTRATION_AND_ADMIN_GUIDE.md](../docs/OTP_REGISTRATION_AND_ADMIN_GUIDE.md)
- **Full Backend Architecture & Function Map:** [../docs/BACKEND_ARCHITECTURE_AND_FUNCTIONS.md](../docs/BACKEND_ARCHITECTURE_AND_FUNCTIONS.md)
- **Canonical PostgreSQL Schema:** [psycbridge-schema.sql](psycbridge-schema.sql)
