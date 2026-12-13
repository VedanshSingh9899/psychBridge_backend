# EdTech Backend Documentation

## Contents
- [API Endpoints](endpoints.md) - Complete API reference (method, auth, body, responses, errors)
- [Architecture](architecture.md) - System diagram, layering, data flows, security & scaling (updated with socket & health)
- [Worker System](workers.md) - Registry, lifecycle, how to add a new worker, isolation
- [Socket Communication](socket.md) - TCP channel, protocol, heartbeat, reconnection
- [Dependency Recovery](recovery.md) - Redis/Postgres single retry loop, exponential backoff, deduplication
- [Failure Handling](failure-handling.md) - Redis/PG down, worker crash, socket disconnect
- [Startup & Shutdown](startup-shutdown.md) - Startup order resilience, graceful shutdown flow
- [Configuration](configuration.md) - All env vars, timeouts, retry settings, worker settings
- [Database Schema](database.md) - Tables, columns, indexes, relations, seed data, queries
- [Setup & Running](setup.md) - Local + Docker setup, env vars, scripts, gotchas
- [Testing](testing.md) - Test stack, commands, coverage, mocking guide

## Quick Links
- [Setup & Running](setup.md) - replaces `how_to_run.md` + `postgre.md`
- [Environment Config](../src/config/.env.example) - Required env vars (mirrored at `src/config/.env.example`)
- [Root How to Run](../how_to_run.md) - Legacy (now in `docs/setup.md`)
- [Postgres Guide](../postgre.md) - Legacy (now in `docs/setup.md`)

## Project root docs
- `README.md` (root) - brief intro
- `AGENTS.md` - agent quick start
- `how_to_run.md`, `postgre.md` - original scattered docs (content moved here)