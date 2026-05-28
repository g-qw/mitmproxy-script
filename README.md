# mitmproxy-dev

## Overview

This repository contains a small `mitmproxy` setup for capturing HTTP and WebSocket traffic with custom addons.

The project currently provides two runtime modes:

- SQLite mode: intended for local development and troubleshooting, with local traffic persistence and visible log output.
- PostgreSQL mode: intended for production-style deployment, using PostgreSQL as the persistence backend and a more conservative logging posture.

## Project Structure

- `addons/logger.py`: SQLite-based traffic logger addon.
- `addons/logger_postgres.py`: PostgreSQL-based traffic logger addon.
- `addons/traffic_sinks.py`: sink implementations for console output, SQLite, and PostgreSQL.
- `addons/traffic_event.py`: shared traffic event model.
- `docker-compose.yml`: SQLite mode runtime.
- `docker-compose.postgres.yml`: PostgreSQL mode runtime with built-in PostgreSQL service.
- `Dockerfile.postgres`: custom image used by the PostgreSQL mode.

## SQLite Mode

SQLite mode is meant for development and debugging.

Characteristics:

- Writes traffic events to a local SQLite database.
- Keeps console log output enabled for easier troubleshooting.
- Suitable when you need to inspect request and response details during local work.

Start it with:

```bash
docker compose up
```

## PostgreSQL Mode

PostgreSQL mode is meant for production-oriented deployment.

Characteristics:

- Writes traffic events to PostgreSQL.
- Uses environment-based database configuration.
- Intended for environments where logging should be more controlled than local debugging.

Start it with:

```bash
docker compose -f docker-compose.postgres.yml up --build
```

The PostgreSQL mode reads its connection from `DATABASE_URL`.

Default value in `docker-compose.postgres.yml`:

```text
postgresql://traffic_user:traffic_pass@postgres:5432/traffic_logs
```

## Traffic Events

Traffic data is stored in a single `traffic_events` table.

The current event model includes:

- HTTP request events
- HTTP response events
- WebSocket start events
- WebSocket message events
- WebSocket end events

Each event may include fields such as timestamp, flow ID, client address, URL, headers, body preview, protocol-specific metadata, and extra JSON payload.
