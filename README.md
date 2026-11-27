# Auth-server

A high-performance, asynchronous JWT authentication service written in Rust, built on
[`axum`](https://github.com/tokio-rs/axum), [`tokio`](https://tokio.rs), and
[`sqlx`](https://github.com/launchbadge/sqlx). It provides user registration, credential
authentication, stateful session tracking, access-token refreshing, and privileged
administrative operations — with support for PostgreSQL, MySQL, and SQLite backends
via Cargo feature flags.

## Features

- **User registration & login** with Argon2 password hashing
- **JWT-based auth** — short-lived access tokens + refresh tokens (`jsonwebtoken`)
- **Stateful session tracking** — sessions are held in an in-memory `RwLock`-guarded
  store and persisted to the database by a background worker every 5 minutes
- **Admin API** — user lookup, listing, update, deletion, and verification-link
  generation, guarded by an admin key middleware
- **Email/phone verification flow** via signed verification URLs
- **Multi-database support** — `postgres` (default), `mysql`, or `sqlite` compile-time
  features
- **CORS + request tracing** via `tower-http`

## Tech Stack

| Component | Crate |
|---|---|
| Web framework | `axum` 0.8 |
| Async runtime | `tokio` 1.x |
| Database | `sqlx` 0.9 (compile-time checked queries) |
| Password hashing | `argon2` |
| JWT | `jsonwebtoken` 11 |
| Middleware | `tower`, `tower-http` (trace, cors) |
| Serialization | `serde`, `serde_json`, `chrono`, `uuid` |

## Project Structure

```
src/
├── main.rs                  # Entry point: bootstrap, background session worker, router
├── lib.rs                   # Library crate root
├── bin/
│   └── init_tables.rs       # Binary to create `users` and `sessions` tables
├── controllers/
│   ├── client_controllers.rs
│   └── admin_controllers.rs
├── middlewares/
│   └── auth_middlewares.rs  # verify_access_token, verify_refresh_token, verify_admin_key
├── models/                  # DTOs, entities, token structures
├── queries/                 # sqlx query modules (e.g. save_tokens)
├── routes/
│   ├── client_routes.rs
│   └── admin_routes.rs
├── db/
│   └── db_connect/          # AppPool, connect_pg
└── utils/                   # env_loader, error handling, Tokens/TokensList session store
```

## Getting Started

### Prerequisites

- Rust toolchain (edition 2024)
- A running database (PostgreSQL by default)
- `DATABASE_URL` set so `sqlx` macros can compile (or use `SQLX_OFFLINE=true` with the
  checked-in `.sqlx/` query cache)

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `RUNTIME_ENV` | Yes | Runtime environment name (e.g. `development`, `production`) |
| `DATABASE_URL` | Yes | Database connection string |
| `JWT_SECRET` | Yes | Secret used to sign JWTs |
| `ADMIN_KEY` | Yes | Key required on admin routes |
| `SERVER_URL` | Yes | Public base URL of the server (used for verification links) |
| `PORT` | No | Listen port (default: `4000`) |
| `MAX_DB_CONN` | No | Max pool connections (default: `5`) |
| `CORS_ORIGIN` | No | JSON array of allowed origins, e.g. `["http://localhost:3000"]` |

### Database Setup

Initialize the schema with the provided binary:

```bash
export DATABASE_URL="postgres://user:pass@localhost/dbname"
cargo run --bin init_tables
```

Or use the helper scripts (`setup.sh` / `setup.bat`), which run `init_tables` and then
`cargo check`.

This creates two tables:

- **`users`** — `user_id` (PK), `user_name`, `password_hash`, `email` (unique),
  `phone` (unique), `email_verified`, `phone_verified`, `last_login`, `created_at`,
  `updated_at`
- **`sessions`** — `id`, `access_token`, `refresh_token`

### Build & Run

```bash
# Default (postgres)
cargo run

# Other backends
cargo run --no-default-features --features mysql
cargo run --no-default-features --features sqlite
```

The server binds to `0.0.0.0:$PORT` (default `4000`).

## API Reference

### Client Routes

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/client/register` | None | Register a new user |
| `POST` | `/client/login` | None | Authenticate; returns access + refresh tokens |
| `PUT` | `/client/update` | Access token | Update the authenticated user's profile |
| `GET` | `/client/refresh` | Refresh token | Issue a new access token |

### Admin Routes

All admin routes pass through the `verify_admin_key` middleware — requests must carry
the `ADMIN_KEY`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/admin/user` | Fetch a single user |
| `GET` | `/admin/users` | List users |
| `PUT` | `/admin/user` | Update a user |
| `DELETE` | `/admin/user` | Delete a user |
| `POST` | `/admin/verify` | Generate an email/phone verification URL |

### Token Verification

| Method | Path | Description |
|---|---|---|
| `GET` | `/verify` | Verify a token (used by verification links) |

On startup the server:

1. Loads and validates required environment variables.
2. Connects to the database and wraps the pool in `AppPool`.
3. Loads existing rows from `sessions` into the in-memory `Tokens` store.
4. Spawns a background task that flushes `unsaved` sessions to the database every
   5 minutes, moving them to the `saved` set on success.
5. Builds the router and starts serving.

## Notes

- `sqlx` is pinned to `=0.9.0` and uses compile-time-checked macros — a live
  `DATABASE_URL` (or the `.sqlx` offline cache) is required at build time.
- The `init_tables` binary's `ALTER TABLE` for timestamp columns is not idempotent;
  running it twice against an existing `users` table will error.
