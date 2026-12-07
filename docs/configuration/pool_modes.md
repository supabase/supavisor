Configure the `mode_type` on the `user` to set how Supavisor connection pools
will behave.

The `mode_type` can be one of:

- `transaction`
- `session`
- `native`

## Client connections and database connections

A client connection is the connection between an application and Supavisor. A
database connection is a connection that Supavisor checks out from the pool to
the upstream Postgres database.

`pool_size` limits database connections for a user, while `max_clients` limits
client connections. The pool mode determines how long a client keeps a database
connection checked out.

## Transaction Mode

`transaction` mode checks out a database connection when the client sends work
to the database. It keeps the connection for the transaction, then returns it
to the pool after the database has completed the work.

An open but idle client connection does not keep a database connection checked
out. For example, a serverless handler that completes its database work and
then performs other work can keep its client connection open without holding a
database connection during that time.

Each transaction can use a different database connection. Do not rely on
session-level state, such as session-level `SET` values or temporary tables,
persisting between transactions.

## Session Mode

`session` mode checks out a database connection when the client connects and
keeps it assigned until the client disconnects. An idle client connection still
uses a database connection, so each active client connection consumes one of
the available pool connections.

Use session mode when the application needs session-level state or a stable
database connection for the lifetime of its client connection.

## Native Mode

`native` mode proxies a client to the database as if it was directly connected.

This mode is typically needed to run migrations.
