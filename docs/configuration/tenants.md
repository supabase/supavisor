All configuration options for a tenant are stored on the `tenant` record in the
metadata database used by Supavisor.

A `tenant` is looked via the `external_id` discovered in the incoming client
connection.

All `tenant` fields and their types are defined in the
`Supavisor.Tenants.Tenant` module.

## Field Descriptions

`db_host` - the hostname of the server to connect to

`db_port` - the port of the server to connect to

`db_database` - the database of the Postgres instance

`external_id` - an id used in an external system used to lookup a tenant

`default_parameter_status` - the default initial connection parameters to use

`ip_version` - the ip address type of the connection to the database server

`upstream_ssl` - enforce an SSL connection on the tenant database

`upstream_verify` - how to verify the ssl certificate

`upstream_tls_ca` - the ca certificate to use when connecting to the database
server

`enforce_ssl` - enforce an SSL connection on client connections

`require_user` - require client connection credentials to match `user`
credentials in the metadata database

`auth_query` - the query to use when matching credential against a client
connection

`default_pool_size` - the default size of the database pool

`sni_hostname` - can be used to match a connection to a specific `tenant` record

`default_max_clients` - the default limit of client connections

`client_idle_timeout` - the maximum duration of an idle client connection

`client_idle_in_transaction_timeout` - the maximum duration a client may sit idle inside an open transaction

`server_idle_timeout` - the maximum duration of an idle database connection

`server_reset_query` - the query run on a session mode connection before it is returned to the pool (`DISCARD ALL` by default, `null` to skip)

`log_connections` - log client and server (pool) connections and client disconnections (default `true`)

`allow_list` - a list of CIDR ranges which are allowed to connect

`txn_mode_leak_action` - what to do when a client sends a statement that leaves
session state behind in transaction mode: `ignore` (default), `log` (log a
warning) or `error` (reject the statement and return an error to the client).
This covers session-level `SET`, `set_config/3`, `DISCARD`, session-scoped
advisory locks, `LISTEN`/`UNLISTEN`, `WITH HOLD` cursors, temp tables and
`LOAD`. Transaction-scoped counterparts (`SET LOCAL`, `SET TRANSACTION`,
`ON COMMIT DROP`, `SET CONSTRAINTS`) are always allowed. Queries larger than
1 KB, or with long runs of operator characters such as `+++…`, are not
checked; a warning is logged for each one instead.
