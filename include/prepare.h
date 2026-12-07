#include <inttypes.h>

/* The format that our prepared statements are called on the Postgres server */
#define PREPARED_STMT_NAME_FORMAT "PGBOUNCER_%" PRIu64
/* "PGBOUNCER_" + 20 digits for unsigned 64 bit int + \0 */
#define MAX_SERVER_PREPARED_STMT_NAME 31

/*
 * The error that PostgreSQL throws when the result type of a prepared
 * statement changed after it was prepared (e.g. because of ALTER TABLE).
 * PostgreSQL uses SQLSTATE feature_not_supported for it. Clients (e.g.
 * asyncpg) recognize it and prepare the statement again.
 */
#define STALE_STMT_SQLSTATE "0A000"
#define STALE_STMT_MESSAGE "cached plan must not change result type"

/* SQLSTATE invalid_sql_statement_name: "prepared statement ... does not exist" */
#define UNKNOWN_STMT_SQLSTATE "26000"


/* Structure to store text of prepared query */
typedef struct PgPreparedStatement {
	UT_hash_handle hh;
	uint64_t query_id;
	uint32_t use_count;
	/*
	 * PostgreSQL reported that the result type of this statement changed.
	 * A stale statement is removed from the global hash table (so new Parse
	 * messages with the same query text create a new statement) and is never
	 * executed again. It is freed once its last user is gone.
	 */
	bool stale;
	size_t query_and_parameters_len;
	uint8_t stmt_name_len;
	char stmt_name[MAX_SERVER_PREPARED_STMT_NAME];
	char query_and_parameters[];	/* varying length */
} PgPreparedStatement;

/* Client session prepared statements */
typedef struct PgClientPreparedStatement {
	UT_hash_handle hh;
	PgPreparedStatement *ps;
	char stmt_name[];	/* varying size */
} PgClientPreparedStatement;

/* Prepared statements in Postgres backends */
typedef struct PgServerPreparedStatement {
	uint64_t query_id;
	UT_hash_handle hh;
	PgPreparedStatement *ps;
} PgServerPreparedStatement;

#define is_prepared_statements_enabled(client_or_server) \
	(connection_pool_mode(client_or_server) != POOL_SESSION && cf_max_prepared_statements != 0)


bool handle_parse_command(PgSocket *client, PktHdr *pkt);
bool handle_bind_command(PgSocket *client, PktHdr *pkt);
bool handle_describe_command(PgSocket *client, PktHdr *pkt);
bool handle_close_statement_command(PgSocket *client, PktHdr *pkt, PgClosePacket *close_packet);

bool inspect_prepared_statement_error(PgSocket *server, PktHdr *pkt, bool *replace_error);
bool queue_stale_statement_error(PgSocket *server, PgSocket *client);

void free_server_prepared_statement(PgServerPreparedStatement *server_ps);
void unregister_prepared_statement(PgSocket *server, uint64_t query_id);
bool add_prepared_statement(PgSocket *server, PgServerPreparedStatement *server_ps) _MUSTCHECK;
void free_client_prepared_statements(PgSocket *client);
void free_server_prepared_statements(PgSocket *server);
