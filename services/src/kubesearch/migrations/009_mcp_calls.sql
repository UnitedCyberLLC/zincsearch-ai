-- One row per MCP tool call: who called which tool, how long it took and how it ended. No arguments and no results are stored,
-- only the argument names, so the table cannot hold log text or secrets.
CREATE TABLE mcp_calls (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    server      text        NOT NULL DEFAULT 'kubesearch-mcp',
    tool        text        NOT NULL,
    actor       text        NOT NULL DEFAULT 'unknown',
    arg_names   text[]      NOT NULL DEFAULT '{}',
    latency_ms  integer     NOT NULL,
    outcome     text        NOT NULL                    -- ok | rejected | error
);
CREATE INDEX mcp_calls_at_idx ON mcp_calls (at DESC);
