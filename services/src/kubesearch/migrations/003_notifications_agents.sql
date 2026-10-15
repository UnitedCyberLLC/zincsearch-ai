-- Alert delivery outbox (Mattermost, Keep) and the registry of log-shipping agents.
-- The outbox stores what happened, never a webhook URL or API key: those come from the environment.
CREATE TABLE notifications (
    id              bigserial PRIMARY KEY,
    alert_id        bigint REFERENCES alerts(id) ON DELETE CASCADE,
    channel         text        NOT NULL CHECK (channel IN ('mattermost','keep')),
    event           text        NOT NULL CHECK (event IN ('firing','escalated','reopened','resolved','test')),
    dedupe_key      text        NOT NULL,
    payload         jsonb       NOT NULL,
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    UNIQUE (alert_id, channel, dedupe_key)
);
CREATE INDEX notifications_due ON notifications (status, next_attempt_at);

CREATE TABLE agents (
    name        text PRIMARY KEY,                       -- unique per agent, chosen by the agent (usually the node name)
    kind        text        NOT NULL DEFAULT 'kubesearch-agent',
    version     text,
    node        text,
    cluster     text,
    pods        integer     NOT NULL DEFAULT 0,
    lines_total bigint      NOT NULL DEFAULT 0,
    errors_total bigint     NOT NULL DEFAULT 0,
    started_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    registered_by text      NOT NULL
);
