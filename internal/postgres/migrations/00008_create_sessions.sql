-- +goose Up
CREATE TABLE sessions (
    id text NOT NULL,
    auth_time timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    token_hash text NOT NULL,
    user_id text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz DEFAULT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(id),
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    UNIQUE (token_hash)
);

-- +goose Down
DROP TABLE sessions;