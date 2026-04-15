-- SecureBoard: Encrypted Messaging Board
-- Run this once to create the database and tables.
-- Compatible with MySQL 5.7+ / MariaDB 10.2+

CREATE DATABASE IF NOT EXISTS secure_board
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE secure_board;

-- ─── Users ────────────────────────────────────────────────────────────────────
-- Stores each user's username and their RSA-2048 public key (SPKI, base64).
-- The private key NEVER touches this server; it lives only in the browser.

CREATE TABLE IF NOT EXISTS users (
    id         INT UNSIGNED   NOT NULL AUTO_INCREMENT,
    username   VARCHAR(30)    NOT NULL,
    public_key MEDIUMTEXT     NOT NULL,  -- base64-encoded SPKI (RSA-2048 ~392 chars)
    created_at TIMESTAMP      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ─── Messages ─────────────────────────────────────────────────────────────────
-- Stores the AES-256-GCM encrypted message body and its initialisation vector.
-- The ciphertext is meaningless without the per-recipient AES key (see below).

CREATE TABLE IF NOT EXISTS messages (
    id                INT UNSIGNED   NOT NULL AUTO_INCREMENT,
    sender_id         INT UNSIGNED   NOT NULL,
    content_encrypted MEDIUMTEXT     NOT NULL,  -- base64 AES-256-GCM ciphertext
    iv                VARCHAR(64)    NOT NULL,   -- base64 96-bit GCM IV
    created_at        TIMESTAMP      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_sender   (sender_id),
    KEY idx_created  (created_at),
    CONSTRAINT fk_msg_sender FOREIGN KEY (sender_id)
        REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ─── Message Keys ─────────────────────────────────────────────────────────────
-- For each message, one row per recipient.
-- encrypted_key = the AES session key wrapped with that recipient's RSA public key.
-- Only the holder of the matching RSA private key can unwrap it.

CREATE TABLE IF NOT EXISTS message_keys (
    id            INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    message_id    INT UNSIGNED  NOT NULL,
    recipient_id  INT UNSIGNED  NOT NULL,
    encrypted_key MEDIUMTEXT    NOT NULL,  -- base64 RSA-OAEP-encrypted AES key
    PRIMARY KEY (id),
    UNIQUE KEY uq_msg_rcpt (message_id, recipient_id),
    KEY idx_recipient (recipient_id),
    CONSTRAINT fk_key_message   FOREIGN KEY (message_id)
        REFERENCES messages (id) ON DELETE CASCADE,
    CONSTRAINT fk_key_recipient FOREIGN KEY (recipient_id)
        REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
