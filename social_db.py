#!/usr/bin/env python3
# =============================================================================
# social_db.py — Base de datos para la red social
# Tablas: posts, likes, comments, follows, live_rooms, reactions, notifications
# =============================================================================

import sqlite3, os
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).parent
DATA_DIR = Path(os.getenv("DVDCOIN_DATA_DIR", str(BASE_DIR / "data")))
DB_SOCIAL = str(DATA_DIR / "social.db")


def db_social() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_SOCIAL, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def social_db_init():
    """Crea todas las tablas de la red social si no existen."""
    conn = db_social()
    c = conn.cursor()

    # ── Posts ──────────────────────────────────────────────────────────────────
    c.executescript("""
    CREATE TABLE IF NOT EXISTS posts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        author      TEXT    NOT NULL,
        content     TEXT    NOT NULL DEFAULT '',
        media_url   TEXT    DEFAULT NULL,
        media_type  TEXT    DEFAULT NULL,          -- 'image','video','audio'
        is_public   INTEGER NOT NULL DEFAULT 1,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        deleted     INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_posts_author    ON posts(author);
    CREATE INDEX IF NOT EXISTS idx_posts_created   ON posts(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_posts_public    ON posts(is_public, deleted);

    -- ── Likes ──────────────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS likes (
        post_id     INTEGER NOT NULL,
        username    TEXT    NOT NULL,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (post_id, username),
        FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
    );

    -- ── Comentarios ───────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS comments (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id     INTEGER NOT NULL,
        author      TEXT    NOT NULL,
        content     TEXT    NOT NULL,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        deleted     INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id);

    -- ── Seguir usuarios ───────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS follows (
        follower    TEXT NOT NULL,
        following   TEXT NOT NULL,
        created_at  TEXT NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (follower, following)
    );

    CREATE INDEX IF NOT EXISTS idx_follows_follower  ON follows(follower);
    CREATE INDEX IF NOT EXISTS idx_follows_following ON follows(following);

    -- ── Reacciones emoji ──────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS reactions (
        post_id     INTEGER NOT NULL,
        username    TEXT    NOT NULL,
        emoji       TEXT    NOT NULL DEFAULT '👍',
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        PRIMARY KEY (post_id, username),
        FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE
    );

    -- ── Salas de vídeo en directo ─────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS live_rooms (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        room_key    TEXT    NOT NULL UNIQUE,
        host        TEXT    NOT NULL,
        title       TEXT    NOT NULL DEFAULT 'Stream en directo',
        description TEXT    DEFAULT '',
        is_active   INTEGER NOT NULL DEFAULT 1,
        max_viewers INTEGER NOT NULL DEFAULT 50,
        started_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        ended_at    TEXT    DEFAULT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_rooms_active ON live_rooms(is_active);
    CREATE INDEX IF NOT EXISTS idx_rooms_host   ON live_rooms(host);

    -- ── Participantes en salas ─────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS room_participants (
        room_key    TEXT    NOT NULL,
        username    TEXT    NOT NULL,
        role        TEXT    NOT NULL DEFAULT 'viewer',  -- 'host','speaker','viewer'
        joined_at   TEXT    NOT NULL DEFAULT (datetime('now')),
        left_at     TEXT    DEFAULT NULL,
        PRIMARY KEY (room_key, username)
    );

    -- ── Notificaciones ─────────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS notifications (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        username    TEXT    NOT NULL,
        type        TEXT    NOT NULL,   -- 'like','comment','follow','mention','live'
        from_user   TEXT    NOT NULL,
        ref_id      INTEGER DEFAULT NULL,
        message     TEXT    NOT NULL DEFAULT '',
        read        INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    );

    CREATE INDEX IF NOT EXISTS idx_notif_user  ON notifications(username, read);
    CREATE INDEX IF NOT EXISTS idx_notif_time  ON notifications(created_at DESC);

    -- ── Perfiles de usuario ────────────────────────────────────────────────────
    CREATE TABLE IF NOT EXISTS profiles (
        username    TEXT    PRIMARY KEY,
        display_name TEXT   DEFAULT NULL,
        bio         TEXT    DEFAULT '',
        avatar_url  TEXT    DEFAULT NULL,
        website     TEXT    DEFAULT '',
        location    TEXT    DEFAULT '',
        updated_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    );

    -- ── Señalización WebRTC (SDP / ICE) ───────────────────────────────────────
    CREATE TABLE IF NOT EXISTS webrtc_signals (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        room_key    TEXT    NOT NULL,
        from_user   TEXT    NOT NULL,
        to_user     TEXT    DEFAULT NULL,
        type        TEXT    NOT NULL,   -- 'offer','answer','ice-candidate','bye'
        payload     TEXT    NOT NULL,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        consumed    INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_signals_room   ON webrtc_signals(room_key, consumed);
    CREATE INDEX IF NOT EXISTS idx_signals_to     ON webrtc_signals(to_user, consumed);
    """)

    conn.commit()
    conn.close()
    return True


def post_to_dict(row) -> dict:
    if row is None:
        return None
    return {
        "id":         row["id"],
        "author":     row["author"],
        "content":    row["content"],
        "media_url":  row["media_url"],
        "media_type": row["media_type"],
        "is_public":  bool(row["is_public"]),
        "created_at": row["created_at"],
    }


def comment_to_dict(row) -> dict:
    if row is None:
        return None
    return {
        "id":         row["id"],
        "post_id":    row["post_id"],
        "author":     row["author"],
        "content":    row["content"],
        "created_at": row["created_at"],
    }


def notification_to_dict(row) -> dict:
    if row is None:
        return None
    return {
        "id":         row["id"],
        "type":       row["type"],
        "from_user":  row["from_user"],
        "ref_id":     row["ref_id"],
        "message":    row["message"],
        "read":       bool(row["read"]),
        "created_at": row["created_at"],
    }
