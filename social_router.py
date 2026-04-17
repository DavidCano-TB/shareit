#!/usr/bin/env python3
# =============================================================================
# social_router.py — API REST de la red social
# Montar en main.py con:  app.include_router(social_router)
# =============================================================================

import os, json, uuid, logging, shutil
from pathlib import Path
from typing import Optional, List
from datetime import datetime

from fastapi import (
    APIRouter, Depends, HTTPException, UploadFile, File,
    WebSocket, WebSocketDisconnect, Query
)
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

from social_db import (
    db_social, social_db_init,
    post_to_dict, comment_to_dict, notification_to_dict
)
from webrtc_signaling import (
    handle_webrtc_room, get_active_rooms, get_room_info, active_rooms
)

logger = logging.getLogger("dvdcoin.social")
router = APIRouter(prefix="/api/social", tags=["Social"])

BASE_DIR  = Path(__file__).parent
DATA_DIR  = Path(os.getenv("DVDCOIN_DATA_DIR", str(BASE_DIR / "data")))
MEDIA_DIR = BASE_DIR / "static" / "social"
MEDIA_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_IMG = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif"}
ALLOWED_VID = {".mp4", ".webm", ".mov", ".ogg"}
ALLOWED_AUD = {".mp3", ".wav", ".ogg", ".m4a", ".aac"}
MAX_FILE_MB  = 50


# ── Auth helpers (se conectan al sistema JWT de main.py) ──────────────────────
security = HTTPBearer(auto_error=False)

def _get_user_from_token(token: str) -> Optional[str]:
    """Delega en el JWT de main.py importando decode_token."""
    try:
        from main import decode_token
        return decode_token(token)
    except Exception:
        return None

def get_social_user(creds: HTTPAuthorizationCredentials = Depends(security)) -> str:
    if not creds:
        raise HTTPException(401, "Token requerido")
    user = _get_user_from_token(creds.credentials)
    if not user:
        raise HTTPException(401, "Token inválido o expirado")
    return user

def get_social_user_ws(token: str) -> Optional[str]:
    """Para WebSockets donde el token viene como query param."""
    return _get_user_from_token(token)


# ── Modelos Pydantic ──────────────────────────────────────────────────────────
class PostCreate(BaseModel):
    content:   str
    is_public: bool = True

class CommentCreate(BaseModel):
    content: str

class ProfileUpdate(BaseModel):
    display_name: Optional[str] = None
    bio:          Optional[str] = None
    website:      Optional[str] = None
    location:     Optional[str] = None

class RoomCreate(BaseModel):
    title:       str = "Stream en directo"
    description: str = ""
    max_viewers: int = 50


# ─── INIT ─────────────────────────────────────────────────────────────────────
def init_social():
    social_db_init()
    logger.info("Social DB initialized")


# ─── PERFIL ───────────────────────────────────────────────────────────────────
@router.get("/profile/{username}")
async def get_profile(username: str, me: str = Depends(get_social_user)):
    conn = db_social()
    profile = conn.execute(
        "SELECT * FROM profiles WHERE username=?", (username,)
    ).fetchone()
    
    followers = conn.execute(
        "SELECT COUNT(*) FROM follows WHERE following=?", (username,)
    ).fetchone()[0]
    following = conn.execute(
        "SELECT COUNT(*) FROM follows WHERE follower=?", (username,)
    ).fetchone()[0]
    posts_count = conn.execute(
        "SELECT COUNT(*) FROM posts WHERE author=? AND deleted=0", (username,)
    ).fetchone()[0]
    is_following = conn.execute(
        "SELECT 1 FROM follows WHERE follower=? AND following=?", (me, username)
    ).fetchone() is not None
    conn.close()

    return {
        "username":     username,
        "display_name": profile["display_name"] if profile else username,
        "bio":          profile["bio"] if profile else "",
        "avatar_url":   profile["avatar_url"] if profile else None,
        "website":      profile["website"] if profile else "",
        "location":     profile["location"] if profile else "",
        "followers":    followers,
        "following":    following,
        "posts_count":  posts_count,
        "is_following": is_following,
        "is_me":        username == me,
    }


@router.put("/profile")
async def update_profile(body: ProfileUpdate, me: str = Depends(get_social_user)):
    conn = db_social()
    conn.execute("""
        INSERT INTO profiles (username, display_name, bio, website, location, updated_at)
        VALUES (?, ?, ?, ?, ?, datetime('now'))
        ON CONFLICT(username) DO UPDATE SET
            display_name = COALESCE(excluded.display_name, display_name),
            bio          = COALESCE(excluded.bio, bio),
            website      = COALESCE(excluded.website, website),
            location     = COALESCE(excluded.location, location),
            updated_at   = datetime('now')
    """, (me, body.display_name, body.bio, body.website, body.location))
    conn.commit()
    conn.close()
    return {"ok": True}


@router.post("/profile/avatar")
async def upload_avatar(file: UploadFile = File(...), me: str = Depends(get_social_user)):
    suffix = Path(file.filename).suffix.lower()
    if suffix not in ALLOWED_IMG:
        raise HTTPException(400, "Formato de imagen no soportado")
    filename = f"avatar_{me}{suffix}"
    dest = MEDIA_DIR / filename
    with dest.open("wb") as f:
        shutil.copyfileobj(file.file, f)
    url = f"/static/social/{filename}"
    conn = db_social()
    conn.execute("""
        INSERT INTO profiles (username, avatar_url, updated_at)
        VALUES (?, ?, datetime('now'))
        ON CONFLICT(username) DO UPDATE SET avatar_url=excluded.avatar_url, updated_at=datetime('now')
    """, (me, url))
    conn.commit()
    conn.close()
    return {"avatar_url": url}


# ─── POSTS ────────────────────────────────────────────────────────────────────
@router.get("/feed")
async def get_feed(
    me:     str = Depends(get_social_user),
    limit:  int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    """Feed personalizado: posts propios + de gente que sigues."""
    conn = db_social()
    rows = conn.execute("""
        SELECT p.*,
               (SELECT COUNT(*) FROM likes WHERE post_id=p.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE post_id=p.id AND deleted=0) AS comment_count,
               (SELECT 1 FROM likes WHERE post_id=p.id AND username=?) AS i_liked,
               (SELECT emoji FROM reactions WHERE post_id=p.id AND username=?) AS my_reaction
        FROM posts p
        WHERE p.deleted=0
          AND (p.is_public=1
               OR p.author=?
               OR p.author IN (SELECT following FROM follows WHERE follower=?))
        ORDER BY p.created_at DESC
        LIMIT ? OFFSET ?
    """, (me, me, me, me, limit, offset)).fetchall()
    conn.close()

    return {
        "posts": [
            {**post_to_dict(r), "like_count": r["like_count"],
             "comment_count": r["comment_count"],
             "i_liked": bool(r["i_liked"]),
             "my_reaction": r["my_reaction"]}
            for r in rows
        ],
        "offset": offset,
        "limit":  limit,
    }


@router.get("/posts/user/{username}")
async def get_user_posts(
    username: str,
    me:       str = Depends(get_social_user),
    limit:    int = Query(20, ge=1, le=100),
    offset:   int = Query(0, ge=0),
):
    conn = db_social()
    rows = conn.execute("""
        SELECT p.*,
               (SELECT COUNT(*) FROM likes WHERE post_id=p.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE post_id=p.id AND deleted=0) AS comment_count,
               (SELECT 1 FROM likes WHERE post_id=p.id AND username=?) AS i_liked
        FROM posts p
        WHERE p.author=? AND p.deleted=0
          AND (p.is_public=1 OR p.author=?)
        ORDER BY p.created_at DESC
        LIMIT ? OFFSET ?
    """, (me, username, me, limit, offset)).fetchall()
    conn.close()
    return {"posts": [
        {**post_to_dict(r), "like_count": r["like_count"],
         "comment_count": r["comment_count"], "i_liked": bool(r["i_liked"])}
        for r in rows
    ]}


@router.post("/posts")
async def create_post(body: PostCreate, me: str = Depends(get_social_user)):
    if not body.content.strip():
        raise HTTPException(400, "El post no puede estar vacío")
    if len(body.content) > 2000:
        raise HTTPException(400, "Post demasiado largo (máx 2000 caracteres)")
    conn = db_social()
    cursor = conn.execute("""
        INSERT INTO posts (author, content, is_public) VALUES (?,?,?)
    """, (me, body.content.strip(), int(body.is_public)))
    post_id = cursor.lastrowid
    conn.commit()
    row = conn.execute(
        "SELECT * FROM posts WHERE id=?", (post_id,)
    ).fetchone()
    conn.close()
    return {**post_to_dict(row), "like_count": 0, "comment_count": 0, "i_liked": False}


@router.post("/posts/media")
async def create_post_with_media(
    content:   str = "",
    is_public: bool = True,
    file: UploadFile = File(...),
    me: str = Depends(get_social_user),
):
    suffix = Path(file.filename).suffix.lower()
    if suffix in ALLOWED_IMG:
        media_type = "image"
    elif suffix in ALLOWED_VID:
        media_type = "video"
    elif suffix in ALLOWED_AUD:
        media_type = "audio"
    else:
        raise HTTPException(400, f"Formato no soportado: {suffix}")

    filename = f"post_{uuid.uuid4().hex}{suffix}"
    dest = MEDIA_DIR / filename
    size = 0
    with dest.open("wb") as f:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_FILE_MB * 1024 * 1024:
                dest.unlink(missing_ok=True)
                raise HTTPException(413, f"Archivo demasiado grande (máx {MAX_FILE_MB} MB)")
            f.write(chunk)

    media_url = f"/static/social/{filename}"
    conn = db_social()
    cursor = conn.execute("""
        INSERT INTO posts (author, content, media_url, media_type, is_public)
        VALUES (?,?,?,?,?)
    """, (me, content.strip(), media_url, media_type, int(is_public)))
    post_id = cursor.lastrowid
    conn.commit()
    row = conn.execute("SELECT * FROM posts WHERE id=?", (post_id,)).fetchone()
    conn.close()
    return {**post_to_dict(row), "like_count": 0, "comment_count": 0}


@router.delete("/posts/{post_id}")
async def delete_post(post_id: int, me: str = Depends(get_social_user)):
    conn = db_social()
    row = conn.execute("SELECT author FROM posts WHERE id=?", (post_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Post no encontrado")
    if row["author"] != me:
        raise HTTPException(403, "No puedes borrar posts ajenos")
    conn.execute("UPDATE posts SET deleted=1 WHERE id=?", (post_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


# ─── LIKES ────────────────────────────────────────────────────────────────────
@router.post("/posts/{post_id}/like")
async def toggle_like(post_id: int, me: str = Depends(get_social_user)):
    conn = db_social()
    existing = conn.execute(
        "SELECT 1 FROM likes WHERE post_id=? AND username=?", (post_id, me)
    ).fetchone()
    if existing:
        conn.execute("DELETE FROM likes WHERE post_id=? AND username=?", (post_id, me))
        liked = False
    else:
        conn.execute("INSERT INTO likes (post_id, username) VALUES (?,?)", (post_id, me))
        liked = True
        # Notificar al autor
        author = conn.execute("SELECT author FROM posts WHERE id=?", (post_id,)).fetchone()
        if author and author[0] != me:
            conn.execute("""
                INSERT INTO notifications (username, type, from_user, ref_id, message)
                VALUES (?,?,?,?,?)
            """, (author[0], "like", me, post_id, f"{me} le dio ❤️ a tu post"))
    
    count = conn.execute(
        "SELECT COUNT(*) FROM likes WHERE post_id=?", (post_id,)
    ).fetchone()[0]
    conn.commit()
    conn.close()
    return {"liked": liked, "count": count}


@router.post("/posts/{post_id}/react")
async def react(post_id: int, emoji: str = "👍", me: str = Depends(get_social_user)):
    allowed = {"❤️","👍","😂","😮","😢","🔥","👏","🎉"}
    if emoji not in allowed:
        raise HTTPException(400, "Emoji no válido")
    conn = db_social()
    conn.execute("""
        INSERT INTO reactions (post_id, username, emoji)
        VALUES (?,?,?)
        ON CONFLICT(post_id, username) DO UPDATE SET emoji=excluded.emoji
    """, (post_id, me, emoji))
    conn.commit()
    conn.close()
    return {"ok": True, "emoji": emoji}


# ─── COMENTARIOS ──────────────────────────────────────────────────────────────
@router.get("/posts/{post_id}/comments")
async def get_comments(
    post_id: int,
    me:      str = Depends(get_social_user),
    limit:   int = Query(50, ge=1, le=200),
):
    conn = db_social()
    rows = conn.execute("""
        SELECT * FROM comments WHERE post_id=? AND deleted=0
        ORDER BY created_at ASC LIMIT ?
    """, (post_id, limit)).fetchall()
    conn.close()
    return {"comments": [comment_to_dict(r) for r in rows]}


@router.post("/posts/{post_id}/comments")
async def add_comment(
    post_id: int,
    body: CommentCreate,
    me: str = Depends(get_social_user),
):
    if not body.content.strip():
        raise HTTPException(400, "Comentario vacío")
    conn = db_social()
    cursor = conn.execute("""
        INSERT INTO comments (post_id, author, content) VALUES (?,?,?)
    """, (post_id, me, body.content.strip()[:1000]))
    cid = cursor.lastrowid
    # Notificar al autor del post
    author = conn.execute("SELECT author FROM posts WHERE id=?", (post_id,)).fetchone()
    if author and author[0] != me:
        conn.execute("""
            INSERT INTO notifications (username, type, from_user, ref_id, message)
            VALUES (?,?,?,?,?)
        """, (author[0], "comment", me, post_id, f"{me} comentó tu post"))
    conn.commit()
    row = conn.execute("SELECT * FROM comments WHERE id=?", (cid,)).fetchone()
    conn.close()
    return comment_to_dict(row)


@router.delete("/comments/{comment_id}")
async def delete_comment(comment_id: int, me: str = Depends(get_social_user)):
    conn = db_social()
    row = conn.execute("SELECT author FROM comments WHERE id=?", (comment_id,)).fetchone()
    if not row or row["author"] != me:
        raise HTTPException(403, "No puedes borrar este comentario")
    conn.execute("UPDATE comments SET deleted=1 WHERE id=?", (comment_id,))
    conn.commit()
    conn.close()
    return {"ok": True}


# ─── SEGUIR / DEJAR DE SEGUIR ─────────────────────────────────────────────────
@router.post("/follow/{username}")
async def toggle_follow(username: str, me: str = Depends(get_social_user)):
    if username == me:
        raise HTTPException(400, "No puedes seguirte a ti mismo")
    conn = db_social()
    existing = conn.execute(
        "SELECT 1 FROM follows WHERE follower=? AND following=?", (me, username)
    ).fetchone()
    if existing:
        conn.execute("DELETE FROM follows WHERE follower=? AND following=?", (me, username))
        following = False
    else:
        conn.execute("INSERT INTO follows (follower, following) VALUES (?,?)", (me, username))
        following = True
        conn.execute("""
            INSERT INTO notifications (username, type, from_user, message)
            VALUES (?,?,?,?)
        """, (username, "follow", me, f"{me} te sigue ahora"))
    conn.commit()
    conn.close()
    return {"following": following}


@router.get("/followers/{username}")
async def get_followers(username: str, me: str = Depends(get_social_user)):
    conn = db_social()
    rows = conn.execute("""
        SELECT follower, created_at FROM follows WHERE following=?
        ORDER BY created_at DESC LIMIT 100
    """, (username,)).fetchall()
    conn.close()
    return {"followers": [{"username": r[0], "since": r[1]} for r in rows]}


@router.get("/following/{username}")
async def get_following(username: str, me: str = Depends(get_social_user)):
    conn = db_social()
    rows = conn.execute("""
        SELECT following, created_at FROM follows WHERE follower=?
        ORDER BY created_at DESC LIMIT 100
    """, (username,)).fetchall()
    conn.close()
    return {"following": [{"username": r[0], "since": r[1]} for r in rows]}


# ─── NOTIFICACIONES ───────────────────────────────────────────────────────────
@router.get("/notifications")
async def get_notifications(
    me:     str = Depends(get_social_user),
    limit:  int = Query(30, ge=1, le=100),
    unread: bool = False,
):
    conn = db_social()
    q = "SELECT * FROM notifications WHERE username=?"
    params = [me]
    if unread:
        q += " AND read=0"
    q += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    rows = conn.execute(q, params).fetchall()
    unread_count = conn.execute(
        "SELECT COUNT(*) FROM notifications WHERE username=? AND read=0", (me,)
    ).fetchone()[0]
    conn.close()
    return {
        "notifications": [notification_to_dict(r) for r in rows],
        "unread_count": unread_count,
    }


@router.post("/notifications/read")
async def mark_notifications_read(me: str = Depends(get_social_user)):
    conn = db_social()
    conn.execute(
        "UPDATE notifications SET read=1 WHERE username=? AND read=0", (me,)
    )
    conn.commit()
    conn.close()
    return {"ok": True}


# ─── SALAS EN DIRECTO ─────────────────────────────────────────────────────────
@router.get("/rooms")
async def list_rooms(me: str = Depends(get_social_user)):
    """Lista de salas activas con participantes."""
    return {"rooms": get_active_rooms()}


@router.get("/rooms/{room_key}")
async def room_info(room_key: str, me: str = Depends(get_social_user)):
    info = get_room_info(room_key)
    if not info:
        raise HTTPException(404, "Sala no encontrada o inactiva")
    return info


@router.post("/rooms")
async def create_room(body: RoomCreate, me: str = Depends(get_social_user)):
    """Crea una nueva sala (genera un room_key único)."""
    room_key = uuid.uuid4().hex[:12]
    return {
        "room_key": room_key,
        "host":     me,
        "title":    body.title,
        "ws_url":   f"/ws/social/room/{room_key}",
    }


# ─── BÚSQUEDA ─────────────────────────────────────────────────────────────────
@router.get("/search")
async def search(
    q:  str = Query(..., min_length=1, max_length=100),
    me: str = Depends(get_social_user),
):
    term = f"%{q.strip()}%"
    conn = db_social()
    
    # Buscar posts
    posts = conn.execute("""
        SELECT p.*,
               (SELECT COUNT(*) FROM likes WHERE post_id=p.id) AS like_count,
               (SELECT COUNT(*) FROM comments WHERE post_id=p.id AND deleted=0) AS comment_count
        FROM posts p
        WHERE p.deleted=0 AND p.is_public=1 AND p.content LIKE ?
        ORDER BY p.created_at DESC LIMIT 20
    """, (term,)).fetchall()
    
    # Buscar usuarios por perfil
    users = conn.execute("""
        SELECT username, display_name, bio, avatar_url FROM profiles
        WHERE username LIKE ? OR display_name LIKE ?
        LIMIT 10
    """, (term, term)).fetchall()
    
    conn.close()
    return {
        "posts": [
            {**post_to_dict(r), "like_count": r["like_count"], "comment_count": r["comment_count"]}
            for r in posts
        ],
        "users": [
            {"username": u[0], "display_name": u[1], "bio": u[2], "avatar_url": u[3]}
            for u in users
        ],
    }


# ─── STATS (admin) ────────────────────────────────────────────────────────────
@router.get("/stats")
async def social_stats(me: str = Depends(get_social_user)):
    conn = db_social()
    stats = {
        "total_posts":     conn.execute("SELECT COUNT(*) FROM posts WHERE deleted=0").fetchone()[0],
        "total_likes":     conn.execute("SELECT COUNT(*) FROM likes").fetchone()[0],
        "total_comments":  conn.execute("SELECT COUNT(*) FROM comments WHERE deleted=0").fetchone()[0],
        "total_follows":   conn.execute("SELECT COUNT(*) FROM follows").fetchone()[0],
        "active_rooms":    len(active_rooms),
        "total_profiles":  conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0],
    }
    conn.close()
    return stats


# ─── WEBSOCKET — sala de vídeo/audio ──────────────────────────────────────────
# NOTA: Este WebSocket se registra directamente en main.py con:
#
#   @app.websocket("/ws/social/room/{room_key}")
#   async def social_room_ws(websocket: WebSocket, room_key: str, token: str = ""):
#       username = get_social_user_ws(token)
#       if not username:
#           await websocket.close(code=1008)
#           return
#       await handle_webrtc_room(websocket, room_key, username)
#
# Ver sección "INTEGRAR EN MAIN.PY" del README.

def get_social_router():
    """Retorna el router y la función de init."""
    return router, init_social
