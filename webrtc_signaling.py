#!/usr/bin/env python3
# =============================================================================
# webrtc_signaling.py — Servidor de señalización WebRTC
#
# Arquitectura: Mesh P2P para grupos pequeños (≤6 personas)
#               SFU simulado via servidor para grupos grandes
#
# Flujo WebRTC:
#   1. Peer A se conecta → envía "join" al room
#   2. Servidor notifica a todos → cada peer existente envía "offer" a A
#   3. A responde con "answer"
#   4. Intercambio de ICE candidates
#   5. Canal P2P establecido (vídeo + audio)
# =============================================================================

import json, asyncio, logging, secrets, time
from typing import Dict, Set, Optional
from datetime import datetime

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

from social_db import db_social, social_db_init

logger = logging.getLogger("dvdcoin.webrtc")
router = APIRouter(prefix="/api/social", tags=["WebRTC"])

# ── Estado en memoria (salas activas) ─────────────────────────────────────────
class RoomState:
    def __init__(self, room_key: str, host: str, title: str):
        self.room_key  = room_key
        self.host      = host
        self.title     = title
        self.peers: Dict[str, WebSocket] = {}   # username → WebSocket
        self.speakers: Set[str] = {host}        # quiénes pueden emitir vídeo
        self.viewers:  Set[str] = set()
        self.created_at = time.time()

    def is_speaker(self, username: str) -> bool:
        return username in self.speakers

    def count(self) -> int:
        return len(self.peers)

    def peer_list(self) -> list:
        return [
            {
                "username": u,
                "role": "speaker" if u in self.speakers else "viewer",
                "is_host": u == self.host,
            }
            for u in self.peers
        ]


# Salas activas: room_key → RoomState
active_rooms: Dict[str, RoomState] = {}


# ── Helpers ───────────────────────────────────────────────────────────────────
async def broadcast_room(room: RoomState, msg: dict, exclude: Optional[str] = None):
    """Envía un mensaje a todos los peers de la sala."""
    disconnected = []
    for username, ws in room.peers.items():
        if username == exclude:
            continue
        try:
            await ws.send_json(msg)
        except Exception:
            disconnected.append(username)
    for u in disconnected:
        room.peers.pop(u, None)
        room.speakers.discard(u)
        room.viewers.discard(u)


async def send_to_peer(room: RoomState, to: str, msg: dict) -> bool:
    """Envía un mensaje a un peer específico."""
    ws = room.peers.get(to)
    if ws:
        try:
            await ws.send_json(msg)
            return True
        except Exception:
            room.peers.pop(to, None)
    return False


# ── WebSocket principal de sala ────────────────────────────────────────────────
async def handle_webrtc_room(websocket: WebSocket, room_key: str, username: str):
    """
    Gestiona la conexión WebRTC de un usuario a una sala.
    
    Mensajes que acepta del cliente:
        {"type": "join",          "title": "Mi stream"}
        {"type": "offer",         "to": "usuario",  "sdp": "..."}
        {"type": "answer",        "to": "usuario",  "sdp": "..."}
        {"type": "ice-candidate", "to": "usuario",  "candidate": {...}}
        {"type": "leave"}
        {"type": "chat",          "text": "Hola!"}
        {"type": "promote",       "target": "usuario"}   (solo host)
        {"type": "kick",          "target": "usuario"}   (solo host)
        {"type": "mute",          "target": "usuario"}   (solo host)
    """
    await websocket.accept()

    room = active_rooms.get(room_key)
    is_host = (room is None) or (room.host == username)

    if room is None:
        # Primera persona → crea la sala
        room = RoomState(room_key, username, f"Stream de {username}")
        active_rooms[room_key] = room
        _persist_room_start(room_key, username, room.title)
        logger.info(f"Room created: {room_key} by {username}")

    room.peers[username] = websocket
    if is_host or username in room.speakers:
        room.speakers.add(username)
    else:
        room.viewers.add(username)

    _persist_join(room_key, username, "host" if is_host else "viewer")

    # Notificar a todos que llegó alguien
    await broadcast_room(room, {
        "type":     "peer-joined",
        "username": username,
        "role":     "speaker" if is_host else "viewer",
        "peers":    room.peer_list(),
    }, exclude=username)

    # Decir al nuevo quiénes ya están
    await websocket.send_json({
        "type":     "room-state",
        "room_key": room_key,
        "host":     room.host,
        "title":    room.title,
        "peers":    room.peer_list(),
        "you":      username,
        "is_host":  is_host,
        "is_speaker": room.is_speaker(username),
    })

    # Decirle a cada peer existente que inicie offer con el nuevo
    for peer_name, peer_ws in list(room.peers.items()):
        if peer_name != username and peer_name in room.speakers:
            try:
                await peer_ws.send_json({
                    "type":   "please-offer",
                    "to":     username,
                    "from":   peer_name,
                })
            except Exception:
                pass

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue

            mtype = msg.get("type", "")

            # ── Señalización WebRTC (forward directo) ──────────────────────────
            if mtype in ("offer", "answer", "ice-candidate"):
                to = msg.get("to")
                if to and to in room.peers:
                    await send_to_peer(room, to, {**msg, "from": username})

            # ── Chat de texto en la sala ───────────────────────────────────────
            elif mtype == "chat":
                text = str(msg.get("text", ""))[:500]
                if text.strip():
                    await broadcast_room(room, {
                        "type":      "chat",
                        "from":      username,
                        "text":      text,
                        "timestamp": datetime.utcnow().isoformat(),
                    })

            # ── Controles de host ──────────────────────────────────────────────
            elif mtype == "promote" and username == room.host:
                target = msg.get("target", "")
                if target in room.peers:
                    room.speakers.add(target)
                    room.viewers.discard(target)
                    await broadcast_room(room, {
                        "type":     "role-changed",
                        "username": target,
                        "role":     "speaker",
                    })

            elif mtype == "demote" and username == room.host:
                target = msg.get("target", "")
                if target in room.peers and target != room.host:
                    room.speakers.discard(target)
                    room.viewers.add(target)
                    await broadcast_room(room, {
                        "type":     "role-changed",
                        "username": target,
                        "role":     "viewer",
                    })

            elif mtype == "kick" and username == room.host:
                target = msg.get("target", "")
                if target in room.peers and target != room.host:
                    await send_to_peer(room, target, {"type": "kicked"})
                    ws_target = room.peers.pop(target, None)
                    room.speakers.discard(target)
                    room.viewers.discard(target)
                    if ws_target:
                        await ws_target.close()
                    await broadcast_room(room, {
                        "type":     "peer-left",
                        "username": target,
                        "peers":    room.peer_list(),
                    })

            elif mtype == "set-title" and username == room.host:
                new_title = str(msg.get("title", ""))[:100]
                if new_title:
                    room.title = new_title
                    await broadcast_room(room, {
                        "type":  "title-changed",
                        "title": new_title,
                    })

            elif mtype == "leave":
                break

    except WebSocketDisconnect:
        pass
    finally:
        # Limpieza al desconectarse
        room.peers.pop(username, None)
        room.speakers.discard(username)
        room.viewers.discard(username)
        _persist_leave(room_key, username)

        if room.count() == 0:
            # Sala vacía → cerrarla
            active_rooms.pop(room_key, None)
            _persist_room_end(room_key)
            logger.info(f"Room closed: {room_key}")
        else:
            # Si el host se fue → transferir al siguiente
            if username == room.host and room.peers:
                new_host = next(iter(room.peers))
                room.host = new_host
                room.speakers.add(new_host)
                await broadcast_room(room, {
                    "type":     "host-changed",
                    "new_host": new_host,
                    "peers":    room.peer_list(),
                })
            else:
                await broadcast_room(room, {
                    "type":     "peer-left",
                    "username": username,
                    "peers":    room.peer_list(),
                })


# ── Persistencia ──────────────────────────────────────────────────────────────
def _persist_room_start(room_key: str, host: str, title: str):
    try:
        conn = db_social()
        conn.execute("""
            INSERT OR REPLACE INTO live_rooms (room_key, host, title, is_active)
            VALUES (?, ?, ?, 1)
        """, (room_key, host, title))
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning(f"persist_room_start: {e}")


def _persist_room_end(room_key: str):
    try:
        conn = db_social()
        conn.execute("""
            UPDATE live_rooms SET is_active=0, ended_at=datetime('now')
            WHERE room_key=?
        """, (room_key,))
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning(f"persist_room_end: {e}")


def _persist_join(room_key: str, username: str, role: str):
    try:
        conn = db_social()
        conn.execute("""
            INSERT OR REPLACE INTO room_participants (room_key, username, role)
            VALUES (?, ?, ?)
        """, (room_key, username, role))
        conn.commit()
        conn.close()
    except Exception:
        pass


def _persist_leave(room_key: str, username: str):
    try:
        conn = db_social()
        conn.execute("""
            UPDATE room_participants SET left_at=datetime('now')
            WHERE room_key=? AND username=? AND left_at IS NULL
        """, (room_key, username))
        conn.commit()
        conn.close()
    except Exception:
        pass


# ── REST API para salas ────────────────────────────────────────────────────────
def get_active_rooms() -> list:
    """Retorna lista de salas activas con conteo de participantes."""
    rooms = []
    for key, room in active_rooms.items():
        rooms.append({
            "room_key":    key,
            "host":        room.host,
            "title":       room.title,
            "viewers":     room.count(),
            "speakers":    len(room.speakers),
            "started_at":  datetime.utcfromtimestamp(room.created_at).isoformat(),
        })
    return sorted(rooms, key=lambda r: r["viewers"], reverse=True)


def get_room_info(room_key: str) -> Optional[dict]:
    room = active_rooms.get(room_key)
    if not room:
        return None
    return {
        "room_key": room_key,
        "host":     room.host,
        "title":    room.title,
        "peers":    room.peer_list(),
        "count":    room.count(),
    }
