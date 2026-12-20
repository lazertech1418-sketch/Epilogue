"""EPILOGUE — Zero-dependency Python HTTP + SQLite full-stack server."""
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import sqlite3
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from seed_data import MEDIA_CATALOG

ROOT = Path(__file__).resolve().parent
PUBLIC_DIR = ROOT / "public"
DB_PATH = ROOT / "epilogue.db"
ENV_PATH = ROOT / ".env"


def load_env_file():
    if ENV_PATH.is_file():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env_file()
SESSION_SECRET = os.environ.get("SESSION_SECRET", "epilogue-dev-secret-change-in-prod")
TMDB_API_KEY = os.environ.get("TMDB_API_KEY", "")
PORT = int(os.environ.get("PORT", "5173"))

AVATAR_PRESETS = {
    "lime": {"bg": "#c8ff00", "fg": "#0b0b0f", "label": "Acid Lime"},
    "purple": {"bg": "#a855f7", "fg": "#ffffff", "label": "Electric Violet"},
    "orange": {"bg": "#ff6b35", "fg": "#0b0b0f", "label": "Sunset Frame"},
    "pink": {"bg": "#f43f5e", "fg": "#ffffff", "label": "Neon Rose"},
    "cyan": {"bg": "#22d3ee", "fg": "#0b0b0f", "label": "Cyber Cyan"},
    "gold": {"bg": "#facc15", "fg": "#0b0b0f", "label": "Oscar Gold"},
}


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000).hex()
    return hmac.compare_digest(check, digest)


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            avatar TEXT NOT NULL DEFAULT 'lime',
            bio TEXT DEFAULT '',
            favourite_movie_id TEXT,
            favourite_genres TEXT DEFAULT '[]',
            is_public INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS media (
            id TEXT PRIMARY KEY,
            tmdb_id INTEGER,
            media_type TEXT NOT NULL,
            title TEXT NOT NULL,
            year INTEGER NOT NULL,
            decade TEXT NOT NULL,
            genres TEXT NOT NULL,
            runtime INTEGER,
            seasons INTEGER,
            director TEXT,
            cast_members TEXT NOT NULL,
            synopsis TEXT NOT NULL,
            tmdb_rating REAL NOT NULL,
            poster_url TEXT,
            backdrop_url TEXT,
            accent TEXT DEFAULT '#c8ff00',
            moods TEXT NOT NULL,
            is_trending INTEGER DEFAULT 0,
            is_popular INTEGER DEFAULT 0,
            is_recent INTEGER DEFAULT 0,
            is_movie_of_day INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS diary_entries (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            media_id TEXT NOT NULL,
            watched_date TEXT NOT NULL,
            rating REAL,
            review TEXT DEFAULT '',
            is_favourite INTEGER DEFAULT 0,
            is_rewatch INTEGER DEFAULT 0,
            mood TEXT DEFAULT 'reflective',
            tags TEXT DEFAULT '[]',
            is_public INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (media_id) REFERENCES media(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS reviews (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            media_id TEXT NOT NULL,
            rating REAL NOT NULL,
            body TEXT NOT NULL,
            mood TEXT DEFAULT 'hyped',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (media_id) REFERENCES media(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS watchlists (
            user_id TEXT NOT NULL,
            media_id TEXT NOT NULL,
            added_at TEXT NOT NULL,
            PRIMARY KEY (user_id, media_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (media_id) REFERENCES media(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS followers (
            follower_id TEXT NOT NULL,
            following_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (follower_id, following_id),
            FOREIGN KEY (follower_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (following_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS likes (
            user_id TEXT NOT NULL,
            review_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, review_id),
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (review_id) REFERENCES reviews(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS comments (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            review_id TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (review_id) REFERENCES reviews(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS collections (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT DEFAULT '',
            media_ids TEXT DEFAULT '[]',
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        """
    )

    for m in MEDIA_CATALOG:
        cur.execute(
            """
            INSERT OR REPLACE INTO media
            (id, tmdb_id, media_type, title, year, decade, genres, runtime, seasons,
             director, cast_members, synopsis, tmdb_rating, poster_url, backdrop_url,
             accent, moods, is_trending, is_popular, is_recent, is_movie_of_day)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                m["id"], m["tmdb_id"], m["media_type"], m["title"], m["year"], m["decade"],
                json.dumps(m["genres"]), m["runtime"], m["seasons"], m["director"],
                json.dumps(m["cast_members"]), m["synopsis"], m["tmdb_rating"],
                m["poster_url"], m["backdrop_url"], m["accent"], json.dumps(m["moods"]),
                m["is_trending"], m["is_popular"], m["is_recent"], m["is_movie_of_day"],
            ),
        )

    # Seed demo & community users once
    existing = cur.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing == 0:
        now = datetime.utcnow().isoformat()
        seed_users = [
            ("u-demo", "darshan", "Darshan Rao", "demo@epilogue.app", "epilogue123", "lime",
             "Late-night sci-fi defender & soundtrack hoarder. Logging everything I feel.", "dune-part-two",
             ["Sci-Fi", "Drama", "Thriller"]),
            ("u-maya", "maya.cine", "Maya Lin", "maya@epilogue.app", "epilogue123", "purple",
             "A24 apologist, Celine Song stan, crying in row F.", "past-lives",
             ["Drama", "Romance", "Animation"]),
            ("u-leo", "leo.frames", "Leo Vance", "leo@epilogue.app", "epilogue123", "orange",
             "Cinematography nerd. 70mm or bust.", "interstellar",
             ["Sci-Fi", "Action", "History"]),
            ("u-zoe", "zoe.reels", "Zoe Rivera", "zoe@epilogue.app", "epilogue123", "pink",
             "Hot takes only. Challengers soundtrack on loop.", "challengers",
             ["Romance", "Comedy", "Drama"]),
        ]
        for uid, uname, fname, email, pw, av, bio, fav, genres in seed_users:
            cur.execute(
                """INSERT INTO users (id, username, full_name, email, password_hash, avatar, bio, favourite_movie_id, favourite_genres, is_public, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                (uid, uname, fname, email, hash_password(pw), av, bio, fav, json.dumps(genres), now),
            )

        # Follow relationships
        cur.execute("INSERT INTO followers VALUES ('u-demo', 'u-maya', ?)", (now,))
        cur.execute("INSERT INTO followers VALUES ('u-demo', 'u-leo', ?)", (now,))

        # Diary entries for demo user
        today = datetime.utcnow().date()
        demo_diary = [
            ("d-1", "u-demo", "dune-part-two", (today - timedelta(days=1)).isoformat(), 5.0,
             "The sound design shook my entire soul. Villeneuve really made the modern sci-fi benchmark.", 1, 0, "mind-blown", ["imax", "soundtrack"]),
            ("d-2", "u-demo", "past-lives", (today - timedelta(days=3)).isoformat(), 4.5,
             "Stared at the credits in complete silence for 10 minutes. In-Yun broke me.", 1, 0, "crying", ["comfort", "late-night"]),
            ("d-3", "u-demo", "challengers", (today - timedelta(days=6)).isoformat(), 4.5,
             "Trent Reznor & Atticus Ross turned a tennis match into a rave. Zero notes.", 0, 1, "hyped", ["soundtrack", "rewatch"]),
            ("d-4", "u-demo", "severance", (today - timedelta(days=9)).isoformat(), 5.0,
             "Peak television. Every hallway shot feels like a painting.", 1, 0, "tense", ["binge"]),
            ("d-5", "u-demo", "spider-verse-2", (today - timedelta(days=14)).isoformat(), 4.5,
             "Every single frame belongs in a museum. Hobie Brown stole the movie.", 0, 0, "hyped", ["animation"]),
            ("d-6", "u-demo", "interstellar", (today - timedelta(days=22)).isoformat(), 5.0,
             "Third rewatch and the docking scene still gives me chills.", 1, 1, "epic", ["rewatch", "imax"]),
            ("d-7", "u-demo", "parasite", (today - timedelta(days=35)).isoformat(), 5.0,
             "Tightest screenplay of the 2010s. Not a single wasted shot.", 1, 1, "tense", ["classic"]),
            ("d-8", "u-demo", "the-bear", (today - timedelta(days=48)).isoformat(), 4.0,
             "Anxiety disguised as a cooking show. I love every second.", 0, 0, "chaotic", ["binge"]),
        ]
        for row in demo_diary:
            cur.execute(
                """INSERT INTO diary_entries
                   (id, user_id, media_id, watched_date, rating, review, is_favourite, is_rewatch, mood, tags, is_public, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                (row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8], json.dumps(row[9]), now),
            )

        # Watchlist for demo user
        for mid in ["arcane", "the-substance", "aftersun", "poor-things", "blade-runner-2049"]:
            cur.execute("INSERT INTO watchlists VALUES ('u-demo', ?, ?)", (mid, now))

        # Community reviews
        seed_reviews = [
            ("r-1", "u-maya", "past-lives", 5.0,
             "Nothing hits harder than the quiet grief of the life you almost lived. The final walk to the Uber ruined me.", "crying"),
            ("r-2", "u-leo", "dune-part-two", 5.0,
             "Sandworm riding sequence alone justifies the existence of cinema. Greig Fraser deserves every award.", "mind-blown"),
            ("r-3", "u-zoe", "challengers", 4.5,
             "Sweaty, chaotic, hilarious, and effortlessly cool. I'm buying a tennis racket tomorrow.", "hyped"),
            ("r-4", "u-demo", "severance", 5.0,
             "The most original sci-fi premise on TV right now. Music dance experience lived rent-free in my head.", "tense"),
            ("r-5", "u-maya", "arcane", 5.0,
             "Hand-painted perfection. Every episode hits like a feature film.", "epic"),
        ]
        for rid, uid, mid, rating, body, mood in seed_reviews:
            cur.execute(
                "INSERT INTO reviews (id, user_id, media_id, rating, body, mood, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rid, uid, mid, rating, body, mood, now),
            )

        cur.execute("INSERT INTO likes VALUES ('u-demo', 'r-1', ?)", (now,))
        cur.execute("INSERT INTO likes VALUES ('u-demo', 'r-2', ?)", (now,))
        cur.execute("INSERT INTO likes VALUES ('u-maya', 'r-4', ?)", (now,))
        cur.execute(
            "INSERT INTO comments VALUES ('c-1', 'u-leo', 'r-1', 'That last two minutes destroyed me too.', ?)",
            (now,),
        )
        cur.execute(
            "INSERT INTO comments VALUES ('c-2', 'u-zoe', 'r-2', 'Saw it twice in IMAX and still not over it.', ?)",
            (now,),
        )

        # Custom collections / shelves
        cur.execute(
            "INSERT INTO collections VALUES ('col-1', 'u-demo', '2AM Existential Vibes', 'Movies that hit way harder after midnight.', ?, ?)",
            (json.dumps(["interstellar", "blade-runner-2049", "past-lives", "aftersun"]), now),
        )
        cur.execute(
            "INSERT INTO collections VALUES ('col-2', 'u-demo', 'Peak Soundtracks', 'Scores I literally play at the gym.', ?, ?)",
            (json.dumps(["dune-part-two", "challengers", "spider-verse-2", "la-la-land"]), now),
        )

    conn.commit()
    conn.close()


def row_to_media(r):
    if not r:
        return None
    d = dict(r)
    d["genres"] = json.loads(d["genres"])
    d["cast_members"] = json.loads(d["cast_members"])
    d["moods"] = json.loads(d["moods"])
    return d


def row_to_user(r):
    if not r:
        return None
    return {
        "id": r["id"],
        "username": r["username"],
        "full_name": r["full_name"],
        "email": r["email"],
        "avatar": r["avatar"],
        "avatar_style": AVATAR_PRESETS.get(r["avatar"], AVATAR_PRESETS["lime"]),
        "bio": r["bio"] or "",
        "favourite_movie_id": r["favourite_movie_id"],
        "favourite_genres": json.loads(r["favourite_genres"] or "[]"),
        "is_public": bool(r["is_public"]),
        "created_at": r["created_at"],
    }


def compute_streak(conn, user_id: str) -> int:
    rows = conn.execute(
        "SELECT DISTINCT watched_date FROM diary_entries WHERE user_id = ? ORDER BY watched_date DESC",
        (user_id,),
    ).fetchall()
    if not rows:
        return 0
    dates = [datetime.fromisoformat(r["watched_date"]).date() for r in rows]
    streak = 1
    for i in range(1, len(dates)):
        diff = (dates[i - 1] - dates[i]).days
        if diff <= 3:
            streak += 1
        else:
            break
    return streak


def _tmdb_get(endpoint: str):
    if not TMDB_API_KEY:
        return None
    sep = "&" if "?" in endpoint else "?"
    url = f"https://api.themoviedb.org/3{endpoint}{sep}api_key={urllib.parse.quote(TMDB_API_KEY)}"
    try:
        with urllib.request.urlopen(url, timeout=6) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _map_tmdb_item(item, mtype=None):
    mtype = mtype or item.get("media_type")
    if mtype not in ("movie", "tv"):
        return None
    title = item.get("title") or item.get("name") or "Untitled"
    date_str = item.get("release_date") or item.get("first_air_date") or "2024"
    year = int(date_str[:4]) if len(date_str) >= 4 and date_str[:4].isdigit() else 2024
    poster = f"https://image.tmdb.org/t/p/w500{item['poster_path']}" if item.get("poster_path") else None
    backdrop = f"https://image.tmdb.org/t/p/w1280{item['backdrop_path']}" if item.get("backdrop_path") else None
    return {
        "id": f"tmdb-{mtype}-{item['id']}",
        "tmdb_id": item["id"],
        "media_type": mtype,
        "title": title,
        "year": year,
        "decade": f"{(year // 10) * 10}s",
        "genres": [g["name"] for g in item.get("genres", [])][:3] or ["Drama"],
        "runtime": item.get("runtime") or (120 if mtype == "movie" else 45),
        "seasons": item.get("number_of_seasons") if mtype == "tv" else None,
        "director": "TMDB",
        "cast_members": [],
        "synopsis": item.get("overview") or "Fetched live from TMDB.",
        "tmdb_rating": round(float(item.get("vote_average") or 7.0), 1),
        "poster_url": poster,
        "backdrop_url": backdrop,
        "accent": "#c8ff00" if mtype == "movie" else "#a855f7",
        "moods": ["reflective"],
        "is_trending": 1,
        "is_popular": 1,
        "is_recent": 1 if year >= 2024 else 0,
        "is_movie_of_day": 0,
    }


def fetch_tmdb_search(query: str):
    data = _tmdb_get(f"/search/multi?query={urllib.parse.quote(query)}")
    if not data:
        return []
    results = []
    for item in data.get("results", [])[:20]:
        mapped = _map_tmdb_item(item)
        if mapped:
            results.append(mapped)
    return results


def fetch_tmdb_trending():
    data = _tmdb_get("/trending/all/week")
    if not data:
        return []
    results = []
    for item in data.get("results", [])[:20]:
        mapped = _map_tmdb_item(item)
        if mapped:
            results.append(mapped)
    return results


def fetch_tmdb_details_and_cache(conn, mid: str):
    if not mid.startswith("tmdb-") or not TMDB_API_KEY:
        return None
    parts = mid.split("-", 2)
    if len(parts) != 3:
        return None
    _, mtype, tid = parts
    data = _tmdb_get(f"/{mtype}/{tid}?append_to_response=credits")
    if not data:
        return None
    m = _map_tmdb_item(data, mtype=mtype)
    if not m:
        return None
    credits = data.get("credits", {})
    m["cast_members"] = [c["name"] for c in credits.get("cast", [])[:6]]
    crew = credits.get("crew", [])
    director = next((c["name"] for c in crew if c.get("job") == "Director"), None)
    if not director and mtype == "tv":
        creators = data.get("created_by", [])
        director = creators[0]["name"] if creators else "TMDB"
    m["director"] = director or "TMDB"
    conn.execute(
        """INSERT OR REPLACE INTO media
           (id, tmdb_id, media_type, title, year, decade, genres, runtime, seasons,
            director, cast_members, synopsis, tmdb_rating, poster_url, backdrop_url,
            accent, moods, is_trending, is_popular, is_recent, is_movie_of_day)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            m["id"], m["tmdb_id"], m["media_type"], m["title"], m["year"], m["decade"],
            json.dumps(m["genres"]), m["runtime"], m["seasons"], m["director"],
            json.dumps(m["cast_members"]), m["synopsis"], m["tmdb_rating"],
            m["poster_url"], m["backdrop_url"], m["accent"], json.dumps(m["moods"]),
            m["is_trending"], m["is_popular"], m["is_recent"], m["is_movie_of_day"],
        ),
    )
    conn.commit()
    return m


class EpilogueHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_json(self, payload, status=200, set_cookie=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def get_session_user(self, conn):
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return None
        c = cookies.SimpleCookie()
        try:
            c.load(cookie_header)
        except Exception:
            return None
        if "epilogue_session" not in c:
            return None
        token = c["epilogue_session"].value
        row = conn.execute(
            """SELECT u.* FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token = ? AND s.expires_at > ?""",
            (token, datetime.utcnow().isoformat()),
        ).fetchone()
        return row

    def create_session_cookie(self, conn, user_id: str, remember: bool = True) -> str:
        token = secrets.token_urlsafe(32)
        days = 30 if remember else 1
        expires = (datetime.utcnow() + timedelta(days=days)).isoformat()
        conn.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user_id, expires))
        conn.commit()
        max_age = days * 86400
        return f"epilogue_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path.startswith("/api/"):
            conn = get_db()
            try:
                self.handle_api_get(conn, path, qs)
            finally:
                conn.close()
            return

        # Static file serving with SPA fallback
        if path == "/":
            file_path = PUBLIC_DIR / "index.html"
        else:
            candidate = (PUBLIC_DIR / path.lstrip("/")).resolve()
            if str(candidate).startswith(str(PUBLIC_DIR.resolve())) and candidate.is_file():
                file_path = candidate
            else:
                file_path = PUBLIC_DIR / "index.html"

        mime, _ = mimetypes.guess_type(str(file_path))
        content = file_path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        conn = get_db()
        try:
            self.handle_api_post(conn, parsed.path)
        finally:
            conn.close()

    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        conn = get_db()
        try:
            self.handle_api_put(conn, parsed.path)
        finally:
            conn.close()

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        conn = get_db()
        try:
            self.handle_api_delete(conn, parsed.path)
        finally:
            conn.close()

    def handle_api_get(self, conn, path, qs):
        user_row = self.get_session_user(conn)

        if path == "/api/auth/me":
            if not user_row:
                return self.send_json({"user": None, "avatars": AVATAR_PRESETS})
            return self.send_json({
                "user": row_to_user(user_row),
                "streak": compute_streak(conn, user_row["id"]),
                "avatars": AVATAR_PRESETS,
                "tmdb_live": bool(TMDB_API_KEY),
            })

        if path == "/api/media":
            q = (qs.get("q", [""])[0] or "").strip().lower()
            mtype = qs.get("type", ["all"])[0]
            genre = qs.get("genre", ["all"])[0]
            year = qs.get("year", ["all"])[0]
            mood = qs.get("mood", ["all"])[0]
            rows = [row_to_media(r) for r in conn.execute("SELECT * FROM media ORDER BY tmdb_rating DESC").fetchall()]
            if q:
                local_hits = [m for m in rows if q in m["title"].lower() or q in (m["director"] or "").lower() or any(q in c.lower() for c in m["cast_members"])]
                if TMDB_API_KEY:
                    live = fetch_tmdb_search(q)
                    seen = {m["id"] for m in local_hits}
                    rows = local_hits + [m for m in live if m["id"] not in seen]
                else:
                    rows = local_hits
            elif TMDB_API_KEY:
                live = fetch_tmdb_trending()
                seen = {m["id"] for m in rows}
                rows = rows + [m for m in live if m["id"] not in seen]
            if mtype in ("movie", "tv"):
                rows = [m for m in rows if m["media_type"] == mtype]
            if genre and genre != "all":
                rows = [m for m in rows if genre in m["genres"]]
            if year and year != "all":
                rows = [m for m in rows if str(m["year"]) == year]
            if mood and mood != "all":
                rows = [m for m in rows if mood in m["moods"]]
            return self.send_json({"items": rows, "tmdb_live": bool(TMDB_API_KEY)})

        if path.startswith("/api/media/"):
            mid = path.split("/api/media/", 1)[1]
            m = row_to_media(conn.execute("SELECT * FROM media WHERE id = ?", (mid,)).fetchone())
            if not m and mid.startswith("tmdb-"):
                m = fetch_tmdb_details_and_cache(conn, mid)
            if not m:
                return self.send_json({"error": "Not found"}, 404)
            revs = conn.execute(
                """SELECT r.*, u.username, u.full_name, u.avatar,
                   (SELECT COUNT(*) FROM likes l WHERE l.review_id = r.id) as like_count
                   FROM reviews r JOIN users u ON u.id = r.user_id
                   WHERE r.media_id = ? ORDER BY r.created_at DESC""",
                (mid,),
            ).fetchall()
            all_media = [row_to_media(r) for r in conn.execute("SELECT * FROM media WHERE id != ?", (mid,)).fetchall()]
            similar = [x for x in all_media if set(x["genres"]) & set(m["genres"])][:6]
            in_watchlist = False
            if user_row:
                in_watchlist = conn.execute(
                    "SELECT 1 FROM watchlists WHERE user_id = ? AND media_id = ?",
                    (user_row["id"], mid),
                ).fetchone() is not None
            return self.send_json({
                "media": m,
                "reviews": [dict(r) for r in revs],
                "similar": similar,
                "in_watchlist": in_watchlist,
            })

        if path == "/api/home":
            all_m = [row_to_media(r) for r in conn.execute("SELECT * FROM media").fetchall()]
            motd = next((m for m in all_m if m["is_movie_of_day"]), all_m[0])
            trending = [m for m in all_m if m["is_trending"]]
            popular_tv = [m for m in all_m if m["media_type"] == "tv"]
            recent = [m for m in all_m if m["is_recent"]]
            top_rated = sorted(all_m, key=lambda x: x["tmdb_rating"], reverse=True)[:8]
            recent_watched = []
            watchlist = []
            if user_row:
                rw = conn.execute(
                    """SELECT d.*, m.title, m.poster_url, m.accent, m.year, m.media_type
                       FROM diary_entries d JOIN media m ON m.id = d.media_id
                       WHERE d.user_id = ? ORDER BY d.watched_date DESC LIMIT 6""",
                    (user_row["id"],),
                ).fetchall()
                recent_watched = [dict(r) for r in rw]
                wl = conn.execute(
                    """SELECT m.* FROM watchlists w JOIN media m ON m.id = w.media_id
                       WHERE w.user_id = ? ORDER BY w.added_at DESC LIMIT 8""",
                    (user_row["id"],),
                ).fetchall()
                watchlist = [row_to_media(r) for r in wl]
            friends = conn.execute(
                """SELECT r.*, u.username, u.full_name, u.avatar, m.title, m.poster_url, m.accent, m.year
                   FROM reviews r
                   JOIN users u ON u.id = r.user_id
                   JOIN media m ON m.id = r.media_id
                   ORDER BY r.created_at DESC LIMIT 6"""
            ).fetchall()
            return self.send_json({
                "movie_of_the_day": motd,
                "trending": trending,
                "popular_tv": popular_tv,
                "recent": recent,
                "recommended": top_rated,
                "recently_watched": recent_watched,
                "watchlist": watchlist,
                "friends_activity": [dict(r) for r in friends],
            })

        if path == "/api/diary":
            if not user_row:
                return self.send_json({"error": "Authentication required"}, 401)
            q = (qs.get("q", [""])[0] or "").strip().lower()
            month = qs.get("month", [""])[0]
            year = qs.get("year", [""])[0]
            rows = conn.execute(
                """SELECT d.*, m.title, m.poster_url, m.accent, m.year, m.media_type, m.director
                   FROM diary_entries d JOIN media m ON m.id = d.media_id
                   WHERE d.user_id = ? ORDER BY d.watched_date DESC, d.created_at DESC""",
                (user_row["id"],),
            ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["tags"] = json.loads(d["tags"] or "[]")
                d["is_favourite"] = bool(d["is_favourite"])
                d["is_rewatch"] = bool(d["is_rewatch"])
                d["is_public"] = bool(d["is_public"])
                if q and q not in d["title"].lower() and q not in (d["review"] or "").lower():
                    continue
                if year and not d["watched_date"].startswith(year):
                    continue
                if month and d["watched_date"][5:7] != month.zfill(2):
                    continue
                items.append(d)
            movies = sum(1 for i in items if i["media_type"] == "movie")
            series = sum(1 for i in items if i["media_type"] == "tv")
            return self.send_json({"entries": items, "total_movies": movies, "total_series": series, "streak": compute_streak(conn, user_row["id"])})

        if path == "/api/watchlist":
            if not user_row:
                return self.send_json({"error": "Authentication required"}, 401)
            mtype = qs.get("type", ["all"])[0]
            rows = conn.execute(
                """SELECT m.*, w.added_at FROM watchlists w JOIN media m ON m.id = w.media_id
                   WHERE w.user_id = ? ORDER BY w.added_at DESC""",
                (user_row["id"],),
            ).fetchall()
            items = []
            for r in rows:
                m = row_to_media(r)
                if mtype in ("movie", "tv") and m["media_type"] != mtype:
                    continue
                items.append(m)
            return self.send_json({"items": items})

        if path == "/api/reviews":
            uid = user_row["id"] if user_row else ""
            rows = conn.execute(
                """SELECT r.*, u.username, u.full_name, u.avatar, m.title, m.poster_url, m.accent, m.year, m.media_type,
                   (SELECT COUNT(*) FROM likes l WHERE l.review_id = r.id) as like_count,
                   (SELECT COUNT(*) FROM likes l WHERE l.review_id = r.id AND l.user_id = ?) as liked_by_me
                   FROM reviews r
                   JOIN users u ON u.id = r.user_id
                   JOIN media m ON m.id = r.media_id
                   ORDER BY r.created_at DESC""",
                (uid,),
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["liked_by_me"] = bool(d["liked_by_me"])
                comments = conn.execute(
                    """SELECT c.*, u.username, u.full_name, u.avatar
                       FROM comments c JOIN users u ON u.id = c.user_id
                       WHERE c.review_id = ? ORDER BY c.created_at ASC""",
                    (d["id"],),
                ).fetchall()
                d["comments"] = [dict(c) for c in comments]
                result.append(d)
            return self.send_json({"reviews": result})

        if path == "/api/social":
            uid = user_row["id"] if user_row else ""
            users = conn.execute("SELECT * FROM users").fetchall()
            following = set(
                r["following_id"]
                for r in conn.execute("SELECT following_id FROM followers WHERE follower_id = ?", (uid,)).fetchall()
            )
            people = []
            for u in users:
                if u["id"] == uid:
                    continue
                info = row_to_user(u)
                info["is_following"] = u["id"] in following
                info["review_count"] = conn.execute("SELECT COUNT(*) FROM reviews WHERE user_id = ?", (u["id"],)).fetchone()[0]
                people.append(info)
            return self.send_json({"users": people})

        if path == "/api/stats":
            if not user_row:
                return self.send_json({"error": "Authentication required"}, 401)
            uid = user_row["id"]
            entries = conn.execute(
                """SELECT d.*, m.title, m.poster_url, m.accent, m.genres, m.decade, m.media_type
                   FROM diary_entries d JOIN media m ON m.id = d.media_id
                   WHERE d.user_id = ? ORDER BY d.rating DESC""",
                (uid,),
            ).fetchall()
            total_movies = sum(1 for e in entries if e["media_type"] == "movie")
            total_series = sum(1 for e in entries if e["media_type"] == "tv")
            ratings = [e["rating"] for e in entries if e["rating"]]
            avg_rating = round(sum(ratings) / len(ratings), 2) if ratings else 0
            genre_counts = {}
            decade_counts = {}
            mood_counts = {}
            month_counts = {}
            for e in entries:
                for g in json.loads(e["genres"] or "[]"):
                    genre_counts[g] = genre_counts.get(g, 0) + 1
                decade_counts[e["decade"]] = decade_counts.get(e["decade"], 0) + 1
                mood_counts[e["mood"]] = mood_counts.get(e["mood"], 0) + 1
                ym = e["watched_date"][:7]
                month_counts[ym] = month_counts.get(ym, 0) + 1
            fav_decade = max(decade_counts, key=decade_counts.get) if decade_counts else "2020s"
            top_favs = [
                {"id": e["media_id"], "title": e["title"], "poster_url": e["poster_url"], "accent": e["accent"], "rating": e["rating"]}
                for e in entries[:10]
            ]
            return self.send_json({
                "total_movies": total_movies,
                "total_series": total_series,
                "total_logged": len(entries),
                "avg_rating": avg_rating,
                "favourite_decade": fav_decade,
                "streak": compute_streak(conn, uid),
                "genres": sorted(genre_counts.items(), key=lambda x: x[1], reverse=True),
                "decades": sorted(decade_counts.items(), key=lambda x: x[0]),
                "moods": sorted(mood_counts.items(), key=lambda x: x[1], reverse=True),
                "monthly": sorted(month_counts.items(), key=lambda x: x[0]),
                "top_favourites": top_favs,
            })

        if path == "/api/collections":
            if not user_row:
                return self.send_json({"collections": []})
            rows = conn.execute("SELECT * FROM collections WHERE user_id = ? ORDER BY created_at DESC", (user_row["id"],)).fetchall()
            cols = []
            for r in rows:
                mids = json.loads(r["media_ids"] or "[]")
                items = []
                for mid in mids:
                    m = conn.execute("SELECT id, title, poster_url, accent, year FROM media WHERE id = ?", (mid,)).fetchone()
                    if m:
                        items.append(dict(m))
                cols.append({"id": r["id"], "name": r["name"], "description": r["description"], "items": items})
            return self.send_json({"collections": cols})

        if path == "/api/profile":
            if not user_row:
                return self.send_json({"error": "Authentication required"}, 401)
            uid = user_row["id"]
            u = row_to_user(user_row)
            diary = [dict(r) for r in conn.execute(
                """SELECT d.*, m.title, m.poster_url, m.accent, m.year, m.media_type
                   FROM diary_entries d JOIN media m ON m.id = d.media_id
                   WHERE d.user_id = ? ORDER BY d.watched_date DESC""",
                (uid,),
            ).fetchall()]
            revs = [dict(r) for r in conn.execute(
                """SELECT r.*, m.title, m.poster_url, m.accent, m.year
                   FROM reviews r JOIN media m ON m.id = r.media_id
                   WHERE r.user_id = ? ORDER BY r.created_at DESC""",
                (uid,),
            ).fetchall()]
            wl = [row_to_media(r) for r in conn.execute(
                """SELECT m.* FROM watchlists w JOIN media m ON m.id = w.media_id
                   WHERE w.user_id = ? ORDER BY w.added_at DESC""",
                (uid,),
            ).fetchall()]
            movies = sum(1 for d in diary if d["media_type"] == "movie")
            series = sum(1 for d in diary if d["media_type"] == "tv")
            ratings = [d["rating"] for d in diary if d["rating"]]
            avg = round(sum(ratings) / len(ratings), 2) if ratings else 0
            fav_movie = None
            if u["favourite_movie_id"]:
                fm = conn.execute("SELECT id, title, poster_url, accent, year FROM media WHERE id = ?", (u["favourite_movie_id"],)).fetchone()
                if fm:
                    fav_movie = dict(fm)
            return self.send_json({
                "user": u,
                "stats": {"movies": movies, "series": series, "avg_rating": avg, "streak": compute_streak(conn, uid)},
                "favourite_movie": fav_movie,
                "diary": diary,
                "reviews": revs,
                "watchlist": wl,
            })

        return self.send_json({"error": "Endpoint not found"}, 404)

    def handle_api_post(self, conn, path):
        data = self.read_json()

        if path == "/api/auth/signup":
            username = (data.get("username") or "").strip().lower()
            full_name = (data.get("full_name") or "").strip()
            email = (data.get("email") or "").strip().lower()
            password = data.get("password") or ""
            confirm = data.get("confirm_password") or ""
            avatar = data.get("avatar") or "lime"
            if not username or not full_name or not email or not password:
                return self.send_json({"error": "All fields are required."}, 400)
            if password != confirm:
                return self.send_json({"error": "Passwords do not match."}, 400)
            if len(password) < 6:
                return self.send_json({"error": "Password must be at least 6 characters."}, 400)
            uid = f"u-{secrets.token_hex(6)}"
            try:
                conn.execute(
                    """INSERT INTO users (id, username, full_name, email, password_hash, avatar, bio, favourite_genres, is_public, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, '[]', 1, ?)""",
                    (uid, username, full_name, email, hash_password(password), avatar, "Just joined Epilogue.", datetime.utcnow().isoformat()),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                return self.send_json({"error": "Username or email is already taken."}, 409)
            cookie = self.create_session_cookie(conn, uid, remember=True)
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return self.send_json({"user": row_to_user(row)}, 201, set_cookie=cookie)

        if path == "/api/auth/login":
            email = (data.get("email") or "").strip().lower()
            password = data.get("password") or ""
            remember = bool(data.get("remember", True))
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                return self.send_json({"error": "Invalid email or password."}, 401)
            cookie = self.create_session_cookie(conn, row["id"], remember=remember)
            return self.send_json({"user": row_to_user(row)}, 200, set_cookie=cookie)

        if path == "/api/auth/logout":
            return self.send_json({"ok": True}, 200, set_cookie="epilogue_session=; Path=/; HttpOnly; Max-Age=0")

        if path == "/api/auth/forgot":
            email = (data.get("email") or "").strip()
            return self.send_json({"message": f"If an account exists for {email}, a reset link has been sent."})

        if path == "/api/tmdb/connect":
            global TMDB_API_KEY
            key = (data.get("api_key") or "").strip()
            if not key:
                return self.send_json({"error": "Please enter a valid TMDB API key."}, 400)
            # Test key against TMDB
            try:
                test_url = f"https://api.themoviedb.org/3/trending/all/week?api_key={urllib.parse.quote(key)}"
                with urllib.request.urlopen(test_url, timeout=6) as resp:
                    if resp.status != 200:
                        return self.send_json({"error": "TMDB rejected this API key."}, 400)
            except Exception as exc:
                return self.send_json({"error": f"Could not verify TMDB key: {exc}"}, 400)
            TMDB_API_KEY = key
            os.environ["TMDB_API_KEY"] = key
            # Persist to .env
            lines = []
            if ENV_PATH.is_file():
                lines = [l for l in ENV_PATH.read_text(encoding="utf-8").splitlines() if not l.startswith("TMDB_API_KEY=")]
            lines.append(f"TMDB_API_KEY={key}")
            ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return self.send_json({"ok": True, "tmdb_live": True, "message": "TMDB connected! Full live catalog enabled."})

        user_row = self.get_session_user(conn)
        if not user_row:
            return self.send_json({"error": "Authentication required"}, 401)
        uid = user_row["id"]

        if path == "/api/diary":
            mid = data.get("media_id")
            if not mid:
                return self.send_json({"error": "media_id required"}, 400)
            eid = f"d-{secrets.token_hex(6)}"
            tags = data.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]
            conn.execute(
                """INSERT INTO diary_entries
                   (id, user_id, media_id, watched_date, rating, review, is_favourite, is_rewatch, mood, tags, is_public, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    eid, uid, mid,
                    data.get("watched_date") or datetime.utcnow().date().isoformat(),
                    float(data["rating"]) if data.get("rating") else None,
                    data.get("review") or "",
                    1 if data.get("is_favourite") else 0,
                    1 if data.get("is_rewatch") else 0,
                    data.get("mood") or "reflective",
                    json.dumps(tags),
                    1 if data.get("is_public") else 0,
                    datetime.utcnow().isoformat(),
                ),
            )
            conn.commit()
            return self.send_json({"id": eid, "ok": True}, 201)

        if path == "/api/watchlist":
            mid = data.get("media_id")
            if not mid:
                return self.send_json({"error": "media_id required"}, 400)
            conn.execute(
                "INSERT OR IGNORE INTO watchlists (user_id, media_id, added_at) VALUES (?, ?, ?)",
                (uid, mid, datetime.utcnow().isoformat()),
            )
            conn.commit()
            return self.send_json({"ok": True}, 201)

        if path == "/api/reviews":
            mid = data.get("media_id")
            body = (data.get("body") or "").strip()
            rating = float(data.get("rating") or 4.0)
            if not mid or not body:
                return self.send_json({"error": "Movie and review text are required."}, 400)
            rid = f"r-{secrets.token_hex(6)}"
            conn.execute(
                "INSERT INTO reviews (id, user_id, media_id, rating, body, mood, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (rid, uid, mid, rating, body, data.get("mood") or "hyped", datetime.utcnow().isoformat()),
            )
            conn.commit()
            return self.send_json({"id": rid, "ok": True}, 201)

        if path.startswith("/api/reviews/") and path.endswith("/like"):
            rid = path.split("/")[3]
            exists = conn.execute("SELECT 1 FROM likes WHERE user_id = ? AND review_id = ?", (uid, rid)).fetchone()
            if exists:
                conn.execute("DELETE FROM likes WHERE user_id = ? AND review_id = ?", (uid, rid))
                liked = False
            else:
                conn.execute("INSERT INTO likes VALUES (?, ?, ?)", (uid, rid, datetime.utcnow().isoformat()))
                liked = True
            conn.commit()
            count = conn.execute("SELECT COUNT(*) FROM likes WHERE review_id = ?", (rid,)).fetchone()[0]
            return self.send_json({"liked": liked, "like_count": count})

        if path.startswith("/api/reviews/") and path.endswith("/comment"):
            rid = path.split("/")[3]
            body = (data.get("body") or "").strip()
            if not body:
                return self.send_json({"error": "Comment cannot be empty."}, 400)
            cid = f"c-{secrets.token_hex(6)}"
            conn.execute(
                "INSERT INTO comments (id, user_id, review_id, body, created_at) VALUES (?, ?, ?, ?, ?)",
                (cid, uid, rid, body, datetime.utcnow().isoformat()),
            )
            conn.commit()
            return self.send_json({"id": cid, "ok": True}, 201)

        if path.startswith("/api/users/") and path.endswith("/follow"):
            target = path.split("/")[3]
            if target == uid:
                return self.send_json({"error": "Cannot follow yourself"}, 400)
            exists = conn.execute("SELECT 1 FROM followers WHERE follower_id = ? AND following_id = ?", (uid, target)).fetchone()
            if exists:
                conn.execute("DELETE FROM followers WHERE follower_id = ? AND following_id = ?", (uid, target))
                following = False
            else:
                conn.execute("INSERT INTO followers VALUES (?, ?, ?)", (uid, target, datetime.utcnow().isoformat()))
                following = True
            conn.commit()
            return self.send_json({"is_following": following})

        if path == "/api/collections":
            name = (data.get("name") or "").strip()
            if not name:
                return self.send_json({"error": "Collection name required"}, 400)
            cid = f"col-{secrets.token_hex(6)}"
            conn.execute(
                "INSERT INTO collections (id, user_id, name, description, media_ids, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (cid, uid, name, data.get("description") or "", json.dumps(data.get("media_ids") or []), datetime.utcnow().isoformat()),
            )
            conn.commit()
            return self.send_json({"id": cid, "ok": True}, 201)

        return self.send_json({"error": "Not found"}, 404)

    def handle_api_put(self, conn, path):
        user_row = self.get_session_user(conn)
        if not user_row:
            return self.send_json({"error": "Authentication required"}, 401)
        uid = user_row["id"]
        data = self.read_json()

        if path.startswith("/api/diary/"):
            eid = path.split("/api/diary/", 1)[1]
            owner = conn.execute("SELECT user_id FROM diary_entries WHERE id = ?", (eid,)).fetchone()
            if not owner or owner["user_id"] != uid:
                return self.send_json({"error": "Forbidden"}, 403)
            tags = data.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]
            conn.execute(
                """UPDATE diary_entries
                   SET watched_date = ?, rating = ?, review = ?, is_favourite = ?, is_rewatch = ?, mood = ?, tags = ?
                   WHERE id = ? AND user_id = ?""",
                (
                    data.get("watched_date"),
                    float(data["rating"]) if data.get("rating") else None,
                    data.get("review") or "",
                    1 if data.get("is_favourite") else 0,
                    1 if data.get("is_rewatch") else 0,
                    data.get("mood") or "reflective",
                    json.dumps(tags),
                    eid, uid,
                ),
            )
            conn.commit()
            return self.send_json({"ok": True})

        if path == "/api/profile":
            genres = data.get("favourite_genres") or []
            if isinstance(genres, str):
                genres = [g.strip() for g in genres.split(",") if g.strip()]
            conn.execute(
                """UPDATE users
                   SET full_name = ?, bio = ?, avatar = ?, favourite_movie_id = ?, favourite_genres = ?, is_public = ?
                   WHERE id = ?""",
                (
                    data.get("full_name") or user_row["full_name"],
                    data.get("bio") if data.get("bio") is not None else user_row["bio"],
                    data.get("avatar") or user_row["avatar"],
                    data.get("favourite_movie_id") or user_row["favourite_movie_id"],
                    json.dumps(genres),
                    1 if data.get("is_public", True) else 0,
                    uid,
                ),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return self.send_json({"user": row_to_user(updated)})

        return self.send_json({"error": "Not found"}, 404)

    def handle_api_delete(self, conn, path):
        user_row = self.get_session_user(conn)
        if not user_row:
            return self.send_json({"error": "Authentication required"}, 401)
        uid = user_row["id"]

        if path.startswith("/api/diary/"):
            eid = path.split("/api/diary/", 1)[1]
            cur = conn.execute("DELETE FROM diary_entries WHERE id = ? AND user_id = ?", (eid, uid))
            conn.commit()
            if cur.rowcount == 0:
                return self.send_json({"error": "Not found or forbidden"}, 403)
            return self.send_json({"ok": True})

        if path.startswith("/api/watchlist/"):
            mid = path.split("/api/watchlist/", 1)[1]
            conn.execute("DELETE FROM watchlists WHERE user_id = ? AND media_id = ?", (uid, mid))
            conn.commit()
            return self.send_json({"ok": True})

        if path.startswith("/api/collections/"):
            cid = path.split("/api/collections/", 1)[1]
            conn.execute("DELETE FROM collections WHERE id = ? AND user_id = ?", (cid, uid))
            conn.commit()
            return self.send_json({"ok": True})

        return self.send_json({"error": "Not found"}, 404)


if __name__ == "__main__":
    init_db()
    host = os.environ.get("HOST", "0.0.0.0")
    server = ThreadingHTTPServer((host, PORT), EpilogueHandler)
    print(f"EPILOGUE server running at http://localhost:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
