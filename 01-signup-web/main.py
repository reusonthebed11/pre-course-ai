import html
import os
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
import psycopg
from dotenv import load_dotenv
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

load_dotenv()
DATABASE_URL = os.getenv("DATABASE_URL")

SESSION_COOKIE_NAME = "session_token"
SESSION_DAYS = 7

app = FastAPI()


def get_db_connection():
    return psycopg.connect(DATABASE_URL)


# 비밀번호 암호화 함수 (솔트 + PBKDF2-SHA256)
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return f"{salt}${hashed}"


# 비밀번호 검증 함수
def verify_password(password: str, stored_password: str) -> bool:
    if "$" not in stored_password:
        return False
    salt, hashed = stored_password.split("$", 1)
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000).hex()
    return secrets.compare_digest(check, hashed)


# HTTPS 환경인지 확인 (로컬 HTTP / Vercel HTTPS 둘 다 대응)
def is_https(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "")
    return request.url.scheme == "https" or proto.split(",")[0].strip() == "https"


# 쿠키의 세션 토큰으로 현재 로그인한 사용자 조회
def get_current_user(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id, u.username, u.email
                FROM sessions s
                JOIN users u ON s.user_id = u.id
                WHERE s.token = %s AND s.expires_at > NOW()
                """,
                (token,),
            )
            row = cur.fetchone()
    if not row:
        return None
    return {"id": row[0], "username": row[1], "email": row[2]}


# 공통 스타일
COMMON_STYLE = """
<style>
    body { font-family: sans-serif; display: flex; flex-direction: column; align-items: center; margin-top: 50px; background: #f5f5f5; }
    nav { margin-bottom: 20px; }
    nav a { margin: 0 12px; text-decoration: none; color: #007bff; font-weight: bold; }
    .inline-form { display: inline; margin: 0; }
    .nav-logout { background: none; border: none; color: #dc3545; font-weight: bold; cursor: pointer; padding: 0; width: auto; font-size: inherit; margin: 0 12px; }
    .nav-logout:hover { text-decoration: underline; }
    .box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 320px; }
    .wide-box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 520px; }
    .center { text-align: center; }
    input { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box; }
    button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 5px; cursor: pointer; }
    button.danger { background: #dc3545; margin-top: 16px; }
    .notice { background: #fff3cd; color: #856404; padding: 10px; border-radius: 5px; margin-bottom: 12px; font-size: 14px; text-align: center; }
    .secret-card { background: #eef6ff; border: 1px solid #b6d4fe; padding: 14px; border-radius: 8px; margin-top: 16px; font-size: 14px; line-height: 1.5; }
    .info-row { padding: 8px 0; border-bottom: 1px solid #eee; font-size: 15px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
    th, td { border-bottom: 1px solid #ddd; padding: 10px; text-align: left; }
    th { background: #f8f9fa; }
</style>
"""


# 공통 페이지 틀 (로그인 여부에 따라 상단 메뉴가 바뀜)
def render_page(title: str, content: str, user=None, wide: bool = False, center: bool = False) -> str:
    nav_items = ['<a href="/">회원가입</a>']
    if user:
        safe_name = html.escape(user["username"])
        nav_items.append('<a href="/mypage">마이페이지</a>')
        nav_items.append('<a href="/users">회원 목록</a>')
        nav_items.append(
            f'<form action="/logout" method="post" class="inline-form">'
            f'<button type="submit" class="nav-logout">로그아웃 ({safe_name})</button>'
            f'</form>'
        )
    else:
        nav_items.append('<a href="/login">로그인</a>')
        nav_items.append('<a href="/mypage">마이페이지</a>')
        nav_items.append('<a href="/users">회원 목록</a>')

    nav_html = " | ".join(nav_items)
    box_class = "wide-box" if wide else "box"
    if center:
        box_class += " center"

    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head><meta charset="UTF-8"><title>{html.escape(title)}</title></head>
    <body>
        {COMMON_STYLE}
        <nav>{nav_html}</nav>
        <div class="{box_class}">
            {content}
        </div>
    </body>
    </html>
    """


# DB 테이블 초기화 (users 유지 + sessions 추가)
with get_db_connection() as conn:
    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username VARCHAR(50) NOT NULL,
                email VARCHAR(100) NOT NULL,
                password VARCHAR(100) NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token VARCHAR(128) PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMPTZ NOT NULL
            )
        """)
    conn.commit()


# 1. 회원가입 페이지
@app.get("/", response_class=HTMLResponse)
def signup_page(request: Request):
    user = get_current_user(request)
    content = """
        <h2>회원가입</h2>
        <form action="/signup" method="post">
            <input type="text" name="username" placeholder="아이디" required>
            <input type="email" name="email" placeholder="이메일" required>
            <input type="password" name="password" placeholder="비밀번호" required>
            <button type="submit">가입하기</button>
        </form>
    """
    return render_page("회원가입", content, user=user)


# 2. 회원가입 처리 (중복 아이디 체크 + 비밀번호 암호화 저장)
@app.post("/signup", response_class=HTMLResponse)
def signup(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
):
    username = username.strip()
    email = email.strip()
    current_user = get_current_user(request)

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE username = %s LIMIT 1", (username,))
            if cur.fetchone():
                content = f"""
                    <h2>⚠️ 가입 실패</h2>
                    <p><b>{html.escape(username)}</b>은(는) 이미 사용 중인 아이디입니다.</p>
                    <p><a href="/">다시 가입하기</a></p>
                """
                return HTMLResponse(
                    render_page("가입 실패", content, user=current_user, center=True),
                    status_code=400,
                )

            encrypted_pw = hash_password(password)
            cur.execute(
                "INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",
                (username, email, encrypted_pw),
            )
            cur.execute("SELECT COUNT(*) FROM users")
            total_users = cur.fetchone()[0]
        conn.commit()

    content = f"""
        <h2>🎉 {html.escape(username)}님 가입 완료!</h2>
        <p>이메일: {html.escape(email)}</p>
        <p>비밀번호가 안전하게 암호화되어 저장되었습니다.</p>
        <p>현재 DB 총 가입자 수: {total_users}명</p>
        <p><a href="/login">로그인하러 가기</a></p>
    """
    return render_page("가입 완료", content, user=current_user, center=True)


# 3. 로그인 페이지
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, msg: str = ""):
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/mypage", status_code=303)

    notice = ""
    if msg == "auth_required":
        notice = '<div class="notice">로그인이 필요한 페이지입니다.</div>'

    content = f"""
        <h2>로그인</h2>
        {notice}
        <form action="/login" method="post">
            <input type="text" name="username" placeholder="아이디" required>
            <input type="password" name="password" placeholder="비밀번호" required>
            <button type="submit">로그인</button>
        </form>
    """
    return render_page("로그인", content, user=None)


# 4. 로그인 처리 (성공 시 DB 세션 생성 + 쿠키 발급 + /mypage 이동)
@app.post("/login", response_class=HTMLResponse)
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    username = username.strip()

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, email, password FROM users WHERE username = %s ORDER BY id DESC LIMIT 1",
                (username,),
            )
            user = cur.fetchone()
            if user and verify_password(password, user[2]):
                token = secrets.token_urlsafe(32)
                expires_at = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)
                cur.execute("DELETE FROM sessions WHERE expires_at <= NOW()")
                cur.execute(
                    "INSERT INTO sessions (token, user_id, expires_at) VALUES (%s, %s, %s)",
                    (token, user[0], expires_at),
                )
                conn.commit()

                response = RedirectResponse(url="/mypage", status_code=303)
                response.set_cookie(
                    key=SESSION_COOKIE_NAME,
                    value=token,
                    httponly=True,
                    samesite="lax",
                    secure=is_https(request),
                    max_age=SESSION_DAYS * 24 * 60 * 60,
                    path="/",
                )
                return response

    content = """
        <h2>❌ 로그인 실패</h2>
        <p>아이디 또는 비밀번호가 일치하지 않습니다.</p>
        <p><a href="/login">다시 시도하기</a></p>
    """
    return HTMLResponse(
        render_page("로그인 실패", content, user=None, center=True),
        status_code=401,
    )


# 5. 로그아웃 처리 (DB 세션 삭제 + 쿠키 삭제)
@app.post("/logout")
def logout(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM sessions WHERE token = %s", (token,))
            conn.commit()

    response = RedirectResponse(url="/login", status_code=303)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_https(request),
    )
    return response


# 6. 마이페이지 (로그인 전용 화면)
@app.get("/mypage", response_class=HTMLResponse)
def mypage(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)

    safe_username = html.escape(user["username"])
    safe_email = html.escape(user["email"])

    content = f"""
        <h2>👤 마이페이지</h2>
        <div class="info-row"><b>회원 번호:</b> {user["id"]}</div>
        <div class="info-row"><b>아이디:</b> {safe_username}</div>
        <div class="info-row"><b>이메일:</b> {safe_email}</div>
        <div class="secret-card">
            <b>🔒 로그인 전용 공간</b><br>
            이 영역은 로그인에 성공한 <b>{safe_username}</b>님에게만 보이는 화면입니다.
        </div>
        <form action="/logout" method="post">
            <button type="submit" class="danger">로그아웃</button>
        </form>
    """
    return render_page("마이페이지", content, user=user)


# 7. 회원 목록 페이지 (로그인 전용으로 보호)
@app.get("/users", response_class=HTMLResponse)
def user_list(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, email FROM users ORDER BY id DESC")
            rows = cur.fetchall()

    table_rows = "".join(
        f"<tr><td>{r[0]}</td><td>{html.escape(r[1])}</td><td>{html.escape(r[2])}</td></tr>"
        for r in rows
    )

    content = f"""
        <h2>가입된 회원 목록 ({len(rows)}명)</h2>
        <table>
            <tr><th>번호</th><th>아이디</th><th>이메일</th></tr>
            {table_rows}
        </table>
    """
    return render_page("회원 목록", content, user=user, wide=True)