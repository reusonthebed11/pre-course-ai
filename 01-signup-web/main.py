import html
import os
import hashlib
import secrets
import smtplib
import ssl
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import quote
import psycopg
from dotenv import load_dotenv
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

load_dotenv()
DATABASE_URL = os.getenv("DATABASE_URL")

SESSION_COOKIE_NAME = "session_token"
SESSION_DAYS = 7
VERIFY_CODE_MINUTES = 10
RESET_CODE_MINUTES = 10
MAX_RESET_ATTEMPTS = 5
RESEND_COOLDOWN_SECONDS = 60

app = FastAPI()

MAIL_ERROR_NOTICES = {
    "missing_env": (
        "error",
        ".env(또는 Vercel 환경변수)에 GMAIL_USER / GMAIL_APP_PASSWORD가 없습니다. 설정 후 서버를 재시작해 주세요.",
    ),
    "auth_error": (
        "error",
        "Gmail 로그인 실패: 일반 비밀번호가 아니라 16자리 앱 비밀번호인지 확인해 주세요.",
    ),
    "send_error": (
        "error",
        "메일 발송 중 오류가 발생했습니다. VS Code 터미널 로그를 확인해 주세요.",
    ),
}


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


# Gmail SMTP 메일 발송 함수
def send_gmail(to_email: str, subject: str, body: str) -> tuple[bool, str]:
    gmail_user = (os.getenv("GMAIL_USER") or "").strip()
    gmail_app_password = (os.getenv("GMAIL_APP_PASSWORD") or "").replace(" ", "").strip()

    if not gmail_user or not gmail_app_password:
        print("[MAIL ERROR] GMAIL_USER 또는 GMAIL_APP_PASSWORD 환경변수가 비어 있습니다.")
        return False, "missing_env"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = gmail_user
    msg["To"] = to_email
    msg.set_content(body)

    try:
        context = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=15) as smtp:
            smtp.login(gmail_user, gmail_app_password)
            smtp.send_message(msg)
        return True, ""
    except smtplib.SMTPAuthenticationError as e:
        print(f"[MAIL AUTH ERROR] Gmail 인증 실패: {e.smtp_code}")
        return False, "auth_error"
    except Exception as e:
        print(f"[MAIL SEND ERROR] {type(e).__name__}: {e}")
        return False, "send_error"


# 6자리 이메일 인증 코드 생성 + 메일 발송 + 성공 시 DB 저장
def issue_verification_code(user_id: int, to_email: str, username: str) -> tuple[bool, str]:
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=VERIFY_CODE_MINUTES)

    subject = "[회원가입 웹] 이메일 인증 코드 안내"
    body = (
        f"{username}님, 안녕하세요.\n\n"
        f"아래 6자리 인증 코드를 웹 화면에 입력해 주세요.\n\n"
        f"인증 코드: {code}\n"
        f"유효 시간: 발급 후 {VERIFY_CODE_MINUTES}분\n\n"
        f"본인이 요청하지 않았다면 이 메일을 무시해 주세요."
    )

    ok, err = send_gmail(to_email, subject, body)
    if not ok:
        return False, err

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM email_verifications WHERE user_id = %s", (user_id,))
            cur.execute(
                "INSERT INTO email_verifications (user_id, code, expires_at) VALUES (%s, %s, %s)",
                (user_id, code, expires_at),
            )
        conn.commit()
    return True, ""


# 6자리 비밀번호 재설정 코드 생성 + 메일 발송 + 성공 시 DB 저장
def issue_password_reset_code(user_id: int, to_email: str, username: str) -> tuple[bool, str]:
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=RESET_CODE_MINUTES)

    subject = "[회원가입 웹] 비밀번호 재설정 코드 안내"
    body = (
        f"{username}님, 안녕하세요.\n\n"
        f"비밀번호 재설정을 위해 아래 6자리 인증 코드를 웹 화면에 입력해 주세요.\n\n"
        f"재설정 코드: {code}\n"
        f"유효 시간: 발급 후 {RESET_CODE_MINUTES}분\n\n"
        f"본인이 요청하지 않았다면 이 메일을 무시해 주세요. 기존 비밀번호는 유지됩니다."
    )

    ok, err = send_gmail(to_email, subject, body)
    if not ok:
        return False, err

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM password_resets WHERE user_id = %s", (user_id,))
            cur.execute(
                "INSERT INTO password_resets (user_id, code, attempts, expires_at) VALUES (%s, %s, 0, %s)",
                (user_id, code, expires_at),
            )
        conn.commit()
    return True, ""


# 세션 토큰 생성 및 DB 저장
def create_session_token(cur, user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)
    cur.execute("DELETE FROM sessions WHERE expires_at <= NOW()")
    cur.execute(
        "INSERT INTO sessions (token, user_id, expires_at) VALUES (%s, %s, %s)",
        (token, user_id, expires_at),
    )
    return token


# 응답에 세션 쿠키 붙이기
def attach_session_cookie(response: RedirectResponse, request: Request, token: str):
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=is_https(request),
        max_age=SESSION_DAYS * 24 * 60 * 60,
        path="/",
    )


# 쿠키의 세션 토큰으로 현재 로그인한 사용자 조회
def get_current_user(request: Request):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id, u.username, u.email, u.is_verified
                FROM sessions s
                JOIN users u ON s.user_id = u.id
                WHERE s.token = %s AND s.expires_at > NOW()
                """,
                (token,),
            )
            row = cur.fetchone()
    if not row:
        return None
    return {
        "id": row[0],
        "username": row[1],
        "email": row[2],
        "is_verified": bool(row[3]),
    }


# 알림 박스 HTML 생성
def render_notice(msg: str, notices: dict) -> str:
    if msg not in notices:
        return ""
    cls, text = notices[msg]
    cls_attr = f"notice {cls}".strip()
    return f'<div class="{cls_attr}">{html.escape(text)}</div>'


# 공통 스타일
COMMON_STYLE = """
<style>
    body { font-family: sans-serif; display: flex; flex-direction: column; align-items: center; margin-top: 50px; background: #f5f5f5; }
    nav { margin-bottom: 20px; }
    nav a { margin: 0 12px; text-decoration: none; color: #007bff; font-weight: bold; }
    .inline-form { display: inline; margin: 0; }
    .nav-logout { background: none; border: none; color: #dc3545; font-weight: bold; cursor: pointer; padding: 0; width: auto; font-size: inherit; margin: 0 12px; }
    .nav-logout:hover { text-decoration: underline; }
    .box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 340px; }
    .wide-box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 580px; }
    .center { text-align: center; }
    input { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box; }
    button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 5px; cursor: pointer; margin-top: 6px; }
    button.secondary { background: #6c757d; margin-top: 10px; }
    button.danger { background: #dc3545; margin-top: 16px; }
    .btn-link { display: block; text-align: center; padding: 10px; background: #ffc107; color: #212529; text-decoration: none; border-radius: 5px; font-weight: bold; margin-top: 12px; }
    .auth-links { text-align: center; font-size: 13px; margin: 14px 0 0; color: #666; }
    .auth-links a { color: #007bff; text-decoration: none; margin: 0 4px; }
    .auth-links a:hover { text-decoration: underline; }
    .hint { color: #666; font-size: 13px; margin: 4px 0 10px; line-height: 1.4; }
    .notice { background: #fff3cd; color: #856404; padding: 10px; border-radius: 5px; margin-bottom: 12px; font-size: 14px; text-align: center; line-height: 1.4; }
    .notice.success { background: #d1e7dd; color: #0f5132; }
    .notice.error { background: #f8d7da; color: #842029; }
    .badge-ok { color: #198754; font-weight: bold; }
    .badge-warn { color: #d97706; font-weight: bold; }
    .secret-card { background: #eef6ff; border: 1px solid #b6d4fe; padding: 14px; border-radius: 8px; margin-top: 16px; font-size: 14px; line-height: 1.5; }
    .secret-card.verified { background: #e8f5e9; border-color: #a5d6a7; }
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


# DB 테이블 초기화 및 안전한 컬럼 추가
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
        cur.execute(
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT FALSE"
        )
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token VARCHAR(128) PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMPTZ NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS email_verifications (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                code VARCHAR(6) NOT NULL,
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                code VARCHAR(6) NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
    conn.commit()


# 1. 회원가입 페이지
@app.get("/", response_class=HTMLResponse)
def signup_page(request: Request):
    user = get_current_user(request)
    content = """
        <h2>회원가입</h2>
        <p class="hint">인증 코드를 받을 수 있는 실제 이메일 주소를 입력해 주세요.</p>
        <form action="/signup" method="post">
            <input type="text" name="username" placeholder="아이디" required>
            <input type="email" name="email" placeholder="이메일" required>
            <input type="password" name="password" placeholder="비밀번호" required>
            <button type="submit">가입하고 인증 메일 받기</button>
        </form>
        <p class="auth-links">
            <a href="/find-id">아이디 찾기</a> |
            <a href="/forgot-password">비밀번호 재설정</a>
        </p>
    """
    return render_page("회원가입", content, user=user)

# 2. 회원가입 처리 (중복 체크 + 계정 생성 + 자동 로그인 + 인증 메일 발송)
@app.post("/signup", response_class=HTMLResponse)
def signup(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
):
    username = username.strip()
    email = email.strip().lower()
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

            cur.execute("SELECT id FROM users WHERE LOWER(email) = %s LIMIT 1", (email,))
            if cur.fetchone():
                content = f"""
                    <h2>⚠️ 가입 실패</h2>
                    <p><b>{html.escape(email)}</b>은(는) 이미 가입된 이메일입니다.</p>
                    <p><a href="/">다시 가입하기</a></p>
                """
                return HTMLResponse(
                    render_page("가입 실패", content, user=current_user, center=True),
                    status_code=400,
                )

            encrypted_pw = hash_password(password)
            cur.execute(
                "INSERT INTO users (username, email, password, is_verified) VALUES (%s, %s, %s, FALSE) RETURNING id",
                (username, email, encrypted_pw),
            )
            new_user_id = cur.fetchone()[0]
            token = create_session_token(cur, new_user_id)
        conn.commit()

    ok, err = issue_verification_code(new_user_id, email, username)
    msg = "sent" if ok else err
    response = RedirectResponse(url=f"/verify?msg={msg}", status_code=303)
    attach_session_cookie(response, request, token)
    return response


# 3. 이메일 인증 페이지 (로그인 전용)
@app.get("/verify", response_class=HTMLResponse)
def verify_page(request: Request, msg: str = ""):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)

    if user["is_verified"]:
        content = f"""
            <h2>✅ 인증 완료</h2>
            <p><b>{html.escape(user["email"])}</b> 주소는 이미 인증되었습니다.</p>
            <p><a href="/mypage">마이페이지로 이동</a></p>
        """
        return render_page("이메일 인증", content, user=user, center=True)

    notices = {
        **MAIL_ERROR_NOTICES,
        "sent": ("success", "인증 코드를 메일로 보냈습니다. 받은편지함(또는 스팸함)을 확인해 주세요."),
        "wrong_code": ("error", "인증 코드가 일치하지 않거나 만료되었습니다. 다시 입력하거나 재발송해 주세요."),
        "cooldown": ("", f"재발송은 {RESEND_COOLDOWN_SECONDS}초 간격으로 가능합니다. 잠시 후 다시 시도해 주세요."),
    }
    notice_html = render_notice(msg, notices)
    safe_email = html.escape(user["email"])
    content = f"""
        <h2>📧 이메일 인증</h2>
        {notice_html}
        <p class="hint">대상 이메일: <b>{safe_email}</b><br>유효 시간은 발송 후 {VERIFY_CODE_MINUTES}분입니다.</p>
        <form action="/verify" method="post">
            <input type="text" name="code" placeholder="6자리 인증 코드 입력" maxlength="6" inputmode="numeric" pattern="[0-9]{{6}}" required>
            <button type="submit">인증 완료</button>
        </form>
        <form action="/verify/resend" method="post">
            <button type="submit" class="secondary">인증 메일 보내기 / 다시 보내기</button>
        </form>
        <p class="auth-links"><a href="/mypage">나중에 하기 (마이페이지)</a></p>
    """
    return render_page("이메일 인증", content, user=user)


# 4. 인증 코드 검증 처리
@app.post("/verify")
def verify_submit(request: Request, code: str = Form(...)):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)
    if user["is_verified"]:
        return RedirectResponse(url="/mypage", status_code=303)

    code = code.strip()
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT code FROM email_verifications
                WHERE user_id = %s AND expires_at > NOW()
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (user["id"],),
            )
            row = cur.fetchone()
            if row and code.isascii() and secrets.compare_digest(row[0], code):
                cur.execute("UPDATE users SET is_verified = TRUE WHERE id = %s", (user["id"],))
                cur.execute("DELETE FROM email_verifications WHERE user_id = %s", (user["id"],))
                conn.commit()
                return RedirectResponse(url="/mypage?msg=verified", status_code=303)

    return RedirectResponse(url="/verify?msg=wrong_code", status_code=303)


# 5. 인증 메일 재발송 처리
@app.post("/verify/resend")
def verify_resend(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)
    if user["is_verified"]:
        return RedirectResponse(url="/mypage", status_code=303)

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT created_at FROM email_verifications
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (user["id"],),
            )
            row = cur.fetchone()

    if row and (datetime.now(timezone.utc) - row[0]).total_seconds() < RESEND_COOLDOWN_SECONDS:
        return RedirectResponse(url="/verify?msg=cooldown", status_code=303)

    ok, err = issue_verification_code(user["id"], user["email"], user["username"])
    msg = "sent" if ok else err
    return RedirectResponse(url=f"/verify?msg={msg}", status_code=303)


# 6. 아이디 찾기 페이지
@app.get("/find-id", response_class=HTMLResponse)
def find_id_page(request: Request, msg: str = ""):
    user = get_current_user(request)
    notices = {
        **MAIL_ERROR_NOTICES,
        "sent": ("success", "가입된 이메일이라면 아이디 안내 메일을 보냈습니다. 받은편지함(또는 스팸함)을 확인해 주세요."),
    }
    notice_html = render_notice(msg, notices)
    content = f"""
        <h2>아이디 찾기</h2>
        {notice_html}
        <p class="hint">가입할 때 사용한 이메일을 입력하면 아이디를 메일로 보내드립니다.</p>
        <form action="/find-id" method="post">
            <input type="email" name="email" placeholder="가입한 이메일" required>
            <button type="submit">아이디 메일로 받기</button>
        </form>
        <p class="auth-links">
            <a href="/login">로그인</a> |
            <a href="/forgot-password">비밀번호 재설정</a>
        </p>
    """
    return render_page("아이디 찾기", content, user=user)


# 7. 아이디 찾기 처리
@app.post("/find-id")
def find_id_submit(email: str = Form(...)):
    email = email.strip().lower()

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT username, email FROM users WHERE LOWER(email) = %s ORDER BY id DESC LIMIT 1",
                (email,),
            )
            user = cur.fetchone()

    if user:
        subject = "[회원가입 웹] 아이디 안내"
        body = (
            f"안녕하세요.\n\n"
            f"요청하신 이메일({user[1]})로 가입된 아이디 안내입니다.\n\n"
            f"아이디: {user[0]}\n\n"
            f"본인이 요청하지 않았다면 이 메일을 무시해 주세요."
        )
        ok, err = send_gmail(user[1], subject, body)
        if not ok:
            return RedirectResponse(url=f"/find-id?msg={err}", status_code=303)

    return RedirectResponse(url="/find-id?msg=sent", status_code=303)


# 8. 비밀번호 재설정 코드 요청 페이지
@app.get("/forgot-password", response_class=HTMLResponse)
def forgot_password_page(request: Request, msg: str = ""):
    user = get_current_user(request)
    notice_html = render_notice(msg, MAIL_ERROR_NOTICES)
    content = f"""
        <h2>비밀번호 재설정</h2>
        {notice_html}
        <p class="hint">가입한 이메일로 6자리 재설정 코드를 보내드립니다.</p>
        <form action="/forgot-password" method="post">
            <input type="email" name="email" placeholder="가입한 이메일" required>
            <button type="submit">재설정 코드 받기</button>
        </form>
        <p class="auth-links">
            <a href="/reset-password">이미 코드가 있어요</a> |
            <a href="/find-id">아이디 찾기</a> |
            <a href="/login">로그인</a>
        </p>
    """
    return render_page("비밀번호 재설정", content, user=user)


# 9. 비밀번호 재설정 코드 발송 처리
@app.post("/forgot-password")
def forgot_password_submit(email: str = Form(...)):
    email = email.strip().lower()
    encoded_email = quote(email, safe="")

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, username, email FROM users WHERE LOWER(email) = %s ORDER BY id DESC LIMIT 1",
                (email,),
            )
            user = cur.fetchone()
            if user:
                cur.execute(
                    """
                    SELECT created_at FROM password_resets
                    WHERE user_id = %s
                    ORDER BY created_at DESC
                    LIMIT 1
                    """,
                    (user[0],),
                )
                last_row = cur.fetchone()
            else:
                last_row = None

    if not user:
        return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=sent", status_code=303)

    if last_row and (datetime.now(timezone.utc) - last_row[0]).total_seconds() < RESEND_COOLDOWN_SECONDS:
        return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=cooldown", status_code=303)

    ok, err = issue_password_reset_code(user[0], user[2], user[1])
    if not ok:
        return RedirectResponse(url=f"/forgot-password?msg={err}", status_code=303)

    return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=sent", status_code=303)


# 10. 새 비밀번호 입력 페이지
@app.get("/reset-password", response_class=HTMLResponse)
def reset_password_page(request: Request, email: str = "", msg: str = ""):
    user = get_current_user(request)
    notices = {
        "sent": ("success", "가입된 이메일이라면 재설정 코드를 보냈습니다. 받은편지함(또는 스팸함)을 확인해 주세요."),
        "cooldown": ("", f"코드 재발송은 {RESEND_COOLDOWN_SECONDS}초 간격으로 가능합니다. 잠시 후 다시 시도해 주세요."),
        "wrong_code": ("error", "재설정 코드가 일치하지 않거나 만료되었습니다."),
        "too_many_attempts": ("error", f"오입력이 {MAX_RESET_ATTEMPTS}회를 초과해 코드가 폐기되었습니다. 다시 발급받아 주세요."),
        "mismatch": ("error", "새 비밀번호와 확인 값이 일치하지 않습니다."),
        "empty_password": ("error", "새 비밀번호를 입력해 주세요."),
    }
    notice_html = render_notice(msg, notices)
    safe_email = html.escape(email.strip().lower())
    content = f"""
        <h2>새 비밀번호 설정</h2>
        {notice_html}
        <p class="hint">유효 시간은 발송 후 {RESET_CODE_MINUTES}분이며, {MAX_RESET_ATTEMPTS}회 틀리면 코드가 폐기됩니다.</p>
        <form action="/reset-password" method="post">
            <input type="email" name="email" placeholder="가입한 이메일" value="{safe_email}" required>
            <input type="text" name="code" placeholder="6자리 재설정 코드" maxlength="6" inputmode="numeric" pattern="[0-9]{{6}}" required>
            <input type="password" name="new_password" placeholder="새 비밀번호" required>
            <input type="password" name="new_password_confirm" placeholder="새 비밀번호 확인" required>
            <button type="submit">비밀번호 변경</button>
        </form>
        <p class="auth-links">
            <a href="/forgot-password">코드 다시 받기</a> |
            <a href="/login">로그인</a>
        </p>
    """
    return render_page("새 비밀번호 설정", content, user=user)


# 11. 새 비밀번호 변경 처리 (성공 시 기존 세션 전체 삭제)
@app.post("/reset-password")
def reset_password_submit(
    request: Request,
    email: str = Form(...),
    code: str = Form(...),
    new_password: str = Form(...),
    new_password_confirm: str = Form(...),
):
    email = email.strip().lower()
    code = code.strip()
    encoded_email = quote(email, safe="")

    if not new_password:
        return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=empty_password", status_code=303)
    if new_password != new_password_confirm:
        return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=mismatch", status_code=303)

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id, pr.id, pr.code, pr.attempts
                FROM users u
                JOIN password_resets pr ON pr.user_id = u.id
                WHERE LOWER(u.email) = %s AND pr.expires_at > NOW()
                ORDER BY pr.created_at DESC
                LIMIT 1
                """,
                (email,),
            )
            row = cur.fetchone()
            if not row:
                return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=wrong_code", status_code=303)

            user_id, reset_id, stored_code, attempts = row
            if not (code.isascii() and secrets.compare_digest(stored_code, code)):
                new_attempts = attempts + 1
                if new_attempts >= MAX_RESET_ATTEMPTS:
                    cur.execute("DELETE FROM password_resets WHERE user_id = %s", (user_id,))
                    conn.commit()
                    return RedirectResponse(
                        url=f"/reset-password?email={encoded_email}&msg=too_many_attempts",
                        status_code=303,
                    )
                cur.execute(
                    "UPDATE password_resets SET attempts = %s WHERE id = %s",
                    (new_attempts, reset_id),
                )
                conn.commit()
                return RedirectResponse(url=f"/reset-password?email={encoded_email}&msg=wrong_code", status_code=303)

            encrypted_pw = hash_password(new_password)
            cur.execute("UPDATE users SET password = %s WHERE id = %s", (encrypted_pw, user_id))
            cur.execute("DELETE FROM password_resets WHERE user_id = %s", (user_id,))
            cur.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
            conn.commit()

    response = RedirectResponse(url="/login?msg=pw_reset_ok", status_code=303)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=is_https(request),
    )
    return response


# 12. 로그인 페이지
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, msg: str = ""):
    user = get_current_user(request)
    if user:
        return RedirectResponse(url="/mypage", status_code=303)

    notices = {
        "auth_required": ("", "로그인이 필요한 페이지입니다."),
        "pw_reset_ok": ("success", "비밀번호가 변경되었습니다. 새 비밀번호로 로그인해 주세요."),
    }
    notice_html = render_notice(msg, notices)
    content = f"""
        <h2>로그인</h2>
        {notice_html}
        <form action="/login" method="post">
            <input type="text" name="username" placeholder="아이디" required>
            <input type="password" name="password" placeholder="비밀번호" required>
            <button type="submit">로그인</button>
        </form>
        <p class="auth-links">
            <a href="/find-id">아이디 찾기</a> |
            <a href="/forgot-password">비밀번호 재설정</a>
        </p>
    """
    return render_page("로그인", content, user=None)


# 13. 로그인 처리 (성공 시 DB 세션 생성 + 쿠키 발급 + /mypage 이동)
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
                token = create_session_token(cur, user[0])
                conn.commit()

                response = RedirectResponse(url="/mypage", status_code=303)
                attach_session_cookie(response, request, token)
                return response

    content = """
        <h2>❌ 로그인 실패</h2>
        <p>아이디 또는 비밀번호가 일치하지 않습니다.</p>
        <p class="auth-links">
            <a href="/login">다시 시도하기</a> |
            <a href="/forgot-password">비밀번호 재설정</a>
        </p>
    """
    return HTMLResponse(
        render_page("로그인 실패", content, user=None, center=True),
        status_code=401,
    )


# 14. 로그아웃 처리 (DB 세션 삭제 + 쿠키 삭제)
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


# 15. 마이페이지 (로그인 전용 화면)
@app.get("/mypage", response_class=HTMLResponse)
def mypage(request: Request, msg: str = ""):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)

    safe_username = html.escape(user["username"])
    safe_email = html.escape(user["email"])

    notice_html = render_notice(
        msg, {"verified": ("success", "🎉 이메일 인증이 완료되었습니다!")}
    )

    if user["is_verified"]:
        verify_badge = '<span class="badge-ok">✅ 인증 완료</span>'
        verify_action = ""
        card_html = f"""
            <div class="secret-card verified">
                <b>🔓 인증 회원 전용 공간</b><br>
                이메일 인증까지 마친 <b>{safe_username}</b>님에게만 보이는 화면입니다.
            </div>
        """
    else:
        verify_badge = '<span class="badge-warn">⚠️ 미인증</span>'
        verify_action = '<a href="/verify" class="btn-link">이메일 인증하러 가기</a>'
        card_html = f"""
            <div class="secret-card">
                <b>🔒 로그인 전용 공간</b><br>
                로그인은 완료되었습니다. 이메일 인증을 마치면 정식 인증 회원 배지가 활성화됩니다.
            </div>
        """

    content = f"""
        <h2>👤 마이페이지</h2>
        {notice_html}
        <div class="info-row"><b>회원 번호:</b> {user["id"]}</div>
        <div class="info-row"><b>아이디:</b> {safe_username}</div>
        <div class="info-row"><b>이메일:</b> {safe_email}</div>
        <div class="info-row"><b>이메일 인증:</b> {verify_badge}</div>
        {verify_action}
        {card_html}
        <form action="/logout" method="post">
            <button type="submit" class="danger">로그아웃</button>
        </form>
    """
    return render_page("마이페이지", content, user=user)


# 16. 회원 목록 페이지 (로그인 전용)
@app.get("/users", response_class=HTMLResponse)
def user_list(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login?msg=auth_required", status_code=303)

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, email, is_verified FROM users ORDER BY id DESC")
            rows = cur.fetchall()

    table_rows_list = []
    for r in rows:
        badge = (
            '<span class="badge-ok">완료</span>'
            if r[3]
            else '<span class="badge-warn">미인증</span>'
        )
        table_rows_list.append(
            f"<tr><td>{r[0]}</td><td>{html.escape(r[1])}</td><td>{html.escape(r[2])}</td><td>{badge}</td></tr>"
        )
    table_rows = "".join(table_rows_list)

    content = f"""
        <h2>가입된 회원 목록 ({len(rows)}명)</h2>
        <table>
            <tr><th>번호</th><th>아이디</th><th>이메일</th><th>인증</th></tr>
            {table_rows}
        </table>
    """
    return render_page("회원 목록", content, user=user, wide=True)