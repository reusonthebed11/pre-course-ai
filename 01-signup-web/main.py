import os
import hashlib
import secrets
import psycopg
from dotenv import load_dotenv
from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse

load_dotenv()
DATABASE_URL = os.getenv("DATABASE_URL")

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

# 공통 상단 메뉴 및 스타일
COMMON_STYLE = """
<style>
    body { font-family: sans-serif; display: flex; flex-direction: column; align-items: center; margin-top: 50px; background: #f5f5f5; }
    nav { margin-bottom: 20px; }
    nav a { margin: 0 12px; text-decoration: none; color: #007bff; font-weight: bold; }
    .box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 320px; }
    .wide-box { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); width: 500px; }
    input { width: 100%; padding: 10px; margin: 8px 0; box-sizing: border-box; }
    button { width: 100%; padding: 10px; background: #007bff; color: white; border: none; border-radius: 5px; cursor: pointer; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; }
    th, td { border-bottom: 1px solid #ddd; padding: 10px; text-align: left; }
    th { background: #f8f9fa; }
</style>
<nav>
    <a href="/">회원가입</a> |
    <a href="/login">로그인</a> |
    <a href="/users">회원 목록</a>
</nav>
"""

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
    conn.commit()

# 1. 회원가입 페이지
@app.get("/", response_class=HTMLResponse)
def signup_page():
    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head><meta charset="UTF-8"><title>회원가입</title></head>
    <body>
        {COMMON_STYLE}
        <div class="box">
            <h2>회원가입</h2>
            <form action="/signup" method="post">
                <input type="text" name="username" placeholder="아이디" required>
                <input type="email" name="email" placeholder="이메일" required>
                <input type="password" name="password" placeholder="비밀번호" required>
                <button type="submit">가입하기</button>
            </form>
        </div>
    </body>
    </html>
    """

# 2. 회원가입 처리 (비밀번호 암호화 저장)
@app.post("/signup", response_class=HTMLResponse)
def signup(username: str = Form(...), email: str = Form(...), password: str = Form(...)):
    encrypted_pw = hash_password(password)
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",
                (username, email, encrypted_pw)
            )
            cur.execute("SELECT COUNT(*) FROM users")
            total_users = cur.fetchone()[0]
        conn.commit()

    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head><meta charset="UTF-8"><title>가입 완료</title></head>
    <body>
        {COMMON_STYLE}
        <div class="box" style="text-align: center;">
            <h2>🎉 {username}님 가입 완료!</h2>
            <p>이메일: {email}</p>
            <p>비밀번호가 안전하게 암호화되어 저장되었습니다.</p>
            <p>현재 DB 총 가입자 수: {total_users}명</p>
        </div>
    </body>
    </html>
    """

# 3. 로그인 페이지
@app.get("/login", response_class=HTMLResponse)
def login_page():
    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head><meta charset="UTF-8"><title>로그인</title></head>
    <body>
        {COMMON_STYLE}
        <div class="box">
            <h2>로그인</h2>
            <form action="/login" method="post">
                <input type="text" name="username" placeholder="아이디" required>
                <input type="password" name="password" placeholder="비밀번호" required>
                <button type="submit">로그인</button>
            </form>
        </div>
    </body>
    </html>
    """

# 4. 로그인 처리
@app.post("/login", response_class=HTMLResponse)
def login(username: str = Form(...), password: str = Form(...)):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT email, password FROM users WHERE username = %s", (username,))
            user = cur.fetchone()

    if user and verify_password(password, user[1]):
        message = f"<h2>✅ {username}님, 로그인 성공!</h2><p>이메일: {user[0]}</p>"
    else:
        message = "<h2>❌ 로그인 실패</h2><p>아이디 또는 비밀번호가 일치하지 않습니다.</p>"

    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head><meta charset="UTF-8"><title>로그인 결과</title></head>
    <body>
        {COMMON_STYLE}
        <div class="box" style="text-align: center;">
            {message}
        </div>
    </body>
    </html>
    """

# 5. 회원 목록 페이지
@app.get("/users", response_class=HTMLResponse)
def user_list():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, username, email FROM users ORDER BY id DESC")
            rows = cur.fetchall()

    table_rows = "".join(
        f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td></tr>" for r in rows
    )

    return f"""
    <!DOCTYPE html>
    <html lang="ko">
    <head><meta charset="UTF-8"><title>회원 목록</title></head>
    <body>
        {COMMON_STYLE}
        <div class="wide-box">
            <h2>가입된 회원 목록 ({len(rows)}명)</h2>
            <table>
                <tr><th>번호</th><th>아이디</th><th>이메일</th></tr>
                {table_rows}
            </table>
        </div>
    </body>
    </html>
    """