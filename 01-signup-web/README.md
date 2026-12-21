# 01-signup-web (회원가입 및 로그인 웹서비스)

FastAPI와 PostgreSQL(Neon)을 연동하여 제작하고 Vercel로 배포한 웹 애플리케이션입니다.

## 🔗 배포 링크
- [웹사이트 바로가기]([https://pre-course-ai.vercel.app/])

## 🛠 사용 기술
- **Backend:** Python, FastAPI, Uvicorn
- **Database:** PostgreSQL (Neon Serverless)
- **Security:** PBKDF2-SHA256 + Salt 비밀번호 암호화
- **Deploy:** Vercel, GitHub

## ✨ 주요 기능
- 회원가입 및 비밀번호 암호화 저장
- 암호화된 비밀번호 검증 기반 로그인
- DB 연동 회원 목록 실시간 조회