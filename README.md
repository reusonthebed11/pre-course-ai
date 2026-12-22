# pre-course-ai

미래융합교육원 [KDT] 커스텀 LLM·RAG 기반 AI 어플리케이션 개발자 과정 개강 전 사전 학습 저장소입니다.

## 👋 자기소개
- 네트워크 및 통신실 유지보수 경력을 바탕으로 AI 인프라/LLM 개발자로 전환을 준비하고 있습니다.
- 문법만 보지 않고 직접 만들고 배포하며 익히는 것을 목표로 합니다.

## 📁 결과물 목록
- [x] **[01-signup-web/](./01-signup-web/)** - 회원가입 및 로그인 웹서비스 (FastAPI + Neon PostgreSQL + Vercel 배포) — [🔗 배포 사이트 바로가기](https://pre-course-ai.vercel.app/)
- [ ] `02-ko-pl-translator/` - 한국어↔폴란드어 번역기 (Hugging Face + Gradio) *(예정)*
- [ ] `03-doc-search/` - 미니 문서 검색기 (벡터 임베딩 + 코사인 유사도) *(예정)*

## 📝 학습 일지
- **2026-12-21**
  - GitHub 저장소 생성 및 VS Code 연동 완료
  - `01-signup-web` FastAPI 회원가입·로그인 웹서비스 구현 (PBKDF2-SHA256 비밀번호 암호화, Neon DB 연동) 및 Vercel 배포 완료
  - 프로그래머스 파이썬 입문 강의 학습 시작 (파트 01 완료)
 
  - **2026-12-22**
  - `01-signup-web` 세션 기반 인증 구현 (`sessions` 테이블, `HttpOnly` 쿠키, `/mypage`·`/users` 비로그인 접근 차단, `POST /logout`)
  - Gmail SMTP(앱 비밀번호) 연동 및 이메일 6자리 코드 인증 구현 (`email_verifications` 테이블, 10분 만료, 60초 재발송 제한)
  - 아이디 찾기(`/find-id`) 및 비밀번호 재설정(`/forgot-password`, `/reset-password`) 구현 (5회 오입력 시 코드 폐기, 재설정 시 기존 세션 전체 삭제)
  - 로컬 환경에서 회원가입·인증·복구 흐름 테스트 및 GitHub 푸시
  - Vercel 환경변수(`GMAIL_USER`, `GMAIL_APP_PASSWORD`) 등록 및 오타(`GAMIL_APP_PASSWORD`) 수정 후 배포 사이트 메일 발송 연동 확인
  - 트러블슈팅: 터미널 경로·가상환경(`venv`) 미활성화 오류 해결, 환경변수 반영 대기 및 배포 환경 재설정 코드 발송 확인
  - 프로그래머스 파이썬 입문 2부 수강 (변수·자료형, 문자열 연결, 산술 연산자, 숫자·문자열 변환 디버깅)