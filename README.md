# 나의 헌혈 일기

헌혈 기록·검사 결과·사진을 **기기 안에서 암호화**해 보관하는 개인 헌혈 일기입니다.
서버(Supabase)에는 암호문만 저장되어 운영자도 내용을 볼 수 없습니다.

## 폴더
| 경로 | 내용 |
|---|---|
| `site/` | 실제 사이트 (GitHub Pages로 배포) |
| `supabase/schema.sql` | 데이터베이스 표와 접근 규칙 (한 번만 실행) |
| `supabase/unlock.sql` | 계정 PIN·질문으로 새 기기 열기 (schema.sql 다음에 한 번 실행) |
| `.github/workflows/deploy.yml` | 올릴 때마다 자동 배포 + 글자 인식 엔진(tesseract.js 5.1.1) 추가 |

## 처음 한 번 설정 (약 20분)

### 1. Supabase — 표 만들기
1. Supabase 프로젝트 → **SQL Editor** → New query
2. `supabase/schema.sql` 내용을 붙여 넣고 **Run**
3. **Authentication → Sign In / Providers**
   - **Email**, **Phone** 끄기, Anonymous sign-ins 꺼져 있는지 확인 (Google 로그인만 씀. 표 규칙도 Google 계정만 저장할 수 있게 막아 둠)

### 2. Google — 로그인 키 만들기
1. https://console.cloud.google.com → 새 프로젝트
2. **API 및 서비스 → OAuth 동의 화면**: 외부(External), 앱 이름 `나의 헌혈 일기`, 지원 이메일 입력
   - 범위(scope)는 기본(email, profile, openid)만. **로고는 올리지 마세요** (올리면 Google 심사 대기)
   - 마지막에 **앱 게시(프로덕션으로 푸시)** — 안 하면 등록한 테스트 사용자만 로그인됨
3. **사용자 인증 정보 → OAuth 클라이언트 ID → 웹 애플리케이션**
   - 승인된 리디렉션 URI: `https://jnipwaxqsignewdrqxhp.supabase.co/auth/v1/callback`
4. 나온 **클라이언트 ID / 보안 비밀**을 Supabase **Authentication → Providers → Google**에 넣고 켜기

### 3. GitHub — 사이트 올리기
> **보안상 중요:** 같은 `아이디.github.io` 주소 아래의 다른 사이트는 이 앱과 같은 "출처"로 취급되어 기기에 저장된 잠금 정보에 접근할 수 있습니다.
> 그래서 **이 앱만 올리는 전용 조직(Organization)**을 만드는 것을 권장합니다.
> 이 앱: 조직 `MyBloodDonorDiary` → 저장소 `MyBloodDonorDiary.github.io` → 주소 `https://myblooddonordiary.github.io/`
> (GitHub 오른쪽 위 + → New organization → Free. 개인 계정 아래 다른 GitHub Pages 사이트가 없다면 개인 계정도 괜찮습니다.)

1. 위 전용 조직에서 새 저장소 만들기 (Public)
2. 이 폴더의 파일을 모두 올리기 (Add file → Upload files)
   - `.github` 폴더가 안 보이면: Add file → **Create new file** → 이름에 `.github/workflows/deploy.yml` 입력 → 내용 붙여 넣기
3. **Settings → Pages → Source: GitHub Actions**
4. **Actions** 탭에서 Deploy가 초록색이 되면 완료 → 주소: `https://myblooddonordiary.github.io/`

### 4. Supabase — 사이트 주소 등록
**Authentication → URL Configuration**
- Site URL: `https://myblooddonordiary.github.io/`
- Redirect URLs: **같은 주소 하나만** 정확히 추가. `*`가 들어간 주소(예: `https://*.github.io/**`)는 절대 넣지 마세요 — 다른 사이트가 로그인 코드를 가로챌 수 있습니다.

## 기존 claude.ai 링크에서 옮기기
1. 옛 링크에서 **설정 → 기기와 백업 → 백업 만들기** (백업 비밀번호 정하기)
2. 새 주소에서 시작 → **설정 → 백업 불러오기**에 그 파일과 비밀번호

## 보안 설계 요약
- 기록·사진: 기기에서 AES-256-GCM 암호화 → 서버엔 `{iv, ct}`와 무작위 id만
- 데이터 키: PIN·질문 답(기기 키와 이중 잠금, 기기에만) / 복구 코드(서버에 암호화 보관)
- 서버 접근: Google 로그인(PKCE) + 행 단위 보안(RLS)으로 자기 행만 읽기·쓰기
- 계정당 한도: 사진 100장, 기록 3,000건 (무료 DB 500MB 보호)
- 다른 도메인 스크립트 없음 (CSP: `script-src 'self'`), 다른 사이트 안에 넣으면 실행 거부
- 결과지 사진 읽기·증명서 PDF 읽기: 기기 안에서, 저장소·키에 접근할 수 없는 격리 프레임(sandbox)에서 실행. 사진은 저장·전송하지 않음
- 기록은 1KB 단위로 채워 암호화해 크기로 내용을 짐작하기 어렵게 함
- 다른 탭에서 로그아웃하면 모든 탭이 함께 잠김, 로그아웃 시 서버의 로그인 토큰도 폐기
- '계정 기록까지 모두 지우기'는 기록과 로그인 계정 정보까지 서버에서 삭제
- publishable 키는 공개용이라 코드에 있어도 됩니다. **service_role 키는 절대 코드·채팅에 넣지 마세요.**

## 운영자 유의사항
- 헌혈·검사 기록은 개인정보보호법상 **민감정보**입니다. 다른 사람에게 공개 서비스로 제공하면 개인정보 처리방침 공개, 민감정보 별도 동의, 안전성 확보조치 의무가 생깁니다. 앱 안 동의 화면이 기본 고지를 하지만, 규모가 커지면 전문가 검토를 받으세요.
- Supabase 프로젝트 지역이 서울이 아니면 `site/app.js`의 `region: "도쿄 리전(일본)"`을 실제 지역에 맞게 바꾸세요 (현재 프로젝트는 도쿄).
- 무료 Supabase 프로젝트는 1주일 동안 접속이 없으면 일시 정지될 수 있습니다(대시보드에서 다시 켜기).
