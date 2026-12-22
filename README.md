# sec-trend

[![test](https://github.com/dev-c2m/sec-trend/actions/workflows/test.yml/badge.svg)](https://github.com/dev-c2m/sec-trend/actions/workflows/test.yml) ![Python](https://img.shields.io/badge/python-3.11%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green)

쓰고 있는 모듈(nginx, php, modsecurity 등)을 등록해 두면, 새 CVE 가 나오거나 위험도가 오를 때 Slack·Discord 웹훅으로 알려주는 도구입니다. 내 PC 나 서버에서 직접 실행하며, 가입이나 API 키 없이 바로 쓸 수 있습니다.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/cve-dark.png">
  <img src="docs/images/cve-light.png" alt="CVE 화면: 관심 모듈, 위험도 순 CVE 목록, 선택한 CVE 의 상세 정보">
</picture>

- **급한 것부터**: CVSS 점수만 보지 않고 실제 악용 여부(CISA KEV), 악용 확률(EPSS), 공개 공격 코드(PoC)를 함께 봐서 S·A·B·C 로 나눕니다.
- **내 버전만**: 쓰는 버전을 적으면 그 버전에 영향 있는 CVE 만 보여줍니다.
- **설치할 것 없음**: Python 만 있으면 됩니다. 추가 패키지나 빌드가 필요 없습니다.
- **보안 뉴스**: 국내·해외 매체 12곳의 소식을 90일 동안 쌓아 두고 날짜별로 보거나 검색합니다.
- **한국어 리포트**: [Claude Code](https://claude.com/claude-code) 를 쓴다면 뉴스와 CVE 를 한국어 문서로 정리할 수 있습니다 (선택).

## 시작하기

[Python 3.11 이상](https://www.python.org/downloads/)이 필요합니다. 아래처럼 받거나, 위쪽 `Code` → `Download ZIP` 으로 받아 압축을 풉니다.

```bash
git clone https://github.com/dev-c2m/sec-trend.git
cd sec-trend
```

| Windows | Linux·macOS |
|---|---|
| `start-web.bat` 더블클릭 | `sh start-web.sh` |

브라우저에 `http://127.0.0.1:8765` 가 열리면:

1. 쓰고 있는 모듈을 고릅니다. 목록에 없으면 `다른 모듈 찾기` 에서 이름으로 찾습니다.
2. 최근 1년 CVE 를 받습니다. 모듈마다 30초쯤 걸립니다.
3. **알림** 화면에 웹훅 주소를 추가하고 `테스트 보내기` 를 누르면 상황별 예시 알림이 한 번에 옵니다.

웹훅 주소는 [Slack](https://api.slack.com/messaging/webhooks) 은 Incoming Webhooks 앱에서, [Discord](https://support.discord.com/hc/en-us/articles/228383668) 는 채널 설정의 연동 메뉴에서 만듭니다. 그 밖의 주소에는 JSON 을 보냅니다.

## 알림

2시간마다(**설정** 화면에서 변경) 확인하고, 다음 경우에 보냅니다. **알림** 화면에서 상황마다 켜고 끌 수 있고, 몇 등급부터 알릴지(기본 B 이상)는 모듈마다 정할 수 있습니다.

| 상황 | 보내는 때 |
|---|---|
| 새 CVE | 모듈을 등록한 뒤 새 CVE 가 나왔을 때 |
| 등급 상승 | 점수가 나오거나 악용 확률이 올라 등급이 높아졌을 때 |
| 실제 악용 확인 | 실제 공격에 쓰였다고 확인됐을 때 (오래된 CVE 포함) |
| PoC 첫 공개 | 공격 코드가 처음 공개됐을 때 (등급이 그대로여도) |

같은 소식을 두 번 알리지 않으며, 등록할 때 이미 나와 있던 CVE 는 알리지 않습니다. 알아둘 점:

- 아직 점수가 없는 CVE 는 C 등급입니다. B 이상만 받으면 심각한 CVE 도 점수가 나온 뒤에야 알림이 옵니다.
- NVD 가 자동 요청을 [2시간에 한 번 이하](https://nvd.nist.gov/developers/api-workflows)로 권장해 그보다 짧게는 정할 수 없습니다. 급하면 왼쪽 아래 새로고침 버튼으로 바로 확인하세요.
- PoC 는 6시간마다 찾아봅니다. [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) 와 NVD 링크를 쓰므로 늦거나 빠질 수 있습니다. 가짜나 악성코드가 섞인 것도 있으니 확인 없이 실행하지 마세요.

**프로그램이 켜져 있을 때만 알림이 갑니다.** 꺼져 있던 동안 나온 CVE 는 다시 켤 때 한꺼번에 알려줍니다. 자동으로 켜거나 서버에 두는 방법은 [계속 켜 두기](docs/always-on.md)를 보세요.

## 데이터와 보안

- 등록한 모듈, 버전, 웹훅 주소와 받은 CVE·뉴스는 내 컴퓨터의 `output/web/sec-trend.db` 에만 저장됩니다. 옮기거나 백업할 때는 프로그램을 끄고 `output/web/` 폴더를 복사하세요.
- 외부로는 NVD 에 모듈 이름을, EPSS(FIRST)와 GitHub 에 CVE 번호를 조회하고, 등록한 웹훅에 알림을 보냅니다. 버전은 웹훅 알림에만 들어갑니다.
- 로그인 기능이 없어 화면은 실행한 컴퓨터 안에서만 열립니다. 외부에 공개하지 마세요.
- 웹훅 주소(`output/web/`)와 NVD API 키(`.env`)는 암호화하지 않고 저장합니다. 두 가지 모두 다른 사람과 공유하지 마세요.

## Claude Code 명령어 (선택)

Claude Code 에서 이 폴더를 열면 아래 명령어로 한국어 리포트(md)를 만들 수 있습니다. 웹 화면과는 따로 동작하며, 관심 모듈도 `config/watchlist.toml` 에서 따로 정합니다. `/secnews` 로 만든 정리본은 웹의 뉴스 화면에서도 볼 수 있습니다.

### 보안 뉴스

```
/secnews              # 최근 24시간
/secnews 3d           # 최근 3일
/secnews 1w new       # 최근 1주 중 오늘 처음 본 기사만
```

### CVE

```
/cve                  # watchlist 에 등록한 모듈 전부 (기본: nginx, php, opnsense)
/cve nginx            # nginx 의 고위험·최신 CVE Top 20
/cve nginx 1.30.5     # nginx 1.30.5 에 영향 있는 CVE 만
/cve php days=90      # 최근 90일로 기간 고정
/cve all              # 최근 30일 전체 CVE 중 고위험 목록
```

결과는 `output/news/`, `output/cve/` 폴더에 md 파일로 저장됩니다.

## 결과 예시

- [보안 뉴스 다이제스트 (2026-10-31)](examples/secnews-2026-10-31.md)
- [CVE 리포트: nginx (2026-10-31)](examples/cve-nginx-2026-10-31.md)

## 리포트 읽는 법

### 보안 뉴스 카테고리

| 카테고리 | 내용 |
|---|---|
| 침해사고·유출 | 해킹 피해, 개인정보 유출 |
| 위협 동향 | 랜섬웨어 조직, APT, 피싱·악성코드 캠페인 |
| 취약점·패치 | 제로데이, 긴급 패치, 보안 업데이트 권고 |
| 솔루션·제품 | 신규 보안 제품·기능, 오픈소스 도구 |
| 정책·업계 | 규제, 수사·판결, 인수합병, 투자 |

여러 매체가 다룬 소식일수록 위에 놓이며, 해외 기사는 한국어로 번역해 요약합니다.

### CVE 위험도 등급

| 등급 | 의미 | 조건 |
|---|---|---|
| **S** | 실제 악용 중 | CISA KEV 등재, 또는 CISA 가 실제 악용을 확인 |
| **A** | 악용 가능성 높음 | 악용 확률(EPSS) 10% 이상, 또는 CVSS 9.0 이상이면서 공개 공격 코드(PoC) 있음 |
| **B** | 심각도 높음 | CVSS 7.0 이상 |
| **C** | 그 외 | |

결과는 참고용입니다. NVD 등록이 늦거나 제품명이 다르게 적힌 CVE 는 빠질 수 있으니, 패치·대응 여부는 링크된 벤더 권고문으로 확인해 주세요.

## 설정

`config/` 폴더의 파일을 수정해 바꿀 수 있습니다.

| 파일 | 내용 |
|---|---|
| `sources.toml` | 뉴스를 가져올 매체 목록 |
| `modules.toml` | `/cve` 로 조회할 수 있는 모듈 목록 |
| `watchlist.toml` | 인자 없이 `/cve` 를 실행했을 때 점검할 모듈과 버전 |
| `scoring.toml` | 등급 기준값, 결과 개수 |

### 모듈 추가

웹에서는 화면에서 바로 찾아 등록하면 됩니다. `/cve tomcat` 처럼 명령어에서도 쓰려면 `modules.toml` 에 아래처럼 추가합니다.

```toml
[modules.tomcat]
keyword = "tomcat"
cpes = ["apache:tomcat"]
products = ["apache tomcat"]
```

`cpes` 는 NVD 가 제품을 구분하는 이름(`제조사:제품`)입니다. [NVD CPE 검색](https://nvd.nist.gov/products/cpe/search)에서 찾을 수 있습니다.

### NVD 와 API 키 (선택)

CVE 목록, 설명, CVSS 점수, 영향 버전을 미국 NIST 의 취약점 데이터베이스인 [NVD](https://nvd.nist.gov/) 에서 받아 옵니다.

NVD 는 **API 키 없이 사용할 수 있습니다.** 다만 키가 없으면 요청 속도가 제한되어 처음 조회할 때 시간이 걸립니다. 같은 날 다시 조회하면 저장해 둔 결과를 써서 몇 초 안에 끝납니다.

| 작업 | 키 없음 (처음) | 키 있음 (처음) | 같은 날 다시 |
|---|---|---|---|
| `/cve nginx` | 약 30초 | 약 5초 | 몇 초 |
| `/cve` (watchlist 3개) | 약 3분 | 약 30초 | 몇 초 |
| `/cve all` | 약 2분 | 약 1분 | 몇 초 |

속도를 높이고 싶다면 키를 [무료로 발급](https://nvd.nist.gov/developers/request-an-api-key)받아 웹의 **설정** 화면에 넣습니다. 맞는 키인지 확인한 뒤 프로젝트 폴더의 `.env` 파일에 저장하고 바로 적용하며, `/cve` 명령어도 같은 키를 씁니다. 웹을 쓰지 않는다면 `.env` 파일에 `NVD_API_KEY=발급받은키` 로 직접 적어도 됩니다. 키가 있어도 없어도 결과는 같습니다.

## 문제가 생기면

| 증상 | 해결 |
|---|---|
| `Python 3.11 이상이 필요합니다` | 새 버전을 설치하고 창을 다시 엽니다 |
| `포트를 이미 쓰고 있습니다` | 이미 켜져 있을 수 있습니다. 아니라면 `python -m pipeline.web --open --port 8766` |
| 모듈이 `수집 중` 에서 오래 멈춤 | NVD 응답이 느린 경우입니다. **설정** 화면에 API 키를 넣으면 빨라집니다 |
| CVE 가 하나도 안 나옴 | 모듈을 삭제하고 `+` 로 다시 등록하면서 제품을 다르게 골라 보세요 |
| 모두 지우고 처음부터 | 프로그램을 끄고 `output/web/` 폴더를 삭제합니다 |

버그나 제안은 [Issues](https://github.com/dev-c2m/sec-trend/issues) 에 남겨 주세요. 웹훅 주소가 보이는 화면은 가리고 올려 주세요.

## 라이선스

[MIT](LICENSE). 함께 들어 있는 글꼴 Pretendard 는 [SIL OFL 1.1](pipeline/web/static/fonts/LICENSE.txt) 을 따릅니다.

This product uses the NVD API but is not endorsed or certified by the NVD. CVE 데이터는 NVD, CISA KEV, [FIRST EPSS](https://www.first.org/epss/), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) 에서 가져옵니다.
