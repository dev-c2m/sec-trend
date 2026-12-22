# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

보안 트렌드 수집 도구. 세 가지를 한다.

1. **보안 뉴스** — 국내·해외 보안 매체 RSS 를 수집해 같은 사건을 묶고, 카테고리별 한국어 다이제스트를 만든다.
2. **CVE** — NVD·CISA KEV·FIRST EPSS·PoC-in-GitHub 를 조합해 위험도 등급(S/A/B/C)을 매기고, 모듈(nginx, php, opnsense 등)별 고위험·최신순 Top 20 을 정리한다.
3. **웹 화면·웹훅** — 관심 모듈을 등록해 두면 주기적으로 확인해 화면에 보여주고, 새 CVE 와 등급 상승을 웹훅으로 알린다.

Python 수집기가 `output/` 에 JSON 을 만들고, Claude 명령어(`/secnews`, `/cve`)가 그 JSON 을 읽어 md 로 정리한다.
수집기 런타임은 Python stdlib 만 사용한다 (pytest 는 테스트용).

## Commands

```bash
# 테스트
python -m pytest pipeline/tests -v

# 보안 뉴스 수집 (기본 최근 24시간)
python -m pipeline.collect_news --since 24h

# CVE 수집
python -m pipeline.collect_cve                       # watchlist 전체
python -m pipeline.collect_cve --module nginx        # 모듈 하나
python -m pipeline.collect_cve --module nginx --version 1.24.0
python -m pipeline.collect_cve --all                 # 전체 CVE Top 20

# 웹 화면 (http://127.0.0.1:8765)
python -m pipeline.web --open
python -m pipeline.web --once                        # 한 번 확인하고 알림만 보낸다
```

## 구조

- `config/sources.toml` — 뉴스 RSS 목록
- `config/modules.toml` — 모듈 → CPE·제품명 매칭 규칙, 하위 구성요소
- `config/watchlist.toml` — 인자 없는 `/cve` 가 점검할 모듈
- `config/scoring.toml` — 등급 기준값, Top N, 기간 자동 확장 단계
- `pipeline/collectors/` — rss, nvd, kev, epss, poc 수집기
- `pipeline/matching.py` — CVE ↔ 모듈 매칭, 버전 해당 여부
- `pipeline/scoring.py` — S/A/B/C 등급
- `pipeline/web/` — 웹 화면. `sync.py`(주기 확인·알림 판단), `webhook.py`(전송), `store.py`(SQLite), `server.py`(HTTP API), `static/`(빌드 없는 HTML·CSS·JS)
- `output/web/` — 웹이 쓰는 DB(모듈, CVE, 알림, 뉴스). 웹훅 주소가 들어 있다 (gitignore)
- `output/news/`, `output/cve/` — 결과 JSON·md (gitignore, 로컬 전용)
- `examples/` — README 에서 링크하는 결과 예시 md

## 커밋

[Conventional Commits](https://www.conventionalcommits.org/ko/v1.0.0/) 형식, 설명은 한국어로 쓴다.
예: `feat(cve): 등급 내 정렬 추가`, `fix(news): 상투 문구 제거`, `docs: README 설치 방법 보완`
scope 는 `news`, `cve`, `web`, `commands`, `config` 중에서 고른다.

## 주의사항

- 런타임에 외부 라이브러리를 추가하지 않는다. stdlib 만 사용한다.
- 테스트는 외부 API 를 호출하지 않는다. fetch 함수를 주입하거나 monkeypatch 로 대체한다.
- md 를 만들 때 JSON 에 없는 점수·날짜·피해 규모를 지어내지 않는다. 값이 없으면 `-` 로 둔다.
- 뉴스는 RSS 요약만 근거로 새로 써서 요약한다. 기사 본문을 그대로 옮기지 않는다.
- 등급 기준을 바꿀 때는 `config/scoring.toml` 과 `/cve` 명령어의 "등급 기준" 표를 함께 맞춘다.
- NVD API 키는 환경변수 `NVD_API_KEY` 또는 gitignore 된 `.env` 로만 읽는다. 웹 설정 화면도 `.env` 에 저장한다(DB 에 넣지 않는다). 환경변수가 있으면 화면에서 바꿀 수 없다. 키를 커밋하지 않고, API 응답에는 끝 4자리만 내보낸다.
- NVD 응답은 `output/cache/nvd/` 에 6시간 캐시된다 (조회 기간을 UTC 하루 단위로 맞춰 캐시 키를 고정). `--no-cache` 로 우회.
- 테스트는 `conftest.py` 가 `urllib.request.urlopen` 을 막는다. 기본 인자에 수집 함수를 직접 넣지 말고 호출 시점에 찾는다 (monkeypatch 가 먹히도록).
- 웹 서버는 로그인이 없어 127.0.0.1 에만 연다. `server.py` 의 Host·Origin·Content-Type 검사를 빼지 않는다.
- 웹훅 주소는 비밀번호로 다룬다. API 응답·로그·오류 문구에 그대로 내보내지 않는다.
- 화면에 외부 데이터를 넣을 때 `innerHTML` 을 쓰지 않는다. `app.js` 의 `h()` 를 쓴다.
- 공개 저장소다. 처음 받은 사람이 README 만 보고 쓸 수 있어야 하며, Windows·Linux·macOS 에서 모두 돌아가야 한다 (`.github/workflows/test.yml`).
- 웹 화면은 PC 전용이다. 휴대폰 대응은 하지 않고, 창을 화면 절반(약 680px)으로 줄인 경우까지만 본다.
- 화면 디자인 원칙: 색은 위험 등급(S·A·B·C)에만 쓴다. 자주 하는 동작(목록 이동, 필터, 화면 전환)에는 모션을 넣지 않고, 대화상자·서랍·토스트·누름 반응에만 `transform`·`opacity` 로 짧게 넣는다. `:hover` 는 `@media (hover: hover) and (pointer: fine)` 안에만 쓴다.
- `static/fonts/pretendard.woff2` 는 Pretendard 1.3.9 (SIL OFL 1.1, `LICENSE.txt` 동봉). 외부 CDN 을 쓰지 않는다 (CSP `default-src 'self'`).
- 알림 여부는 `sync.decide()` 한 곳에서 정한다. 등록 직후 첫 수집은 알리지 않고, `cves.notified_tier` 로 중복을 막는다. 알릴 상황(`webhook.KIND_LABEL`)은 전체 공통 설정 `alert_events`, 등급은 모듈별 `min_tier` 다.
- 웹은 뉴스를 묶지 않은 기사 그대로 DB 에 90일 쌓고(`sync.NEWS_KEEP_DAYS`), 하루·48시간 화면에서만 `collect_news.cluster()` 로 묶는다(긴 기간에 쓰면 상관없는 기사가 묶인다). `output/news/` 는 `/secnews` 의 결과라 웹이 읽기만 한다.
- 외부 서버에 부담을 주지 않는다. NVD 자동 확인은 2시간에 한 번 이하(`sync.INTERVALS`), PoC 는 같은 CVE 를 6시간 안에 다시 조회하지 않는다(`sync.POC_RECHECK`).
- 'PoC 첫 공개'는 전에 찾아봤을 때(`poc_checked_at`) 없던 CVE 에만 쓴다. `find_pocs` 는 조회에 실패한 CVE 를 결과에서 빼서 '없음'과 구분한다.
