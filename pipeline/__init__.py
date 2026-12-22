import sys

# 다른 모듈을 불러오기 전에 확인한다. 3.10 이하에는 tomllib 이 없어 알아보기 어려운 오류가 난다.
if sys.version_info < (3, 11):
    raise SystemExit("sec-trend 는 Python 3.11 이상이 필요합니다. 지금 버전: %d.%d\n"
                     "https://www.python.org/downloads/ 에서 새 버전을 설치해 주세요." % sys.version_info[:2])
