"""웹 화면 진입점.

사용법 (프로젝트 루트에서):
    python -m pipeline.web              # http://127.0.0.1:8765
    python -m pipeline.web --open       # 브라우저까지 연다
    python -m pipeline.web --once       # 화면 없이 한 번 확인하고 알림을 보낸 뒤 끝낸다 (작업 스케줄러용)
"""
import argparse
import os
import webbrowser

from pipeline.collectors.nvd import NvdClient
from pipeline.common import load_env, utf8_stdout
from pipeline.web.server import Api, make_server
from pipeline.web.store import Store
from pipeline.web.sync import Worker


def main(argv=None) -> None:
    utf8_stdout()
    p = argparse.ArgumentParser(description="sec-trend 웹 화면과 CVE 웹훅 알림")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--open", action="store_true", help="브라우저를 연다")
    p.add_argument("--once", action="store_true", help="한 번만 확인하고 끝낸다")
    args = p.parse_args(argv)

    key_locked = "NVD_API_KEY" in os.environ  # .env 를 읽기 전에 봐야 구분할 수 있다
    load_env()
    store = Store()
    client = NvdClient()
    worker = Worker(store, client)
    if args.once:
        if not store.watches():
            print("[web] 등록한 모듈이 없습니다. python -m pipeline.web --open 으로 화면을 열어 먼저 등록해 주세요.")
        worker.run()
        return

    url = f"http://127.0.0.1:{args.port}"
    try:
        server = make_server(Api(store, worker, client, key_locked=key_locked), args.port)
    except OSError:
        print(f"[web] {args.port} 포트를 이미 쓰고 있습니다. 이미 실행 중이면 {url} 을 여세요. "
              "다른 포트로 띄우려면 --port 를 쓰세요.")
        if args.open:
            webbrowser.open(url)
        raise SystemExit(1)
    worker.start()
    print(f"[web] {url} (끝내려면 Ctrl+C)")
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[web] 종료합니다.")


if __name__ == "__main__":
    main()
