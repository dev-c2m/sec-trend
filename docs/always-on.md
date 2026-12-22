# 계속 켜 두기

알림은 프로그램이 켜져 있을 때만 갑니다. 아래에서 환경에 맞는 방법 하나를 고르세요.

## Windows: 로그인할 때 자동으로 켜기

1. `Win + R` 을 누르고 `shell:startup` 을 입력합니다.
2. 열린 폴더에 `start-web.bat` 의 **바로 가기**를 만들어 넣습니다. 파일을 복사하면 동작하지 않습니다.

## Linux: systemd 로 계속 켜 두기

`~/.config/systemd/user/sec-trend.service` 를 만듭니다. `WorkingDirectory` 는 받은 폴더로 바꾸세요.

```ini
[Unit]
Description=sec-trend

[Service]
WorkingDirectory=%h/sec-trend
ExecStart=/usr/bin/python3 -u -m pipeline.web
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now sec-trend
loginctl enable-linger "$USER"          # 로그아웃해도 계속 켜 둔다
journalctl --user -u sec-trend -f       # 동작 확인
```

## Linux·macOS: cron 으로 두 시간마다 확인하기

화면이 필요할 때만 켜고, 확인과 알림은 cron 에 맡기는 방법입니다. 먼저 화면에서 모듈과 웹훅을 등록해 두세요. NVD 권장에 따라 두 시간보다 자주 돌리지 마세요.

```cron
0 */2 * * * cd "$HOME/sec-trend" && python3 -m pipeline.web --once >> output/web/cron.log 2>&1
```

## 다른 PC 에서 서버의 화면 보기

로그인 기능이 없어 화면은 실행한 컴퓨터 안(127.0.0.1)에서만 열립니다. 서버에 두었다면 SSH 로 연결한 뒤 내 PC 브라우저에서 `http://127.0.0.1:8765` 를 여세요. 포트 번호는 양쪽이 같아야 합니다.

```bash
ssh -L 8765:127.0.0.1:8765 사용자@서버
```

리버스 프록시로 외부에 공개하지 마세요. 누구나 모듈과 웹훅을 바꿀 수 있고, 어떤 제품을 쓰는지도 드러납니다.
