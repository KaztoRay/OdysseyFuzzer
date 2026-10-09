# OdysseyFuzzer

[English](README.md) · **한국어** · [日本語](README.ja.md)

macOS XNU로 이어지는 IOKit 사용자 클라이언트, IOSurface API, kqueue 이벤트, Mach VM 호출, Mach 포트 메시지, AF_UNIX 소켓 작업을 퍼징합니다. 범용 퍼저는 서비스·오픈 타입을 선택해 `IOConnectCallMethod` 입력을 변이합니다. IOSurface 퍼저는 표면을 만들고 잠금, 평면 접근, 조회, 단건·일괄 속성 직렬화, Mach 포트 공유, 사용 횟수, purge 상태 전이를 시험합니다. kqueue 퍼저는 제한된 이벤트 등록·발생 순서를 변이합니다. Mach VM 퍼저는 자기 프로세스의 메모리 매핑 작업을 변이합니다. 실험 단계의 Mach 포트 퍼저는 자기 태스크에서 만든 포트의 메시지와 권한을 변이합니다. UNIX 소켓 퍼저는 파일 디스크립터 전달을 포함한 로컬 소켓 쌍 작업을 변이합니다. 별도의 ImageIO 퍼저는 사용자 공간의 이미지 디코딩을 대상으로 합니다. 코드 커버리지 대신 반환값과 관찰 가능한 동작을 블랙박스 피드백으로 사용합니다.

Apple Security Bounty의 분류 및 제출 증빙과의 관계는 [BOUNTY.md](BOUNTY.md)에 정리했습니다.
전용 Mac에서 측정한 실행 결과는 [RESULTS.md](RESULTS.md)에 기록합니다.
공개 취약점의 회귀 실행과 중복 제거 기준은 [known/README.ko.md](known/README.ko.md)에 정리했습니다.

## 빌드와 점검

macOS와 Xcode Command Line Tools가 필요합니다. 빌드, 점검, 재실행, 퍼징은 로컬 PC가 아닌 전용 테스트 Mac에 SSH로 접속해 실행하세요. 해당 Mac(macOS 27.0.1, 빌드 `26A434`)에서 실행 대상 11개 모두 빌드와 자체 검사를 통과했고 Python 단위 테스트 81개도 통과했습니다.

```sh
make test
./build/odyssey-fuzz list --class IOHIDSystem
./build/odyssey-fuzz scan --class IOHIDSystem --type-max 4
```

`list`는 일치하는 레지스트리 서비스를 출력합니다. `scan`은 각 서비스에 대해 0부터 지정한 오픈 타입까지 실제로 열 수 있는 조합을 `클래스<TAB>오픈 타입<TAB>레지스트리 이름` 형식으로 출력합니다. 스캔 자체도 사용자 클라이언트를 열기 때문에 테스트 장비에서 실행하세요.

## 퍼징

`scan`에서 얻은 조합으로 시작합니다. 예:

```sh
./build/odyssey-fuzz fuzz \
  --class IOHIDSystem --name IOHIDSystem --type 1 \
  --duration 3600 --workers 2 \
  --selector-max 256 --max-bytes 1024 --max-scalars 8 \
  --workdir runs/IOHIDSystem-1
```

기본 실행 시간은 60초, 워커는 1개입니다. `--iterations`로 호출 횟수도 제한할 수 있습니다. 셀렉터와 입력의 상한을 높이면 탐색 범위가 넓어지지만, 유효하지 않은 호출 비율도 늘어납니다. 먼저 짧은 실행에서 새로운 피드백이 나오는 범위를 확인한 뒤 조정하세요.

코퍼스는 `workdir/corpus/*.case`에 저장하고 다음 실행 때 자동으로 읽습니다. 각 사례에는 발견 당시의 반환 코드와 응답 크기도 저장됩니다. 이전 형식의 코퍼스도 읽을 수 있습니다. 각 워커의 직전 입력은 `pending-N.case`에 기록됩니다. 기본값 `--checkpoint-every 1`은 매 호출 전에 디스크 동기화를 수행해 패닉 직전 입력을 보존할 가능성을 높입니다. 처리량이 중요하면 값을 64 또는 256으로 올릴 수 있지만, 패닉으로 전원이 꺼지면 마지막 입력 기록이 유실될 수 있습니다. 저장된 입력은 다음과 같이 한 번 재실행합니다.

```sh
./build/odyssey-fuzz replay --class IOHIDSystem --type 1 \
  --case runs/IOHIDSystem-1/pending-0.case
```

`pending-N.case`는 정상 종료 뒤에도 남으므로, 그 파일만으로 패닉을 입증할 수는 없습니다. 실제 패닉 리포트, 발생 시각, 해당 입력의 반복 재현 결과를 함께 확인해야 합니다.

IOSurface의 구조화된 API 경로를 시험하려면 다음 명령을 사용합니다. 입력의 명시적 할당 크기와 보수적으로 계산한 행·평면·오프셋 크기는 각각 1 MiB를 넘지 않도록 제한합니다. 실제 IOSurface 할당에는 시스템 정렬과 내부 메타데이터가 더해질 수 있습니다.

```sh
./build/odyssey-surface fuzz --duration 3600 --workdir runs/IOSurface-structured
./build/odyssey-surface replay --case runs/IOSurface-structured/pending-surface-0.case
```

여러 프로세스로 실행하려면 `python3 scripts/surface-campaign.py --workers 2 --duration 300`을 사용합니다. 워커별 마지막 입력을 별도 파일에 남기고 코퍼스 디렉터리를 공유합니다. 이전 IOSurface 코퍼스 중 현재 크기 제한을 통과하는 입력은 시작 시 한 번 재실행해 성공 여부를 기록합니다. 이후에는 표면 생성에 성공한 입력을 변이의 출발점으로 더 자주 선택합니다. 크기 제한을 넘는 과거 입력은 삭제하지 않고 건너뜁니다.

저장된 입력에는 실행 전 구조 변이를 1회, 2회 또는 4회 적용합니다. 병렬 실행을 켠 경우에는 저장된 실행 모드를 일부 재사용합니다. IOSurface의 기준 주소에 쓰기 전에 실제로 쓰기 가능한 프로세스 메모리인지 검사합니다. 이전에 퍼저 자체를 종료시킨 입력은 `seeds/iosurface-unmapped-base.case`에 보존했습니다. 캠페인마다 새 작업 디렉터리를 사용하세요. 실행기는 시작·종료 시각을 디스크에 기록하고 이미 사용한 디렉터리는 거부해 이전 직전 입력과 리포트 시간 범위를 보존합니다. 직전 입력 기록에 실패하면 오류로 종료하고, 코퍼스 50,000건에 도달하면 새 관찰을 조용히 버리는 대신 상태 2로 종료합니다.

`odyssey-surface fuzz`와 `surface-campaign.py` 모두 `--race-percent 0-100`을 받으며, 캠페인 실행기는 이 값을 각 워커에 전달합니다. 기본값 `0`은 동시 작업을 사용하지 않습니다. `25`로 지정하면 생성 입력의 약 4분의 1에서 표면 생성에 성공한 경우 동일한 표면을 두 스레드가 동시에 조작합니다. 세 가지 모드는 속성 설정·복사·삭제, 사용 횟수 증가·상태 조회·감소, Mach 포트 생성·표면 조회·포트 해제입니다. 선택된 모드는 사례에 저장되므로 `replay`에서 다시 실행하지만, 스레드 실행 순서는 달라질 수 있습니다. 표면 생성에 실패하면 요청된 동시 작업도 완료되지 않습니다.

```sh
python3 scripts/surface-campaign.py --workers 2 --duration 300 \
  --race-percent 25 --workdir runs/IOSurface-race
./build/odyssey-surface replay --case runs/IOSurface-race/pending-surface-0.case
```

IOSurface 퍼징을 이어서 실행할 때는 최신 `seeds/iosurface-race-safe-2026-10-08.tar.gz` 스냅샷을 사용하세요. 동시 작업 입력을 포함한 사례 17,410개가 구조 검증을 통과했습니다. 읽기 전용 점검에서 0이 아닌 피드백 키의 중복과 파일명 충돌이 각각 0건이었으며, 이는 코퍼스 품질 지표이지 취약점 발견을 뜻하지 않습니다. 이전 13,298개 동시 작업 스냅샷과 3,696개 기준 자료도 보존합니다. 가져오기 도구는 버전이 있는 압축 파일을 SHA-256 매니페스트와 대조하고, 압축 파일 내부의 중복 항목을 거부하며, 기존 동일 파일은 건너뛰고 충돌하는 파일은 덮어쓰지 않습니다.

```sh
python3 scripts/import-corpus.py --archive seeds/iosurface-race-safe-2026-10-08.tar.gz \
  --workdir runs/IOSurface-structured
```

`scripts/audit-corpus.py`로 코퍼스 디렉터리나 스냅샷을 사례 변경 없이 점검할 수 있습니다. 무효 사례, 중복 피드백 키, 동일 파일, 저장된 동시 작업 모드를 집계합니다. 이 수치만으로 취약점이 확인되는 것은 아닙니다.

```sh
python3 scripts/audit-corpus.py runs/IOSurface-structured/corpus \
  --archive seeds/iosurface-race-safe-2026-10-08.tar.gz
```

별도의 kqueue 퍼저는 자체 소켓 쌍, 임시 파일, 사용자 이벤트를 사용해 이벤트 등록·변경·발생·전달 순서를 탐색합니다. 사례에 필요한 경우에만 소켓 쌍이나 임시 파일을 만듭니다. 순서는 최대 24단계이며 기다리지 않고 결과를 조회합니다. 관찰 가능한 새 동작 특징만 저장합니다. 실행마다 새 작업 디렉터리가 필요하며, 스냅샷을 가져오거나 이전 `corpus/`를 복사하면 축적된 입력을 활용할 수 있습니다. 저장된 `pending-kqueue-<PID>.case`는 `./build/odyssey-kqueue replay --case PATH --workdir DIR`로 다시 실행할 수 있습니다. 재실행 결과는 `match=yes|no|unavailable`로 표시되며 불일치는 상태 3으로 종료합니다. 이벤트나 오류 반환만으로 취약점이라고 판단하지 않습니다.

```sh
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-first
```

최근 보존한 kqueue 스냅샷에는 전용 Mac에서 300초 실행한 뒤 얻은 서로 다른 피드백 사례 6,213개가 있습니다. 이후 자원을 필요할 때만 생성하는 버전의 120초 실행에서 사례 2개가 추가되어 작업 코퍼스가 6,215개가 됐습니다. 아래 스냅샷은 이 후속 코퍼스가 아닙니다. 이전 5,929개와 4,267개 스냅샷도 보존합니다. 가져오기 도구는 쓰기 전에 압축 파일 해시, 사례 형식, 파일명, 중복 피드백을 확인하며 동일 사례를 다시 가져오면 건너뜁니다. 다음 실행에는 새 작업 디렉터리를 사용하세요.

```sh
python3 scripts/kqueue-corpus.py import --archive seeds/kqueue-long-2026-10-08.tar.gz \
  --expected-sha256 b75cc5897e577bef474f2f750df981536fb06e5cfe1605ed10eac75c9c5578b0 \
  --workdir runs/kqueue-next
./build/odyssey-kqueue fuzz --duration 60 --workdir runs/kqueue-next
```

AF_UNIX 소켓 퍼저는 크기를 제한한 비차단 스트림·데이터그램 소켓 쌍을 사용합니다. `SCM_RIGHTS` 파일 디스크립터 전달을 포함한 `sendmsg`/`recvmsg`, 소켓 옵션, 종료·닫기, 소켓 쌍 재생성, 대기 시간이 0인 `poll`을 조합합니다. 사례 하나는 256바이트, 최대 24단계입니다. 소켓 경로나 네트워크 상대를 바인딩하지 않습니다. 매 실행 전에 직전 입력을 `pending-unixsock-<PID>.case`에 저장하고 관찰 가능한 새 특징이 있는 사례를 보관합니다. 퍼징 실행마다 새 작업 디렉터리를 사용하세요. 재실행 결과에는 저장 피드백의 유효성과 현재 결과와의 일치 여부를 표시합니다. 불일치는 상태 3으로 종료하고, 피드백이 없는 직전 입력은 `unavailable`로 표시합니다. 일반 파일이 아닌 사례나 심볼릭 링크는 거부합니다.

새 v2 사례가 `SCM_RIGHTS`를 보낼 때는 기본적으로 `/dev/null` 파일 디스크립터를 전달합니다. `--socket-rights`를 지정하면 생성 사례 하나에서 살아 있는 소켓 끝점 최대 하나를 `SCM_RIGHTS`로 전달할 수 있습니다. 이 선택은 사례에 기록되어 재실행에도 적용됩니다. 기존 v1 사례는 원래 재실행 동작을 유지합니다. FD 정리 수정 전 기본 v2 실행은 669번째 사례에서 `EMFILE`로 중단됐고, 저장된 직전 입력은 정상 재실행됐습니다. 수정 후 같은 시드로 기본 모드 1,000건을 초당 2,652.5건, `--socket-rights` 모드 1,000건을 초당 2,638.5건 처리했습니다. 두 실행 모두 `fd_recovered_total=400`, `fd_recovery_cases=256`을 기록했고 새 패닉 리포트는 없었습니다.

새 `--socket-rights` 사례는 v2 예약 모드 3을 사용합니다. `sendmsg` 실패 시 소켓 끝점 전달 기회를 유지하고, 살아 있는 끝점의 전달을 `sendmsg`가 수락하면 별도 피드백 비트를 기록합니다. 이 비트만으로 수신까지 확인되지는 않습니다. 기존 v2 예약 모드 1 사례의 재실행 동작, 입력 해시, 피드백은 유지합니다. 코퍼스 가져오기는 두 모드를 모두 허용합니다. 위 처리량 수치는 모드 3 도입 전 측정값입니다.

```sh
./build/odyssey-unixsock fuzz --duration 60 --workdir runs/unixsock-first
./build/odyssey-unixsock fuzz --duration 60 --socket-rights --workdir runs/unixsock-rights
./build/odyssey-unixsock replay --case PATH --workdir runs/unixsock-replay
```

저장된 UNIX 소켓 코퍼스 압축 파일에서 재시작하려면 `scripts/unixsock-corpus.py`를 사용합니다. 가져오기 전에 256바이트 사례, 파일명, 피드백, 기존 파일과의 충돌을 검사합니다. `--expected-sha256`으로 알려진 압축 파일 해시도 확인할 수 있습니다. [모드 3 스모크 코퍼스](seeds/unixsock-mode3-gate-smoke-2026-10-08.tar.gz)는 전용 Mac의 32건 실행에서 얻은 사례 28개를 담고 있으며 SHA-256은 `dd10056be8af345c47c5418e6e55d86a3abaa6643ee2ef8bbcdabbe052b0c362`입니다. 중복 피드백으로 제외된 사례는 0개였고, 전용 Mac의 새 작업 디렉터리로 28개 모두 가져왔습니다. 다음 실행에도 새 작업 디렉터리를 사용하세요. 이는 재사용 가능한 관찰 코퍼스이지 사례의 안전성이나 취약성을 입증하는 자료가 아닙니다.

```sh
python3 scripts/unixsock-corpus.py import \
  --archive seeds/unixsock-mode3-gate-smoke-2026-10-08.tar.gz \
  --workdir runs/unixsock-next \
  --expected-sha256 dd10056be8af345c47c5418e6e55d86a3abaa6643ee2ef8bbcdabbe052b0c362
```

앞서 계획한 1,000건 UNIX 소켓 스모크 시도 중이나 직후에 Mac의 응답이 끊겼으며, 완료 여부는 알 수 없습니다. 원래 입력이 남아 있지 않아 나중에 확인한 과거 패닉 보고서를 특정 사례에 연결하거나 재현된 취약점으로 판정할 수 없습니다.

세 보고서에서 2026-10-08 13:24:19, 19:06:53, 19:13:55 KST에 `odyssey-unixsock` 태스크의 커널 패닉을 확인했습니다. 뒤의 두 건은 시드 `20261008195959`, 최대 20,000건으로 시작한 별도 `--socket-rights` 실행 중 발생했으며 어느 실행도 완료 건수를 확인하지 못했습니다. 세 보고서의 커널 UUID와 `lock_mtx.c:165` 뮤텍스 패닉 문구가 같습니다. 커널 슬라이드를 제거한 전체 LR 프레임 22개 중 첫째·셋째 보고서는 22개, 둘째는 21개가 일치합니다. 조사 기록에서는 하나의 패닉 경로로 묶고 각 원본은 보존합니다. 작업 디렉터리를 동기화한 반복 실행을 포함해 처음 세 패닉의 정확한 입력은 재부팅 뒤 남지 않았습니다. 뒤에 실행한 게이트와 단일 사례 재현 결과는 아래에 기록했습니다. 공개 CVE와의 일치도 확인되지 않았습니다. 공개된 `CVE-2024-27815` 재현은 `bind()`와 길이 0 쓰기를 사용하지만 이 퍼저는 해당 경로를 사용하지 않습니다. 자세한 내용은 [RESULTS.md](RESULTS.md)를 참조하세요.

패닉 조사를 위해 선택형 사례 게이트를 사용하면 테스트 Mac이 실행하기 전에 각 입력을 Mac 밖에 보존할 수 있습니다. 먼저 인증된 SSH 다중화 연결을 준비하세요. 아래 수신기는 로컬 PC에서 실행하지만 퍼징은 SSH로 시작한 전용 Mac의 퍼저만 수행합니다. 로컬 증거 디렉터리와 원격 작업 디렉터리는 매번 새로 지정하세요. 로컬의 추가 전용 저널에는 256바이트 입력과 완료 표시를 기록합니다. 기본적으로 각 입력 기록에 `os.fsync`를 호출한 다음 실행을 승인하고, 승인·완료 기록은 다음 입력 또는 종료 시 동기화합니다. 게이트 모드에서는 Mac의 직전 입력 파일을 계속 갱신하지만 매 사례마다 동기화하지 않으며, 실행 전 로컬 저널을 동기화합니다. macOS에서 `--full-sync`를 지정하면 각 입력 승인 전에 `F_FULLFSYNC`로 저장 장치 캐시 비우기를 요청합니다. 기본적으로 원격 프레임이 120초 동안 오지 않으면 수신기가 대기를 중단하며 `--idle-timeout`으로 조정할 수 있습니다. 매 사례에 SSH 왕복과 로컬 디스크 동기화가 필요합니다.

```sh
SSH_CONTROL_SOCKET=/path/to/established-ssh-control.sock
python3 scripts/remote-case-gate.py run \
  --host USER@TEST_MAC --ssh-control-socket "$SSH_CONTROL_SOCKET" \
  --workdir runs/unixsock-gated-001 --seed 20261008195959 \
  --iterations 20000 --socket-rights \
  --evidence-dir runs/local-unixsock-gated-001
python3 scripts/remote-case-gate.py inspect \
  --evidence-dir runs/local-unixsock-gated-001 --recent 10
python3 scripts/remote-case-gate.py extract \
  --evidence-dir runs/local-unixsock-gated-001 --recent 10 \
  --output-dir runs/local-unixsock-candidates-001
```

첫 원격 게이트 스모크 검사에서는 시드 `20261008195959`로 `--socket-rights` 32건을 완료했습니다. 로컬 저널에 입력 32건과 완료 32건이 모두 기록됐고, 원격 퍼저는 새로운 피드백 사례 28건을 보고했습니다. 초기 구현은 사례당 `F_FULLFSYNC`를 세 번 호출해 17,797ms, 약 1.8건/초가 걸렸습니다. 현재 기본 동기화 방식의 정상 완료 실행 처리량은 아직 측정하지 않았습니다. 피드백 사례만으로 취약점을 확인할 수 없습니다.

같은 시드와 `--socket-rights`로 최대 100건을 실행한 후속 게이트 실행은 20:20:20 KST에 네 번째 패닉을 겪었습니다. 로컬 저널에는 입력·승인 기록이 각각 97건, 완료 기록은 96건 남았습니다. 97번 사례에는 완료 표시가 없고, 원격의 `pending` 파일은 게이트를 통과하지 않은 것으로 보이는 서로 다른 다음 사례를 담았습니다. 보존된 정확한 97번 입력과 전용 Mac에 복사한 파일의 SHA-256은 모두 `900270ff9cddd3f156eac0d961963bf1a01c2295cba174ce97adf03035018cdc`입니다. 이 입력을 전용 Mac의 새 작업 디렉터리 두 곳에서 각각 단독 재실행하자 20:25:14.653 및 20:29:31.822 KST에 같은 뮤텍스 패닉이 발생했습니다. 여섯 번째 보고서의 SHA-256은 `1f0414e87674a3f85666e797378667f43a2ccb9bc18f3467116d570cf3dec88d`이며, 두 재실행 보고서에서 비교한 커널 슬라이드 제거 프레임 19개가 모두 일치합니다. 정확한 입력으로 두 번 재현했지만 표본이 작아 재현율을 확정할 수 없습니다. 게이트 실행의 약 53.2초 동안 기록된 97/96건은 일부 진행 상황이지 정상 완료 처리량이 아닙니다.

축소한 세 입력도 전용 Mac에서 각각 단독 실행하자 같은 패닉이 발생했습니다. 원래 단계의 앞 8개만 남긴 [8단계 사례](reproducers/unixsock-mutex-panic-20261008/prefix-8-steps.case)(SHA-256 `7c035cbab3483097445eade7706608cda5f2a13261b75bb668e1d168286e8b06`)는 20:50:07.835 KST에, 원래 단계 0, 2, 5, 6, 7을 남긴 [5단계 사례](reproducers/unixsock-mutex-panic-20261008/minimized-5-steps.case)(SHA-256 `c1b38a4546063478772329b2d2316b41ff5ade6762ff7f86ce55c0a8db079f25`)는 20:54:14.306 KST에 패닉을 일으켰습니다. 두 보고서는 같은 커널 UUID와 비교한 커널 슬라이드 제거 LR 프레임 22개 전부의 일치를 보였습니다.

원래 단계 0, 2, 6, 7을 남긴 [4단계 사례](reproducers/unixsock-mutex-panic-20261008/minimized-4-steps.case)(SHA-256 `b44cf751864f30b8731ca013d9b653ffb6ad065b0dcbe40d0a3392613d595ce1`)는 20:59:38.340 KST와 21:04:14.372999 KST에 같은 패닉을 일으켰습니다. 두 번째 실행은 깨끗하게 부팅한 뒤 다른 후보를 먼저 실행하지 않은 상태에서 진행했습니다. 두 번째 보고서의 SHA-256은 `9bd5a187b89c2d6b648b792175887a97d1130f35f396707391b7318914bbacb5`이며, 커널 UUID와 패닉 문구가 같고 첫 4단계 보고서와 비교한 슬라이드 제거 LR 프레임 22개가 모두 일치합니다. 단계 0과 2만 남긴 사례는 한 번 정상 반환했고 피드백은 `723e2606cee132f4`였지만, 한 번의 정상 반환으로 다른 실행에서 패닉이 나지 않는다고 단정할 수 없습니다. 4단계 사례의 단독 재실행 두 번 모두 패닉이 났지만 표본이 작아 재현율을 확정할 수 없습니다.

원래 단계 0, 2, 6을 남긴 [3단계 사례](reproducers/unixsock-mutex-panic-20261008/minimized-3-steps.case)(SHA-256 `49884c66db67524e4468bf9f25c85f3c11df88356592314fdf43689b985a6a39`)는 21:09:10.760355 KST에 같은 패닉을 일으켰습니다. 이 보고서의 SHA-256은 `79ec74920a6c1389222d775a843d4e395583c465ad05224978f416ee15ee085a`이며, 커널 슬라이드를 제거한 LR 프레임 22개가 기존 19:06:53 KST 보고서와 정확히 일치합니다. 앞서 기준으로 삼은 아홉 보고서의 스택과는 한 프레임이 `0x68` 차이 납니다. 깨끗하게 부팅하고 그 부팅에서 다른 후보를 실행하기 전에 같은 입력을 다시 단독 재실행하자 21:18:31.467596 KST에 패닉이 났습니다. 21:39:10 KST에 생성된 두 번째 보고서의 SHA-256은 `45c820e281af5219768c4f3e573856f47cf0093493d3d7363dd2ee041f5b0aec`입니다. 커널 슬라이드를 제거한 첫 22개 LR 프레임이 기준 열 번째 보고서와 모두 일치하고, 첫 3단계 보고서와는 한 프레임이 `0x68` 차이 납니다. 단계 0, 2, 7만 남긴 사례는 한 번 정상 반환했고 피드백은 `8448f611af1e7b0e`였지만, 이 한 번의 결과로 패닉 가능성을 배제할 수 없습니다. 3단계 단독 재실행 두 번 모두 패닉이 났지만 표본이 작아 재현율을 확정할 수 없습니다.

퍼저 프레임워크와 독립적인 [단독 C 재현 프로그램](reproducers/unixsock-mutex-panic-20261008/standalone-shutdown.c)도 전용 Mac에서 21:56:08.772408 KST에 같은 패닉을 일으켰습니다. 소스 SHA-256은 `0258026d30753c4d42b236c6a3d6697e6cfb0c71b6a42f62bc5a2c1029c60bfa`, 시험한 실행 파일 SHA-256은 `10ed5c1131b779ed66e5042933bbd44f9704ae391ac299d6d56d37352647dfa1`입니다. 새 보고서 SHA-256은 `85395aa20c2ea31b76c34f2572f58df4356cfada42071cca432afe1f8bd3384f`이며 커널 UUID·패닉 문구가 같고 열두 번째 보고서와 비교한 슬라이드 제거 LR 프레임 22개가 모두 일치합니다. 패닉으로 종료 상태를 얻지 못했고 stdout/stderr 파일도 재부팅 뒤 남지 않았습니다. 이 시점까지 확인한 보고서 열세 건은 하나의 내부 중복 묶음으로 관리하며 열세 개의 취약점으로 세지 않습니다. 당시에는 비관리자 계정에서의 도달 여부와 보안 영향이 미확정이었습니다. 자세한 내용은 [재현 입력 문서](reproducers/unixsock-mutex-panic-20261008/README.md)를 참조하세요.

같은 단독 실행 파일을 전용 Mac의 비관리자 `nobody` 계정으로 시작한 별도 검사에서도 **22:21:00.417981 KST**에 같은 커널 패닉이 발생해 장비가 재부팅됐습니다. 시험 빌드는 macOS 27.0.1 (`26A434`)이고 사전 검사에서 SIP가 켜져 있었습니다. 새 보고서(SHA-256 `2cea84045f94d0b06d1f7838726fbb992e3bf848f497a03f17da552984478adb`)는 패닉 태스크 PID 1626의 UID/GID를 `4294967294`(`nobody`), 부모를 `sudo`로 기록합니다. `sudo`는 관리자 계정에서 시험 프로세스를 시작하는 데 쓰였고, 패닉 태스크 자체는 비관리자 UID/GID로 실행됐습니다. 새 보고서의 커널 슬라이드 제거 LR 프레임 22개는 앞선 단독 실행 보고서와 전부 일치합니다. 이로써 **해당 빌드에서 비관리자 프로세스가 유발한 로컬 시스템 전체 서비스 거부 영향**을 확인했습니다. 검토한 보고서 열다섯 건은 하나의 내부 중복 묶음이며 열다섯 개의 취약점이 아닙니다. 공개 이슈와의 중복, 다른 빌드의 영향, 서비스 거부 이외의 악용 가능성, 바운티 적격성 및 신규성은 미확정입니다. 원본은 전용 Mac의 `evidence/unixsock-nobody-2026-10-08-xle2x433/`에 보존했으며 자세한 평가는 [비공개 보안 검토 초안](reports/af-unix-local-dos-2026-10-08.md)에 있습니다.

별도의 AF_UNIX `recvmsg` 가용성 결함을 전용 Mac의 macOS 27.0.1(`26A434`)에서 재현했습니다. 정확한 21단계 사례, [축소한 3단계 사례](reproducers/unixsock-recvmsg-spin-20261008/README.md), 비관리자 `nobody`(UID/GID `-2`)로 실행한 독립 [C 재현 프로그램](reproducers/unixsock-recvmsg-spin-20261008/standalone-candidate.c)은 모두 CPU 코어 하나를 거의 100% 점유했습니다. 첫 `nobody` 실행에서는 root 종료 시도 뒤에도 프로세스가 남았지만 명령 반환 상태를 확보하지 못했습니다. 범위를 제한한 두 번째 실행에서는 root `os.kill(SIGKILL)`이 성공했는데도 같은 프로세스가 10초와 30초 뒤 각각 CPU 99.8%, 100.0%를 사용했습니다. 별도의 root `/usr/bin/true` 작업은 사전 20회와 실행 중 60회 모두 시간 초과 없이 끝났고 측정 가능한 지연 증가는 없었습니다. 입력 자체가 시스템 전체를 멈추게 했다는 증거는 없습니다. watchdog 패닉은 의도적인 복구 재부팅 중 발생했으며 입력의 직접 패닉이나 앞선 뮤텍스 패닉 묶음과 구별합니다. 3단계 사례 SHA-256은 `24ccf6d0d8a80d73680b507d2fb2571f3f19e0198bd87931c6ffeba09c7d3f74`, 시험한 C 소스와 실행 파일의 SHA-256은 각각 `1422dd77751914d30bd2a054b3d90aae956d35d3e702c90d784274751767037d`, `77ae24ad0b9da8335c8bc47461ad2d84a14371d76d3bea8ac1bb06d10da32576`입니다. 정확한 XNU 원인, 공개 이슈와의 중복, 신규성, 바운티 적격성은 아직 미확정입니다. 자세한 내용은 [비공개 발견 사항 평가](reports/af-unix-recvmsg-spin-candidate-2026-10-08.md)를 참조하세요.

이후 AF_UNIX 퍼징에서는 선택형 `--skip-known-spin`으로 내부에서 확인한 입력 형태 하나를 코퍼스 재실행 및 새 사례 실행 전에 제외할 수 있습니다. v2 파일 디스크립터 모드에서 제어 메시지를 포함한 0바이트 송신, 상대 소켓의 PEEK 없는 0바이트 수신, 같은 상대 소켓의 양수 길이 PEEK 수신 순서입니다. 제외된 코퍼스와 새 사례의 합계는 `skipped_known_spin`에 기록합니다. `--iterations`는 기존대로 실제 실행 건수를 세고 `attempts`는 제외된 사례를 포함한 생성 후보 수를 셉니다. 생성 후보가 4,096건 연속 제외되면 상태 2로 중단합니다. 형태가 같다는 것만으로 근본 원인 중복이 증명되지는 않고, 다른 입력도 멈출 수 있습니다. 단일 사례 `replay`는 계속 사용할 수 있습니다. `remote-case-gate.py run`에 `--skip-known-spin`을 추가하면 원격 퍼저로 전달됩니다. 위 예시의 `--socket-rights` 모드는 제외 대상인 파일 디스크립터 모드와 다릅니다.

선택형 `--skip-known-panic`은 AF_UNIX 뮤텍스 패닉 입력들에서 관찰된 순서를 코퍼스 재실행 및 새 사례 실행 전에 제외합니다. v2 스트림 소켓 사례가 자신의 송신 끝점을 담은 `SCM_RIGHTS` 송신을 시도하고, 그 끝점을 닫은 다음 소켓 쌍을 재생성하지 않은 채 살아 있는 상대 끝점에 임의 방향의 `shutdown`을 호출하는 형태입니다. 송신 데이터는 0바이트여도 포함합니다. 확인된 3단계 재현 입력은 비어 있지 않은 송신과 `SHUT_RDWR`을 사용했습니다. 같은 내부 패닉 묶음과 관련된 뒤의 19단계 게이트 입력에는 0바이트 자기 소켓 디스크립터 송신, 송신 끝점 닫기, 상대 끝점 `SHUT_RD`가 들어 있지만 어느 단계가 정확한 유발 원인인지는 증명되지 않았습니다. 저장된 소켓 권한 모드와 새 생성 모드를 모두 검사합니다. 제외 건수는 `skipped_known_panic`에 별도로 기록하고, `--iterations`는 실제 실행 건수를 셉니다. 두 제외 옵션을 함께 쓰면 생성 후보 4,096건 연속 제외 한도를 공유합니다. 정적 형태 검사이므로 실제 패닉이 나지 않을 사례도 제외할 수 있고 다른 패닉 형태는 놓칠 수 있습니다. 단일 사례 `replay`에는 적용되지 않습니다. `remote-case-gate.py run --skip-known-panic`을 지정하면 테스트 Mac에 이 옵션을 전달합니다.

패닉으로 SSH가 끊기면 다시 연결한 뒤 저널을 확인하세요. 응답한 입력도 유발 사례로 확정할 수 없습니다. 작업 반환 뒤 패닉이 지연될 수 있으므로 미완료 사례와 바로 앞의 완료 사례도 조사해야 합니다. 추출한 사례의 재실행은 전용 Mac의 새 작업 디렉터리에서만 수행하세요. 선택형 `--remote-binary-sha256`과 `--remote-commit`은 실행자가 제공하는 매니페스트 메타데이터이며, 수신기가 원격 실행 파일이나 Git 상태를 독립적으로 검증하지는 않습니다.

실험 단계의 Mach 포트 퍼저는 자기 태스크에 할당한 수신·전송 권한으로 상태 전이를 시험합니다. 단계별로 권한을 할당·삽입·해제·파괴·재생성하고, 크기를 제한한 인라인 데이터, 외부 메모리(OOL), 포트 설명자 메시지를 보내고 받으며, 큐 한도를 설정하고 참조 수를 조회합니다. `--ool-ports`를 퍼징 실행에 추가하면 자기 태스크에서 만든 포트 이름을 최대 2개 담은 OOL 포트 배열 메시지도 생성합니다. 이 모드의 자체 검사는 `selftest --ool-ports`로 별도 실행하며, 대상이 배열을 거부하면 송수신 경로를 검증하지 못했다고 표시합니다. 재실행은 사례에 저장된 모드를 따릅니다. 포트 슬롯은 최대 8개이고, 사례는 256바이트에 최대 24단계입니다. 송수신 대기 시간은 0이며 사례마다 포트를 정리합니다. 다른 태스크의 포트에는 접근하지 않습니다. 전용 Mac에서 빌드와 자체 검사를 통과했고, 기본 모드 1,000건과 OOL 포트 모드 1,000건을 새 패닉 리포트 없이 완료했습니다.

실행마다 새 작업 디렉터리를 사용하세요. 퍼저는 각 사례 실행 전에 `pending-machport-<PID>.case`를 쓰고 관찰 가능한 새 특징이 있는 사례를 `workdir/corpus/`에 보관합니다. 기본값 `--checkpoint-every 1`은 사례마다 직전 입력 파일을 디스크에 동기화합니다. 64 또는 256처럼 값을 높이면 처리량이 늘 수 있지만, 패닉으로 실행이 끊길 때 마지막 입력을 잃을 수 있습니다. 재실행 시 저장된 피드백과 새 피드백을 비교해 일치 여부를 출력하며, 기록된 피드백이 없는 직전 입력은 `match=unavailable`로 표시합니다.

Mach 포트 코퍼스 선별은 이제 결과 전체 비트마스크의 해시 대신 개별 결과 비트와 함께 나타난 일부 비트 쌍을 추적합니다. 이로써 이미 관찰한 결과의 단순 조합으로 피드백이 계속 증가하는 현상을 제한합니다. 시드 코퍼스는 읽기 전용으로 다루고 대표 사례를 메모리에 불러오며, 새 사례는 새 작업 디렉터리에 저장합니다. 이 특징은 사용자 공간에서 관찰한 결과일 뿐 커널 코드 커버리지나 서로 다른 취약점을 뜻하지 않습니다.

```sh
./build/odyssey-machport fuzz --duration 60 --workdir runs/machport-first
./build/odyssey-machport fuzz --duration 60 --checkpoint-every 64 \
  --seed-corpus runs/machport-first/corpus --workdir runs/machport-next
./build/odyssey-machport fuzz --duration 60 --ool-ports \
  --workdir runs/machport-ool-ports
./build/odyssey-machport replay --case PATH --workdir runs/machport-replay
```

저장된 스냅샷에서 재개하려면 `scripts/machport-corpus.py`로 새 작업 디렉터리에 가져온 뒤 해당 `corpus/`를 다음 실행의 읽기 전용 `--seed-corpus`로 지정합니다. 가져오기 도구는 기존 v1과 새 v2의 256바이트 사례, 파일명, 피드백, 파일 충돌을 검증하고 `--expected-sha256`으로 알려진 압축 파일 해시도 확인할 수 있습니다. 기존 v1 사례의 재실행 동작과 해시는 그대로 유지합니다. 새 스냅샷은 `python3 scripts/machport-corpus.py export --corpus DIR --output ARCHIVE.tar.gz`로 만듭니다. 아직 제공되는 Mach 포트 스냅샷은 없습니다.

```sh
python3 scripts/machport-corpus.py import --archive ARCHIVE.tar.gz \
  --workdir runs/machport-seeds
./build/odyssey-machport fuzz --duration 60 \
  --seed-corpus runs/machport-seeds/corpus --workdir runs/machport-from-archive
```

Mach VM 퍼저는 자기 프로세스의 익명 메모리에서 `mach_vm_allocate`, `mach_vm_protect`, `mach_vm_inherit`, `mach_vm_remap`, `mach_vm_region`, `mach_vm_deallocate` 상태 전이를 탐색합니다. 입력 하나는 최대 24단계, 매핑 슬롯 8개, 활성 매핑 전체 256페이지로 제한합니다. 매 실행 전에 직전 입력을 디스크에 저장합니다. 퍼징할 때마다 새 작업 디렉터리가 필요합니다. 저장된 `pending-machvm-<PID>.case`나 코퍼스 사례는 별도의 작업 디렉터리에서 다시 실행하세요. 저장된 동작 피드백만으로 취약점을 입증할 수 없습니다.

```sh
./build/odyssey-machvm fuzz --duration 60 --workdir runs/machvm-first
./build/odyssey-machvm replay --case PATH --workdir DIR
```

이전 Mach VM 사례를 활용하려면 `scripts/machvm-corpus.py`를 사용하세요. 이 도구는 v1·v2 사례(각 256바이트)의 형식, 파일명, 피드백 중복을 검증하고 결정적으로 가져오고 내보냅니다. 보존한 v1 스냅샷을 가져온 뒤 `--seed-corpus`로 v2의 읽기 전용 변이 출발점을 지정합니다. v2는 파일 32,768개를 검사하지만 메모리에는 새로운 관찰 특징의 대표 사례만 시드로 보관하며, 새 결과는 별도의 작업 디렉터리에 저장합니다. 다른 스냅샷은 `python3 scripts/machvm-corpus.py export --corpus DIR --output FILE`로 만들 수 있습니다.

```sh
python3 scripts/machvm-corpus.py import \
  --archive seeds/machvm-v1-limit-2026-10-08.tar.gz \
  --expected-sha256 f309c5e1a74b47bc70a3cc1e48a416c9c9e45ede3e85ef6c2555c5bea59229ef \
  --workdir runs/machvm-v1-seeds
./build/odyssey-machvm fuzz --duration 60 \
  --seed-corpus runs/machvm-v1-seeds/corpus --workdir runs/machvm-next
```

v2 실행에서 얻은 서로 다른 동작 사례 527개는 `seeds/machvm-v2-seeded-2026-10-08.tar.gz`에 보존했습니다. 탐색을 이어가려면 이 작은 스냅샷을 새 작업 디렉터리에 가져오고, v1 코퍼스는 별도의 읽기 전용 `--seed-corpus` 디렉터리에 유지하세요. 로더는 겹치는 관찰 특징을 걸러 내므로 v1 파일 32,768개를 모두 메모리에 보관하지 않습니다. 해당 테스트에서 커널 패닉이나 검증된 취약점은 없었습니다.

```sh
python3 scripts/machvm-corpus.py import \
  --archive seeds/machvm-v2-seeded-2026-10-08.tar.gz \
  --expected-sha256 c12161829499a32b3355f4291857beae74050f1b5452df25503a5f4b9515b8b7 \
  --workdir runs/machvm-followup
./build/odyssey-machvm fuzz --duration 60 \
  --seed-corpus runs/machvm-v1-seeds/corpus --workdir runs/machvm-followup
```

여러 클라이언트를 순회하려면 캠페인 실행기를 사용합니다. 대상마다 `corpus/`를 공유하고, 각 주기의 시작 기록·직전 입력·로그는 새로운 `runs/cycle-*` 디렉터리에 보존합니다. IOKit 실행 파일을 직접 사용할 때도 `--corpus-dir`로 공유 코퍼스를 지정할 수 있습니다. `--cycles 0`은 중단할 때까지 반복합니다. 기본 대상 파일은 테스트 Mac에서 관찰한 Apple IOKit 진입점으로 제한합니다.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv --per-target-seconds 60 \
  --workers 2 --cycles 1
```

`AppleM2ScalerCSCDriver`는 이 Mac에서 빈 입력으로 호출한 셀렉터 11이 성공을 반환한 뒤에만 기본 대상에 추가했습니다. 이 결과는 취약점이나 어떤 커널 경로를 실행했는지 입증하지 않습니다.

범용 IOKit 퍼저도 `--success-bias 0-100` 옵션을 받으며 기본값은 `0`입니다. 코퍼스 입력을 변이 출발점으로 고를 때, 값을 지정하면 현재 입력 제한을 충족하고 실행 당시 `KERN_SUCCESS`를 반환한 저장 사례를 해당 비율로 우선 선택합니다. 해당 사례가 없으면 일반적인 코퍼스 선택을 사용합니다. 관찰된 성공 입력을 다시 탐색하는 선택 기능이며, 성공이나 오류 반환값만으로 취약점을 입증할 수는 없습니다.

```sh
./build/odyssey-fuzz fuzz \
  --class AppleM2ScalerCSCDriver --name AppleM2ScalerCSCDriver --type 0 \
  --selector-max 64 --selector-file targets/scaler-selectors.txt \
  --success-bias 50 --duration 300 --workdir runs/AppleM2ScalerCSCDriver-0
```

### 출력 내용 피드백

범용 IOKit 퍼저는 `--output-feedback-selector N`으로 한 셀렉터의 출력 내용 피드백을 켜거나, `--output-feedback-all`로 설정한 범위의 모든 셀렉터를 대상으로 삼을 수 있습니다. 두 옵션은 함께 사용할 수 없고, `N`은 `--selector-max`보다 작아야 합니다. 출력이 있는 성공 호출에서 초기화된 스칼라 값과 반환된 바이트 출력 중 최대 `--output-feedback-bytes`바이트(기본값 1024)를 해시합니다. 새로운 출력은 동일 입력을 새 사용자 클라이언트 연결 두 개에서 다시 호출해 확인한 뒤 별도 `corpus/c<hash>.case`로 저장합니다. `--output-feedback-limit`는 전체 새 출력 사례 수(기본값 512), `--output-feedback-probes`는 전체 확인 시도 수(기본값 4096)를 제한하며, 두 출력 모드 중 하나가 있어야 조정할 수 있습니다. 전체 셀렉터 모드에는 셀렉터마다 확인 128회와 보존 사례 32건의 상한도 적용됩니다. 보존 사례에는 기존 코퍼스에서 읽은 사례도 포함됩니다. 재확인 호출은 원시 처리량을 낮출 수 있습니다.

```sh
./build/odyssey-fuzz fuzz \
  --class AppleM2ScalerCSCDriver --name AppleM2ScalerCSCDriver --type 0 \
  --selector-max 64 --output-feedback-selector 11 \
  --output-feedback-bytes 1024 --output-feedback-limit 512 \
  --output-feedback-probes 4096 --duration 60 \
  --workdir runs/AppleM2ScalerCSCDriver-output
```

전용 Mac에서 빌드와 자체 검사를 통과했고, 저장된 출력 사례 1개를 재실행해 피드백 일치를 확인했습니다. 서로 다른 출력이나 반복 확인된 출력만으로 취약점을 입증할 수는 없습니다.

캠페인 전체에서 출력 피드백을 사용하려면 `scripts/campaign.py`에 `--output-feedback-all`을 전달합니다. 각 대상 실행에 같은 옵션이 전달되며, 한 셀렉터를 강제로 우선하지 않습니다. 요약에는 `output_mode=all`, 확인을 시도한 셀렉터 수, 출력 코퍼스에 포함된 셀렉터 수와 셀렉터별 상한이 표시됩니다.

### 적응형 셀렉터 선택

범용 IOKit 퍼저에 `--adaptive-selectors`를 지정하면 성공 호출이나 새로운 상태·확인된 출력 피드백을 낸 셀렉터에 더 많은 호출을 배분합니다. 시작할 때 기존 코퍼스 결과를 읽고 실행 중 셀렉터별 통계를 제한된 범위에서 갱신합니다. 각 워커의 최종 입력 다섯 개 중 하나는 설정된 전체 셀렉터 범위에서 균등하게 골라, 셀렉터 파일 밖도 계속 탐색합니다. 옵션을 지정하지 않은 기본 선택 방식은 유지됩니다. `scripts/campaign.py`도 같은 옵션을 각 대상 실행에 전달합니다. 전용 Mac에서 빌드와 자체 검사를 통과했지만, 통제된 조건의 성능 비교는 아직 하지 않았습니다.

`--adaptive-selectors`를 끈 경우에는 워커별 64칸의 정확한 상태 피드백 키 캐시도 사용합니다. 공유 코퍼스에 이미 기록된 키가 캐시에 있으면 공유 잠금을 거치지 않으며, 건수는 요약의 `status_cache_hits`에 표시됩니다. 이 변경의 처리량 향상은 아직 측정하지 않았습니다.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv \
  --per-target-seconds 60 --workers 2 --cycles 1 --adaptive-selectors
```

캠페인의 별도 `--adaptive-targets` 옵션은 대상별로 최근 정상 완료 실행 최대 네 건의 초당 새 피드백을 이용해 다음 실행 순서를 정합니다. 대상이 다섯 개 이상이고 활용할 이력이 있으면 매 주기 슬롯의 최소 4분의 1은 회전 순서로 탐색하고 나머지는 최근 피드백을 우선합니다. 이력이 없으면 모든 대상을 한 번씩 실행합니다. 각 실행의 선택 근거는 `selection.json`에 남습니다. 이 점수는 커널 커버리지가 아니며 처리량이나 취약점 발견률의 개선은 측정되지 않았습니다.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv \
  --per-target-seconds 60 --cycles 2 --adaptive-targets --output-feedback-all
```

적응형 선택을 끈 상태에서 `--selector-file`로 개행으로 구분된 셀렉터 번호를 주면 실행의 90%를 해당 번호에 집중하고 나머지는 전체 범위를 탐색합니다. 입력 길이는 흔한 구조체 크기를 우선 사용합니다. `profile --class CLASS --type N --selector-max 64`는 한 서비스의 빈 입력 호출 결과를 기록합니다. 각 호출 직전의 셀렉터를 표준 오류에 남기므로 호출이 멈춰도 마지막 시도를 확인할 수 있습니다. 프로파일 결과의 반환 코드 차이만으로 유효한 보안 취약점이라고 판단하지 않습니다.

하나의 호출이 멈춰도 범위를 좁혀 확인하려면 각 셀렉터를 별도 프로세스에서 호출하는 실행기를 사용합니다. `--timeout`에 걸린 프로세스를 종료할 수 없는 경우 실행기를 중단하고 해당 셀렉터와 PID를 기록합니다.

```sh
python3 scripts/profile-sweep.py --class IOHIDSystem --name IOHIDSystem \
  --type 1 --start 0 --end 64 --timeout 2 --output runs/iohid-profile.tsv
```

[macOS 26A434 프로파일 스냅샷](profiles/macos-26A434/README.md)에 전용 Mac에서 분리 실행한 셀렉터 결과를 보관합니다. `scripts/summarize-profiles.py`는 TSV 파일의 미지원 호출, 잘못된 인수, 다른 반환 코드, 판단 불가 결과를 묶어 수동 검토를 돕습니다. 이 요약은 셀렉터의 유효성이나 보안 문제를 확정하지 않습니다.

```sh
python3 scripts/summarize-profiles.py profiles/macos-26A434/profile-*.tsv
```

### ImageIO 사용자 공간 디코딩

`odyssey-imageio`는 이미지 바이트를 변이하고 퍼저 프로세스 안에서 ImageIO 소스 생성, 속성 읽기, 썸네일 생성, 크기가 제한된 그리기를 실행합니다. 모드 3은 이미지의 선언된 크기가 가로·세로 각각 256픽셀 이하이고 총 65,536픽셀 이하일 때 원본 이미지를 직접 생성하고 그립니다. 그리기 전 반환된 이미지의 크기도 다시 확인합니다. 내장 형식과 외부 시드 파일마다 썸네일 시드와 원본 이미지 시드를 모두 만듭니다. PNG, TIFF, GIF, JPEG 시드가 내장되어 있고 호스트가 인코딩할 수 있으면 HEIC 시드도 생성합니다. 추가 시드는 1–16,384바이트의 일반 이미지 파일을 `--seed-file FILE` 옵션으로 여러 번 지정할 수 있습니다. 모드 3은 기존 사례 형식을 사용하며 저장된 모드 0–2의 피드백과 재실행 동작은 유지됩니다. 사용자 공간 프로세스의 충돌과 커널 패닉은 별개입니다.

```sh
./build/odyssey-imageio fuzz --duration 60 --workdir runs/imageio-001
./build/odyssey-imageio replay \
  --case runs/imageio-001/pending-imageio-PID.case \
  --workdir runs/imageio-replay-001
python3 scripts/collect-userland-crashes.py runs/imageio-001
python3 scripts/triage-userland.py runs --list
```

`PID`는 실제 실행 디렉터리에 기록된 파일명으로 바꿉니다. 사례에 이미지 바이트가 포함되므로 재실행에 원본 시드 파일은 필요하지 않습니다. 코퍼스 사례를 재실행하면 `expected_feedback`과 `match=yes|no`가 나오며, 피드백을 기록하지 않은 직전 입력은 `match=not_recorded`로 표시합니다. 퍼징이나 재실행마다 새 작업 디렉터리를 사용하고, 재실행 경로를 생략하면 고유 디렉터리가 만들어집니다. 이전 코퍼스에서 이어가려면 새 퍼징 디렉터리로 복사합니다. 시작할 때 저장된 이미지 사례를 현재 OS에서 다시 디코딩한 후 피드백을 사용합니다. 변이용 메모리 코퍼스는 최대 2,048건으로 유지하면서 퍼징을 계속하고, 요약에는 추적된 피드백 수와 테이블 포화 여부가 표시됩니다. 디코딩 전에 직전 입력을 쓰며 기본 `--checkpoint-every 1`은 매번 디스크에 동기화합니다. 값을 늘리면 처리량이 증가할 수 있지만 충돌 직전 입력이 유실될 수 있습니다. 수집기는 실행 시간 범위의 `odyssey-imageio` `.crash` 또는 `.ips` 리포트와 직전 입력을 각각 `userland-crashes/reports/`와 `userland-crashes/inputs/`에 복사하고, 변경하지 않는 매니페스트를 `userland-crashes/collections/`에 둡니다. 분류 도구는 예외와 안정적인 스택 프레임 세 개가 있으면 이를 이용하고, 그렇지 않으면 원본 리포트가 완전히 같을 때만 묶으며 실행별 관찰 기록은 별도로 보존합니다. 수집이 불완전하면 복사된 리포트는 보존하고 분류 도구가 실패 상태로 종료합니다. 같은 시간 범위의 직전 입력과 충돌 리포트만으로 원인 관계가 입증되지는 않습니다.

## 패닉 리포트 수집

재부팅 뒤 다음 퍼징 실행을 시작하기 전에 대상 Mac에서 실행합니다.

```sh
python3 scripts/collect-panics.py runs/IOHIDSystem-1
```

해당 실행의 `.panic` 리포트, 이름이 `Kernel-`, `Kernel_`, `panic-`, `panic_`으로 시작하는 `.ips` 리포트와 각 워커의 마지막 입력을 `runs/IOHIDSystem-1/panics/`에 복사합니다. 수집마다 `panics/collections/` 아래에 변경하지 않는 매니페스트를 남기고, 이전 도구를 위해 `panics/manifest.json`에는 최신 결과의 사본을 둡니다. 시작·종료 기록이 있으면 그 사이의 리포트만 연결하며 종료 기록이 없으면 실행과의 연관성이 불확실하다고 표시합니다. 동일한 원본 리포트는 SHA-256으로 식별하되 어느 실행에서 관찰됐는지도 별도로 남깁니다. 수집이 완전하고 패닉 리포트가 없을 때만 상태가 `no_panic_report`입니다. 수집 오류가 있으면 `incomplete_collection`으로 기록하고 수집기와 분류 도구가 실패 상태를 반환하며 복사된 증거는 보존합니다. macOS가 다른 형식으로 저장한 리포트는 원본을 별도로 보관하세요.

수집된 리포트의 중복 그룹을 보려면 `python3 scripts/triage-findings.py runs --list`를 실행합니다. 처음 등장한 그룹만 보려면 `--list` 없이 실행합니다. 이미 처리한 원본 로그는 다시 발견으로 세지 않으며, 근거가 부족한 패닉은 다른 원인을 합쳐 버리지 않도록 정확한 원본만 중복 처리합니다.

## 공개 취약점 회귀 실행

`known/known_issues.json`에는 공개된 취약점 경로 네 건을 기록합니다. IOSurface 동시 호출(`CVE-2024-44285`), AF_UNIX 데이터그램(`CVE-2024-27815`), AppleKeyStore 연결 수명 경합(`CVE-2026-20637`), AIO/kqueue 저장 데이터의 정보 노출 경로(`CVE-2026-84530`)입니다. [Apple은 마지막 문제를 macOS Tahoe 26.7 보안 업데이트에 기록했습니다](https://support.apple.com/en-us/149042). `build/known-84530`은 최대 5초간 실행하며 민감한 원본 값 대신 `candidate|not_observed|unavailable` 관찰 결과만 출력합니다. 후보는 미검증 상태입니다. 실행 시간과 호출 수가 제한된 탐침이며, 기존 취약점 전체를 다루지는 않습니다. 현재 실행 파일은 전용 Mac에서 빌드와 자체 검사를 통과했습니다. macOS 27.0.1에서 제한된 배치를 실행해 IOSurface 공개 경로만 호출했고, 나머지 세 경로는 문서화된 검증 환경 범위 밖이거나 범위가 명시되지 않아 건너뛰었습니다.

`runs/validation-known-batch.k7Q2C0`의 제한된 배치에서 `CVE-2024-44285` 공개 경로를 271ms 동안 200,000회 호출했습니다. 모두 성공 반환했지만 새 패닉 리포트는 0건이며 상태는 `not_reproduced_in_this_run`입니다. 나머지 세 경로는 `skipped_outside_verified_environment`였습니다. 성공 반환은 취약점 재현을 뜻하지 않습니다.

```sh
make test
python3 scripts/known-regression.py list
python3 scripts/known-regression.py run-all --duration 5 \
  --workdir runs/known/batch-001
python3 scripts/known-regression.py run --id CVE-2024-44285 \
  --duration 5 --iterations 5000000
```

배치가 중단된 경우 같은 옵션으로 이어 가세요.

```sh
python3 scripts/known-regression.py run-all --duration 5 \
  --workdir runs/known/batch-001 --resume
```

`run-all`은 사례에 공개 재현이 검증된 아키텍처와 OS 범위가 있을 때 이를 확인하고, 범위를 벗어난 사례는 건너뜁니다. 배치의 `summary.json`과 실행된 사례별 증거 디렉터리·`result.json`을 남깁니다. 이어서 실행할 때 중단 중이던 사례는 재실행하지 않고 미검증 증거로 보존합니다. AF_UNIX 공개 재현은 x86_64 Sonoma 14.2–14.4에서, AppleKeyStore 공개 시험은 arm64 macOS 26.1–26.2에서만 검증됐습니다. arm64 macOS 27.0.1 장비에서는 이번 배치에서 둘 다 건너뛰었습니다. [AIO/kqueue의 공개 macOS 코드](https://github.com/vschko/CaseStudies/blob/main/CVE-2026-84530/poc-macos.c)는 검증된 Mac 빌드나 아키텍처를 밝히지 않아 해당 결과 차단 탐침은 배치에서 건너뜁니다. 해당 사례를 의도적으로 단독 실행하려면 `--allow-outside-verified-environment`가 필요합니다.

`not_reproduced_in_this_run`은 해당 실행에서 패닉 리포트를 관찰하지 못했다는 뜻입니다. 리포트가 나오면 `unverified_panic_candidate`로 기록합니다. AIO/kqueue 탐침에서는 패닉 리포트가 없을 때 `candidate`, `unavailable`, `not_observed`가 각각 `unverified_disclosure_candidate`, `oracle_unavailable`, `not_reproduced_in_this_run`으로 기록됩니다. 이 결과만으로 CVE 일치를 판정할 수 없습니다. 분류기는 실행 시간 범위가 확정되고 카탈로그에서 검토한 패닉 문구가 정확히 일치할 때만 기존 CVE를 연결합니다. 현재 그런 검토된 서명은 없습니다. 일반적인 오류는 원본 리포트가 정확히 같을 때만 중복 처리하고, 서로 다른 리포트는 특징적인 패닉 문구와 커널 확장 정보가 함께 일치해야 묶습니다. 취약점 주장 전 전체 리포트, OS 버전, 재현 경로를 확인해야 합니다. 전용 Mac에서 배치를 완료했으며, AF_UNIX·AppleKeyStore·AIO/kqueue 탐침은 해당 장비에서 건너뛰어 실제 호출 검사는 하지 않았습니다.

## 원격 스모크 테스트

이 스크립트는 소스·스크립트·테스트·공개 취약점 목록·대상·시드를 테스트 Mac에 복사합니다. 모든 실행 파일을 빌드하고 C 자체 검증과 Python 단위 테스트를 실행한 뒤, 공개 취약점 목록 로딩 확인과 IOKit 서비스 스캔, 제한된 IOKit·ImageIO 퍼징을 수행합니다. 각 퍼징 실행은 새 증거 디렉터리를 사용합니다. SSH 암호 인증을 사용하는 경우 첫 접속에서 비밀번호를 입력하면 그 연결을 나머지 단계에서 재사용합니다.

```sh
./scripts/remote-smoke.sh USER@TEST_MAC IOHIDSystem 1
```

이 스크립트는 테스트 Mac의 `~/OdysseyFuzzer`를 사용합니다. 비밀번호나 개인키 내용은 채팅에 붙여넣지 마세요.

## 현재 범위

현재 대상은 IOKit 사용자 클라이언트의 동기 메서드 호출, 공개 IOSurface API, 일부 kqueue 이벤트 필터, 자기 태스크에 한정된 Mach VM 호출과 Mach 포트 메시징, 제한된 AF_UNIX 소켓 쌍 작업입니다. 임의의 Mach 메시지나 다른 태스크의 포트, 그 밖의 BSD 시스템 콜, 모든 드라이버의 유효 상태 전이, 커널 내부 커버리지 계측은 포함되지 않습니다. 따라서 발견량이나 커버리지를 보장하지 않으며, 피드백 증가가 곧 보안 취약점을 뜻하지도 않습니다. 패닉을 발견하면 재현 입력과 리포트를 보존하고 원인을 따로 분석해야 합니다.
