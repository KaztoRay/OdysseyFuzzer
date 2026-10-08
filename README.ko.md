# OdysseyFuzzer

[English](README.md) · **한국어** · [日本語](README.ja.md)

macOS XNU로 이어지는 IOKit 사용자 클라이언트와 IOSurface API를 퍼징합니다. 범용 퍼저는 서비스·오픈 타입을 선택해 `IOConnectCallMethod` 입력을 변이합니다. IOSurface 퍼저는 유효한 표면을 만들고 잠금, 평면 접근, 조회, 단건·일괄 속성 직렬화, Mach 포트 공유, 사용 횟수, purge 상태 전이를 시험합니다. 커널 내부 코드 커버리지 대신 반환값과 동작 결과를 블랙박스 피드백으로 사용합니다.

Apple Security Bounty의 분류 및 제출 증빙과의 관계는 [BOUNTY.md](BOUNTY.md)에 정리했습니다.
전용 Mac에서 측정한 실행 결과는 [RESULTS.md](RESULTS.md)에 기록합니다.
공개 취약점의 회귀 실행과 중복 제거 기준은 [known/README.ko.md](known/README.ko.md)에 정리했습니다.

## 빌드와 점검

macOS와 Xcode Command Line Tools가 필요합니다.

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

수집한 IOSurface 사례 3,696개를 버전이 있는 `seeds/` 스냅샷과 SHA-256 매니페스트로 보관합니다. 새 작업 디렉터리에 가져오면 이전 피드백을 이어서 사용할 수 있습니다. 가져오기 도구는 제공된 압축 파일을 매니페스트와 대조합니다. 같은 파일은 건너뛰고 내용이 충돌하는 파일은 덮어쓰지 않습니다.

```sh
python3 scripts/import-corpus.py --archive seeds/iosurface-2026-10-08.tar.gz \
  --workdir runs/IOSurface-structured
```

여러 클라이언트를 순회하려면 캠페인 실행기를 사용합니다. 대상마다 별도 코퍼스를 유지하며, `--cycles 0`은 중단할 때까지 반복합니다. 기본 대상 파일은 테스트 Mac에서 관찰한 Apple IOKit 진입점으로 제한합니다.

```sh
python3 scripts/campaign.py --targets targets/macos-kernel.tsv --per-target-seconds 60 \
  --workers 2 --cycles 1
```

`--selector-file`로 개행으로 구분된 셀렉터 번호를 주면 실행의 90%를 해당 번호에 집중하고 나머지는 전체 범위를 탐색합니다. 입력 길이는 흔한 구조체 크기를 우선 사용합니다. `profile --class CLASS --type N --selector-max 64`는 한 서비스의 빈 입력 호출 결과를 기록합니다. 각 호출 직전의 셀렉터를 표준 오류에 남기므로 호출이 멈춰도 마지막 시도를 확인할 수 있습니다. 프로파일 결과의 반환 코드 차이만으로 유효한 보안 취약점이라고 판단하지 않습니다.

하나의 호출이 멈춰도 범위를 좁혀 확인하려면 각 셀렉터를 별도 프로세스에서 호출하는 실행기를 사용합니다. `--timeout`에 걸린 프로세스를 종료할 수 없는 경우 실행기를 중단하고 해당 셀렉터와 PID를 기록합니다.

```sh
python3 scripts/profile-sweep.py --class IOHIDSystem --name IOHIDSystem \
  --type 1 --start 0 --end 64 --timeout 2 --output runs/iohid-profile.tsv
```

## 패닉 리포트 수집

재부팅 뒤 다음 퍼징 실행을 시작하기 전에 대상 Mac에서 실행합니다.

```sh
python3 scripts/collect-panics.py runs/IOHIDSystem-1
```

최근 실행 시작 이후 생성된 `.panic` 리포트와 이름이 `Kernel-`, `Kernel_`, `panic-`, `panic_`으로 시작하는 `.ips` 리포트, 해당 실행에서 갱신된 각 워커의 마지막 입력을 `runs/IOHIDSystem-1/panics/`에 복사합니다. 리포트는 SHA-256으로 중복을 식별합니다. 패닉 리포트가 없으면 manifest 상태는 `no_panic_report`입니다. 리포트가 다른 형식으로 저장되는 macOS 버전이라면 원본을 별도로 보관하세요.

수집된 리포트의 중복 그룹을 보려면 `python3 scripts/triage-findings.py runs --list`를 실행합니다. 처음 등장한 그룹만 보려면 `--list` 없이 실행합니다. 이미 처리한 원본 로그는 다시 발견으로 세지 않으며, 근거가 부족한 패닉은 다른 원인을 합쳐 버리지 않도록 정확한 원본만 중복 처리합니다.

## 공개 취약점 회귀 실행

`make test` 뒤 전용 Mac에서 공개된 IOSurface 동시 호출 경로를 제한된 횟수로 확인할 수 있습니다. 실행마다 별도의 증거 디렉터리가 생기고 패닉 수집·중복 분류가 자동으로 이어집니다.

```sh
python3 scripts/known-regression.py list
python3 scripts/known-regression.py run --id CVE-2024-44285 \
  --duration 5 --iterations 5000000
```

결과의 `not_reproduced_in_this_run`은 해당 실행에서 패닉을 관찰하지 못했다는 뜻입니다. `previously_disclosed_candidate`나 `possible_post_fix_regression`도 취약점 확인 판정이 아니며, 커널 로그와 OS 버전을 별도로 확인해야 합니다.

## 원격 스모크 테스트

이 스크립트는 이 저장소를 테스트 Mac에 복사하고 빌드·자체 검증·서비스 스캔·10초 퍼징을 실행합니다. SSH 암호 인증을 사용하는 경우 첫 접속에서 비밀번호를 입력하면 그 연결을 나머지 단계에서 재사용합니다.

```sh
./scripts/remote-smoke.sh USER@TEST_MAC IOHIDSystem 1
```

이 스크립트는 테스트 Mac의 `~/OdysseyFuzzer`를 사용합니다. 비밀번호나 개인키 내용은 채팅에 붙여넣지 마세요.

## 현재 범위

현재 대상은 IOKit 사용자 클라이언트의 동기 메서드 호출과 공개 IOSurface API입니다. 임의의 Mach 메시지, BSD 시스템 콜, 모든 드라이버의 유효 상태 전이, 커널 내부 커버리지 계측은 포함되지 않습니다. 따라서 발견량이나 커버리지를 보장하지 않으며, 피드백 증가가 곧 보안 취약점을 뜻하지도 않습니다. 패닉을 발견하면 재현 입력과 리포트를 보존하고 원인을 따로 분석해야 합니다.
