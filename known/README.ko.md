# 공개 취약점 회귀 입력

[English](README.md) · **한국어** · [日本語](README.ja.md)

`known_issues.json`은 공개된 취약점의 일부 경로를 신규 결함 후보와 분리해 기록합니다. 카탈로그에 등록되었다는 사실은 탐침이 있다는 뜻이지 해당 CVE가 재현됐다는 뜻이 아닙니다. 공개 정보, 제한된 실행이 가능한 재현 경로, 적합한 시험 환경이 필요하므로 모든 기존 취약점을 포함하지 않습니다.

- `CVE-2024-44285`: [Apple의 macOS Sequoia 15.1 보안 공지](https://support.apple.com/en-us/121564)는 IOSurface의 사용 후 해제를 설명합니다. [연구자의 공개 재현 자료](https://github.com/tomitokics/IOSurface_poc18)는 `IOSurfaceRoot` 셀렉터 57에 동시 호출을 보냅니다. `build/known-44285`는 실행 시간과 호출 횟수를 제한해 이 경로를 시험합니다. 전용 Mac의 macOS 27.0.1에서 기존에 수행한 제한 실행에서는 패닉 리포트가 없었습니다. 자세한 기록은 [RESULTS.md](../RESULTS.md)에 있습니다.
- `CVE-2024-27815`: [Apple의 macOS Sonoma 14.5 보안 공지](https://support.apple.com/en-us/120903)는 XNU의 범위 밖 쓰기를 설명합니다. [연구자의 재현 코드](https://github.com/jprx/CVE-2024-27815/blob/main/TURPENTINE.c)와 [분석](https://jprx.io/cve-2024-27815/)은 길이가 지나치게 큰 AF_UNIX 데이터그램 바인드 주소 뒤의 0바이트 쓰기를 설명하며, x86_64 Sonoma 14.2–14.4에서 검증됐습니다. `build/known-27815`는 공개된 오프셋 224의 31바이트 표식과 작은 반복 횟수 상한을 사용합니다. 전용 Mac이 오프라인이어서 아직 실행하지 못했습니다. 실행기는 공개 재현 범위 밖의 아키텍처나 OS에서 이 사례를 건너뜁니다.
- `CVE-2026-20637`: [Apple의 macOS Tahoe 26.3 보안 공지](https://support.apple.com/en-us/126348)는 AppleKeyStore의 사용 후 해제를 설명합니다. [공개한 연구자의 재현 코드](https://github.com/0xjohnnydev/CVE-2026-20637-AppleSEPKeyStore-UAF)는 사용자 클라이언트 메서드 호출과 연결 닫기를 경합시키며, arm64 macOS 26.1–26.2에서 시험했다고 밝힙니다. `build/known-20637`은 AppleKeyStore 타입 0의 열기·호출·닫기 순서를 제한된 횟수로 시험합니다. 전용 Mac이 오프라인이어서 아직 실행하지 못했습니다. 이 공개 자료가 기존 M2 macOS 27.0.1 대상에서 재현된다는 근거는 아닙니다.
- `CVE-2026-84530`: [Apple의 macOS Tahoe 26.7 보안 공지](https://support.apple.com/en-us/149042)는 커널 정보 노출 문제를 설명합니다. [공개한 연구자의 macOS 코드](https://github.com/vschko/CaseStudies/blob/main/CVE-2026-84530/poc-macos.c)는 AIO/kqueue에 저장된 이벤트 데이터 경로를 사용하지만 검증한 Mac의 빌드나 아키텍처는 밝히지 않습니다. `build/known-84530`은 최대 5초 동안 제한된 관찰을 수행하며, 민감한 원본 값 없이 집계와 `oracle=candidate|not_observed|unavailable`만 출력합니다. `candidate`는 미검증 신호이지 CVE 일치 판정이 아닙니다. 전용 Mac이 오프라인이므로 실행 검증은 아직 없습니다.

전용 Mac에서 SSH로 빌드와 검사를 마친 뒤 `python3 scripts/known-regression.py run-all --duration 5 --workdir runs/known/batch-001`을 실행하면 적합한 사례를 차례로 검사합니다. 배치에는 `summary.json`, 실행된 사례마다 별도의 `result.json`, 직전 입력, 수집된 리포트 증거가 남습니다. 중단 후에는 같은 옵션과 `--resume`으로 이어 가세요. 진행 중이던 사례는 자동 재실행하지 않고 미검증 증거로 보존합니다. 단일 사례는 `run --id CVE-ID`로 선택하며, 공개 재현 환경 밖에서 시도하려면 `--allow-outside-verified-environment`도 필요합니다. `CVE-2026-84530` 공개 macOS 코드에는 검증된 Mac 빌드·아키텍처 범위가 없으므로 배치가 그 범위로 거르지 않고 전용 Mac에서 시도할 수 있습니다. 실행 자체로 적용 가능성이 확인되지는 않습니다.

`not_reproduced_in_this_run`은 해당 실행에서 패닉 리포트를 관찰하지 못했다는 뜻입니다. 리포트가 있으면 실행기는 `unverified_panic_candidate`로 표시합니다. 분류기는 실행 시간이 확정된 리포트의 패닉 문구가 카탈로그의 검토된 정확한 서명과 일치할 때만 CVE를 연결합니다. 현재 카탈로그에 그런 서명은 없습니다. 관련 구성 요소 이름이나 직전 입력은 맥락 정보이며 결함의 신원을 증명하지 않습니다. 일반적인 오류는 원본이 정확히 같을 때만 중복 처리하고, 서로 다른 리포트는 특징적인 패닉 문구와 커널 확장 정보가 함께 일치해야 묶습니다. 전체 리포트, 영향 OS 버전, 호출 경로는 사람이 확인해야 합니다.

`CVE-2026-84530`에서 패닉 리포트가 없다면 실행기는 `oracle=candidate`를 `unverified_disclosure_candidate`, `oracle=unavailable`을 `oracle_unavailable`, `oracle=not_observed`를 `not_reproduced_in_this_run`으로 기록합니다. 이 상태만으로 특정 OS 빌드에서 공개된 문제의 존재나 부재가 확정되지는 않습니다.
