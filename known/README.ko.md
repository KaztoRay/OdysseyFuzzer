# 공개 취약점 회귀 입력

[English](README.md) · **한국어** · [日本語](README.ja.md)

이 디렉터리는 Apple이 이미 공개한 취약점의 재현 경로를 신규 결함 탐색과 구분합니다. 회귀 실행 결과에 CVE ID가 적혀 있어도 해당 결함이 재현되었다는 뜻은 아닙니다. 패닉 로그, 영향 버전, 호출 경로를 대조해 사람이 확인해야 합니다.

현재 포함한 `CVE-2024-44285`는 [Apple의 macOS Sequoia 15.1 보안 공지](https://support.apple.com/en-us/121564)에 IOSurface의 사용 후 해제 문제로 기록되어 있습니다. [공개 연구자의 재현 설명](https://github.com/tomitokics/IOSurface_poc18)에 따르면 macOS에서는 `IOSurfaceRoot` 셀렉터 57에 동시 호출을 보냅니다. 이 프로젝트는 그 경로를 시간과 호출 수가 제한된 별도 실행 파일로 구현했습니다.

최신 OS에서 같은 경로가 패닉을 일으켜도 기존 CVE와 동일한 결함이라고 자동 확정하지 않습니다. 실행기는 이를 `unverified_panic_candidate`로 기록하며, 회귀로 판정하려면 해당 CVE에 고유한 검증된 서명이 필요합니다. `scripts/triage-findings.py`는 특징적인 패닉 문구와 커널 확장 정보가 함께 일치할 때만 서로 다른 원본을 묶습니다. 일반적인 오류는 원본 리포트가 정확히 같은 경우에만 묶고, 각 실행에서 관찰된 사실은 별도로 보존합니다.
