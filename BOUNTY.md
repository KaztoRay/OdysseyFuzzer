# Apple Security Bounty에 맞춘 검증 기준

이 프로젝트는 소유자가 허가한 Mac에서 로컬 IOKit, IOSurface, kqueue, AF_UNIX 소켓, 자기 프로세스의 Mach VM 및 Mach 포트 인터페이스를 시험합니다. Apple의 [분류](https://security.apple.com/bounty/categories/), [제출 지침](https://security.apple.com/bounty/guidelines/), [약관](https://security.apple.com/terms-and-conditions/)에 따라 결과를 다음 단계로 구분합니다.

1. **입력 반응:** 반환 코드나 출력 크기가 달라졌습니다. 탐색용 피드백일 뿐 취약점이 아닙니다.
2. **재현 가능한 결함:** 같은 입력으로 충돌, 커널 패닉 또는 보안 경계 위반을 반복 확인하고 로그를 보관했습니다.
3. **보안 영향 확인:** 실제 사용자에게 영향을 줄 수 있는 공격 경로, 필요한 권한, 얻는 제어·데이터·권한을 PoC로 입증했습니다.
4. **제출 준비:** 최신 공개 macOS와 표준 구성에서 재현하고, 정확한 단계·소스·실행 파일·로그를 사람의 검토를 거쳐 묶었습니다. 적용되는 분류에 Target Flag가 요구된다면 Apple의 [Target Flag 지침](https://security.apple.com/bounty/target-flags/)에 맞는 증거가 필요합니다.

로컬 API 호출에서 패닉이 났다는 사실만으로 네트워크·브라우저 공격 또는 샌드박스 탈출 분류에 해당하지 않습니다. macOS 전용 분류에는 Gatekeeper, TCC, 샌드박스 탈출에 대한 별도 기준이 있으며, 해당 보안 경계를 실제로 넘는 PoC가 필요합니다. 명시된 분류와 일치하지 않더라도 Apple은 사용자 보안에 영향을 주는 문제를 검토할 수 있다고 안내합니다.

`scripts/collect-panics.py`는 실행 정보, OS 빌드, 하드웨어, SIP 상태, 패닉 로그, 마지막 입력과 재생 명령을 실행별 불변 수집 기록에 보관합니다. 시작·종료 시각이 모두 있으면 그 시간 범위의 리포트를 연결하고, 종료 기록이 없으면 귀속을 불확실하게 표시합니다. 패닉 리포트가 있으면 manifest의 `validation_status`는 검토 전까지 `unverified_candidate`, 없으면 `no_panic_report`입니다. 자동으로 취약점이나 보상 대상이라고 판정하거나 제출하지 않습니다.

ImageIO 사용자 공간 검사에서는 `scripts/collect-userland-crashes.py`와 `scripts/triage-userland.py`가 충돌 리포트와 직전 입력을 보존하고 반복 보고를 묶습니다. 사용자 프로세스 충돌이나 새로운 출력만으로 보안 영향이 확인되지는 않습니다. 저장된 입력의 재현, 원인 분석, 영향 범위 검토를 거쳐야 합니다.

`known/`의 회귀 입력은 이미 공개된 CVE와 연결되며 신규 바운티 후보로 표시하지 않습니다. 같은 경로에서 최신 버전의 패닉이 생겨도 기존 결함과 동일한지, 수정 후 재발인지, 다른 원인인지를 로그와 재현 실험으로 구분합니다. `scripts/triage-findings.py`는 중복 로그를 묶지만 그 분류도 사람의 검증을 대체하지 않습니다. Apple은 최초의 완전하고 실행 가능한 보고에만 보상을 제공한다고 안내합니다.

Apple 약관은 소유하지 않은 장비의 훼손·방해와 다른 사용자에게 영향을 줄 수 있는 Apple 서비스 공격을 제한하고, Apple Pay·비공개 시스템·제3자 서비스를 범위에서 제외합니다. 수정을 배포하고 보안 권고를 공개하기 전까지 발견 내용을 Apple 외부에 공개하지 않아야 바운티 자격을 유지할 수 있습니다. 실제 제출 전에는 최신 지침을 다시 확인하세요.
