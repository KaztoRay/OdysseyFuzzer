#!/bin/sh
# SSH reads this script's stdout directly; the password is not saved to a file.
[ "${SSH_ASKPASS:-}" = "$0" ] || exit 1
/usr/bin/osascript <<'APPLESCRIPT'
set response to display dialog "테스트 Mac의 SSH 비밀번호를 입력하세요" default answer "" with hidden answer buttons {"취소", "확인"} default button "확인"
return text returned of response
APPLESCRIPT
