---
tags: [API, 계정]
상태: 만들어짐
원본: "docs/notes/src/03 API/계정 API.md"
---
# 계정 API

포털과 관리 콘솔이 사람 대신 부르는 주소입니다. 공통 규칙은 [[API 공통 규칙]]에 있습니다. `accounts`를 설정하지 않은 키 노드는 503으로 답합니다.

표에서 **세션**이라고 적은 것은 `session`(로그인할 때 받은 값)과 `source`(그 사람의 PC 주소)를 함께 보낸다는 뜻입니다.

## 신청과 활성화

순서는 [[흐름 02 계정 신청부터 활성화까지]]에 있습니다. 권한은 모두 `accounts.apply`이고, 모두 `source`를 함께 보냅니다.

| 주소 | 보내는 것 | 받는 것 |
| --- | --- | --- |
| `POST /v1/accounts/signup` | `name`, `email`, `dept`, `phone`, `ip`, `role`, `reason` | `handle`. 메일 인증을 기다리는 신청의 임시 번호 |
| `POST /v1/accounts/signup/resend` | `handle` | `ok` |
| `POST /v1/accounts/signup/verify` | `handle`, `code` | `id`(`R-0001`), `ip`, `expires`, `need`, `approvers`(이름, 이메일, 전화번호, 역할) |
| `POST /v1/accounts/activation/start` | `code` | `email`, `otp_uri`. **OTP의 비밀 값이 들어 있음.** 화면에 QR 코드로 한 번 보이고 남기지 않음 |
| `POST /v1/accounts/activation/finish` | `code`, `password`, `otp` | `recovery_codes`. 6개, 한 번만 |

이미 계정이 있는 주소로 신청해도 `handle`을 받습니다. 계정이 있다는 것은 메일로만 알립니다.

## 로그인과 세션

순서는 [[흐름 03 로그인과 세션]]에 있습니다. 권한은 모두 `accounts.login`입니다. 어느 문의 로그인인지는 설정이 정합니다.

| 주소 | 보내는 것 | 받는 것 |
| --- | --- | --- |
| `POST /v1/accounts/login/start` | `email`, `password`, `source` | `ticket`. 맞든 틀리든 받음 |
| `POST /v1/accounts/login/resend` | `ticket`, `source` | `ok` |
| `POST /v1/accounts/login/finish` | `ticket`, `otp`, `mail_code` 또는 `recovery_code`, `source` | `email`, `name`, `roles`, `approver`, `ip`, `door`, `first_login`, `session`, `until` |
| `POST /v1/accounts/session` | 세션 | 위와 같음. 화면을 열 때마다 물음 |
| `POST /v1/accounts/logout` | `session` | `ok` |

## 목록

권한은 모두 `accounts.read`이고 모두 세션을 보냅니다. **관리 콘솔로 로그인한 결재자, 보안 관리자, 감사자의 세션**이어야 합니다. 이름과 전화번호가 들어 있기 때문입니다.

| 주소 | 받는 것 |
| --- | --- |
| `POST /v1/accounts/list` | `accounts`: 이메일, 이름, 소속, 전화번호, IP, 역할, 결재 권한, 상태, 잠긴 까닭, 남은 복구 코드 수, MFA, 마지막 로그인, 막힌 곳, 조각 번호 |
| `POST /v1/accounts/approvers/list` | `approvers`: 결재 권한 보유자의 연락처 |
| `POST /v1/accounts/requests/list` | `requests`: 계정 신청(`R-`), `unverified`: 메일 인증을 기다리는 수 |
| `POST /v1/accounts/changes/list` | `changes`: 변경 요청(`C-`) |
| `POST /v1/accounts/firewall` | `nodes`: 노드마다 적용된 허용 목록과 마지막 확인 시각 |
| `POST /v1/accounts/nodes` | 노드 인증서의 상태 |
| `POST /v1/accounts/recovery` | 복구 저장 서버의 상태. 서버의 주소와 자세한 오류는 빼고 줌 |

신청과 변경 요청에는 승인한 사람과 시각, 필요한 수, 거부한 사람과 사유, 경고, 딸린 메일의 상태가 함께 옵니다.

## 내 계정과 변경 요청

순서는 [[흐름 04 계정 변경과 결재]]에 있습니다. 권한은 모두 `accounts.self`이고 모두 세션을 보냅니다.

| 주소 | 더 보내는 것 | 받는 것 |
| --- | --- | --- |
| `POST /v1/accounts/self` | | 내 계정, `password_set`, `otp_set`, `recovery_set`, `recent`(최근 인증 10건), `changes`(내 요청) |
| `POST /v1/accounts/self/otp/start` | `otp`(지금 앱) | `email`, `otp_uri` |
| `POST /v1/accounts/self/otp/finish` | `otp`(새 앱) | `ok` |
| `POST /v1/accounts/self/password` | `password`, `new_password`, `otp` | `ok` |
| `POST /v1/accounts/self/recovery` | `otp` | `recovery_codes`. 앞의 것은 모두 못 씀 |
| `POST /v1/accounts/changes` | `otp`, `kind`, `subject`, `reason`과 종류에 따라 `ip` · `roles` · `grant` | `id`(`C-0001`), `need`, `expires`, `approvers` |

`kind`는 `ip`, `roles`, `approver`, `mfa-reset`입니다. `ip`만 본인이 요청하고, 나머지는 콘솔로 로그인한 보안 관리자가 요청합니다.

## 결재

권한은 모두 `accounts.decide`이고, 모두 결재자의 세션과 **그 사람의 새 OTP**를 보냅니다. 한 번 쓴 OTP는 거부합니다.

| 주소 | 더 보내는 것 | 받는 것 |
| --- | --- | --- |
| `POST /v1/accounts/requests/{id}/approve` | `otp` | 그 신청 |
| `POST /v1/accounts/requests/{id}/reject` | `otp`, `reason` | 그 신청 |
| `POST /v1/accounts/changes/{id}/approve` | `otp` | 그 변경 요청 |
| `POST /v1/accounts/changes/{id}/reject` | `otp`, `reason` | 그 변경 요청 |
| `POST /v1/accounts/unlock` | `otp`, `email` | 빈 답 |

## 계정 관리

권한은 모두 `accounts.manage`이고 보안 관리자의 세션을 보냅니다.

| 주소 | 더 보내는 것 | 받는 것 |
| --- | --- | --- |
| `POST /v1/accounts/lock` | `email`, `reason` | `ok`. 바로 적용 |
| `POST /v1/accounts/activation/resend` | `email` | `ok`. 앞의 코드는 못 씀 |
| `POST /v1/accounts/mail/resend` | `request`(`R-` 또는 `C-` 번호) | `sent`. 실패한 메일만 |

## 방화벽 목록

순서는 [[흐름 05 방화벽 허용 목록]]에 있습니다. 사람의 세션 없이 방화벽 서비스가 부릅니다.

| 주소 | 권한 | 보내는 것 | 받는 것 |
| --- | --- | --- | --- |
| `POST /v1/firewall/sync` | `accounts.ips` | `applied`(지금 넣어 둔 목록의 이름), `restored`(되돌린 것이 있으면 `changed` 또는 `missing`) | `console`, `devices`, `revision`. 주소만 있고 누구 것인지는 없음 |

`devices`는 장비 접속을 위해 미리 만든 목록입니다. 아직 쓰는 곳이 없습니다.
