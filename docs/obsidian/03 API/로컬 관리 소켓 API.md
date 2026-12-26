---
tags: [API, 운영]
상태: 만들어짐
원본: "docs/notes/src/03 API/로컬 관리 소켓 API.md"
---
# 로컬 관리 소켓 API

키 노드 서버 안에서 `kmsd` 명령이 쓰는 주소입니다. 네트워크의 어떤 호출자에게도 줄 수 없습니다. 사람이 직접 부를 일은 없고, 무엇이 가능한지 보려는 목록입니다. 명령은 [[명령 모음#kmsd]]에 있습니다.

이 소켓으로는 [[키 API와 금고 API]]의 주소도 모두 쓸 수 있습니다(키 노드만 쓰는 키는 빼고).

표의 **승인**은 활성화된 결재자가 있을 때 `approval`(그 사람의 `email`과 `otp`)을 함께 보내야 한다는 뜻입니다. 결재자가 아직 없으면 묻지 않습니다.

## 키 조각

| 주소 | 보내는 것 | 하는 일 |
| --- | --- | --- |
| `POST /v1/sys/init` | `shares`, `threshold` | 한꺼번에 초기화하고 조각을 모두 돌려줌. **시험용**(`-print-all`) |
| `POST /v1/sys/init/begin` | `shares`, `threshold` | 초기화를 시작. `id`, `until`을 받음 |
| `POST /v1/sys/share/show` | `id`, `number` | 그 번호의 조각 하나 |
| `POST /v1/sys/share/confirm` | `id`, `number`, `share` | 적은 것이 맞는지 확인. `left`: 남은 수 |
| `POST /v1/sys/share/drop` | `id` | 그만둠. 만든 것을 버림 |
| `POST /v1/sys/init/finish` | `id` | 모두 확인된 뒤 확정 |
| `POST /v1/sys/rekey/plan` | `holders`, `threshold`, `reason` | 누가 새 조각을 갖는지, 무엇이 필요한지 |
| `POST /v1/sys/rekey/begin` | 위와 `shares`(현재 조각), `approvals`(결재자 2명의 `email`, `otp`) | 교체를 시작 |
| `POST /v1/sys/rekey/finish` | `id` | 확정. 여기서 비로소 바뀜 |
| `POST /v1/sys/rekey/stop` | `reason` | 진행 중인 교체를 멈춤 |
| `GET /v1/sys/root-key` | | 조각의 수, 누가 갖는지, 바꾼 내력. 키는 주지 않음 |

## 백업

| 주소 | 하는 일 |
| --- | --- |
| `GET /v1/sys/backup` | 켜져 있는지, 마지막 백업, 같은 디스크인지, 어느 조각으로 열리는지 |
| `POST /v1/sys/backup` | 바로 하나 만듦. 이미 만드는 중이면 409 |

## 계정과 메일

| 주소 | 보내는 것 | 하는 일 |
| --- | --- | --- |
| `GET /v1/accounts/setup` | | 첫 관리자를 등록했는지, 메일을 시험했는지 |
| `POST /v1/accounts/setup` | `admins` | 첫 관리자 등록. 한 번만, 메일 시험 뒤에만 |
| `POST /v1/accounts/emergency/plan` | `kind`, `email`, `ip`, `reason` | 무엇이 바뀌는지 미리 봄 |
| `POST /v1/accounts/emergency` | 위와 `shares` | [[비상 복구]]. `kind`는 `ip`, `unlock`, `mfa-reset`, `approver` |
| `GET /v1/mail/password` | | 비밀번호가 있는지와 넣은 시각. 값은 주지 않음 |
| `PUT /v1/mail/password` | `password` | 메일 서버의 비밀번호를 넣음. 메일 시험을 다시 해야 함 |
| `DELETE /v1/mail/password` | | 지움 |
| `POST /v1/mail/test` | `to` | 시험 메일. 메일 서버가 받지 않으면 502 |

## 노드 인증서

| 주소 | 보내는 것 | 하는 일 |
| --- | --- | --- |
| `GET /v1/nodes` | | 노드와 노드 CA의 상태 |
| `POST /v1/nodes/ca/request` | `new`(새 키로) | 노드 CA의 인증서 요청. 요청과 SHA-256을 받음 |
| `POST /v1/nodes/ca/install` | `cert`, `root`, `new_root`, `try`, 승인 | 서명된 인증서를 넣음. `try`는 넣지 않고 확인만 |
| `POST /v1/nodes/{name}/code` | `reason`, `try`, 승인 | 등록 코드. 1시간, 한 번 |
| `POST /v1/nodes/{name}/revoke` | `reason` | 바로 막음. 급할 때 쓰는 것이라 승인을 받지 않고 메일로 알림 |

## 복구 저장 서버 잇기

| 주소 | 보내는 것 | 하는 일 |
| --- | --- | --- |
| `GET /v1/recovery` | | 어디까지 갔는지, 무엇이 문제인지, 새 키를 만들 수 있는지 |
| `POST /v1/recovery/set` | `address`, `code`, `reason`, 승인 | 코드로 이음 |
| `POST /v1/recovery/off` | `reason`, 승인 | 끊음 |

## 클러스터

| 주소 | 보내는 것 | 하는 일 |
| --- | --- | --- |
| `GET /v1/cluster` | | 구성원, 리더, 누가 뒤처졌는지 |
| `POST /v1/cluster/begin` | `reason`, 승인 | 이 노드를 첫 구성원으로 |
| `POST /v1/cluster/invite` | `standby`, `reason`, 승인 | 새 노드의 코드. 1시간, 한 번 |
| `POST /v1/cluster/join` | `leader`, `code`, `discard`와 `reason` | 새 노드에서. 자기 키를 버리고 들어올 때는 승인도 필요 |
| `POST /v1/cluster/promote` | `reason`, `shares` | 남은 한 대를 새 원본으로. 키 조각 3개 |
| `POST /v1/cluster/remove` | `name`, `reason`, 승인 | 구성원을 뺌. 과반이 되지 않으면 거부 |
| `POST /v1/cluster/hand-over` | `name`(비우면 알아서) | 리더를 넘김 |

순서와 까닭은 [[키 노드 여러 대]]와 [[키 노드 3중화 설계]]에 있습니다.
