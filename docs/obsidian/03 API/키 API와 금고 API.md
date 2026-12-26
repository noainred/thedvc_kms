---
tags: [API, 키, 금고]
상태: 만들어짐
원본: "docs/notes/src/03 API/키 API와 금고 API.md"
---
# 키 API와 금고 API

공통 규칙은 [[API 공통 규칙]]에, 키의 층과 상태는 [[흐름 06 암호화와 금고]]에 있습니다. 지금 제품 안에서 이 API로 암호화하거나 금고를 쓰는 프로그램은 없습니다. 장비 접속을 만들 때 게이트 노드가 씁니다.

## 상태와 봉인

| 주소 | 권한 | 보내는 것 | 받는 것 |
| --- | --- | --- | --- |
| `GET /v1/sys/status` | `sys.status` | | `initialized`, `sealed`, `shares`, `threshold`, `progress`, `region`, `memory_locked`, `core_dumps_off`, `version` |
| `POST /v1/sys/unseal` | `sys.unseal` | `share` | 위와 같음 |
| `POST /v1/sys/unseal/reset` | `sys.unseal` | | 위와 같음. 지금까지 넣은 조각을 잊음 |
| `POST /v1/sys/seal` | `sys.seal` | | 위와 같음 |

## 키

| 주소 | 권한 | 보내는 것 | 받는 것 |
| --- | --- | --- | --- |
| `GET /v1/keys` | `keys.read` | | `keys`: 아래 "키 하나"의 목록 |
| `POST /v1/keys` | `keys.manage` | `name`, `type` (`aes256-gcm` 또는 `ed25519`) | 키 하나 |
| `GET /v1/keys/{name}` | `keys.read` | | 키 하나 |
| `GET /v1/keys/{name}/public` | `keys.read` | | `versions`: 버전마다 공개 키 |
| `POST /v1/keys/{name}/rotate` | `keys.manage` | | 키 하나. 새 버전이 생김 |
| `POST /v1/keys/{name}/disable` | `keys.manage` | | 키 하나. 바로 쓸 수 없게 됨 |
| `POST /v1/keys/{name}/enable` | `keys.manage` | | 키 하나 |
| `POST /v1/keys/{name}/schedule-deletion` | `keys.manage` | | 키 하나. 비활성인 키만, 30일 뒤 파기. `system` 키는 안 됨(400) |
| `POST /v1/keys/{name}/cancel-deletion` | `keys.manage` | | 키 하나. 비활성으로 돌아옴 |
| `POST /v1/keys/{name}/versions/{version}/{op}` | `keys.manage` | `op`는 `retire` 하나 | 키 하나. 그 버전의 비밀 부분을 없앰. 이 리전의 금고 키와 Ed25519 키의 옛 버전만 됨. 나머지는 400 |

키 하나: `name`, `type`, `created`, `state`, `delete_after`, `system`(키 노드 자신에게 필요한 키), `latest`, `versions`(각각 `version`, `created`, `state`, `retired`, `wrapped`, `public_key`).

- `state`는 `active`, `disabled`, `pending-deletion`, `destroyed`입니다.
- 버전의 `state`는 `current`, `decrypt-only`, `verify-only`, `retired`입니다.
- `wrapped`는 금고 키에만 있고, 그 버전으로 감싼 금고 값의 수입니다. 0이 아니면 그 버전의 폐기를 거부합니다(409).
- 키 이름은 소문자, 숫자, 하이픈으로 63자까지입니다.
- 복구 저장 서버를 이어 두었으면 생성과 회전은 그쪽에 닿은 뒤에만 됩니다. 아니면 503입니다.

## 암호화와 서명

| 주소 | 권한 | 보내는 것 | 받는 것 |
| --- | --- | --- | --- |
| `POST /v1/keys/{name}/encrypt` | `keys.encrypt` + `keys` | `plaintext`, `context` | `ciphertext` |
| `POST /v1/keys/{name}/decrypt` | `keys.decrypt` + `keys` | `ciphertext`, `context` | `plaintext` |
| `POST /v1/keys/{name}/rewrap` | `keys.encrypt` + `keys` | `ciphertext`, `context` | `ciphertext`. 값은 풀지 않고 감싼 키만 최신 버전으로 |
| `POST /v1/keys/{name}/sign` | `keys.sign` + `keys` | `message` | `signature` |
| `POST /v1/keys/{name}/verify` | `keys.sign` + `keys` | `message`, `signature` | `valid` |

- 값은 64 KiB까지입니다. 비밀번호와 SSH 키 같은 작은 비밀을 위한 것입니다.
- `context`는 이름과 값의 묶음이고 16개까지, 각각 256바이트까지입니다. 암호화할 때와 풀 때가 같아야 합니다.
- 암호문은 `dvck.v1.`, 서명은 `dvcs.v1.`으로 시작합니다.

## 금고

| 주소 | 권한 | 보내는 것 | 받는 것 |
| --- | --- | --- | --- |
| `GET /v1/vault` | `vault.list` | | `secrets`: 값 없는 목록 |
| `PUT /v1/vault/{device}/{account}` | `vault.write` | `kind` (`password` 또는 `ssh-key`), `value` | 항목 하나 |
| `GET /v1/vault/{device}/{account}` | `vault.read` | 주소 뒤에 `?version=N&reason=사유` | `value`, `info` |
| `DELETE /v1/vault/{device}/{account}` | `vault.write` | | 빈 답 |
| `POST /v1/vault/rewrap` | `keys.manage` | | `rewrapped`, `current`, `failed` |

항목 하나: `device`, `account`, `region`, `kind`, `version`, `versions`(아직 읽을 수 있는 버전), `created`, `updated`.

- 꺼낼 때마다 감사 로그에 남습니다. 기록할 수 없으면 값을 주지 않습니다.
- 장비와 계정의 이름은 영문, 숫자, `.`, `_`, `-`로 128자까지입니다.
- 같은 자리에 다시 넣으면 새 버전이 되고, 최근 5개를 둡니다.
