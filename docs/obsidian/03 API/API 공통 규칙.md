---
tags: [API]
상태: 만들어짐
원본: "docs/notes/src/03 API/API 공통 규칙.md"
---
# API 공통 규칙

주소와 권한은 코드에서 확인한 것입니다. 노트를 만드는 스크립트가 코드의 주소와 이 폴더의 주소를 비교해서, 하나라도 빠지거나 없는 것을 적으면 멈춥니다.

> [!warning] 판올림 약속은 없습니다
> 이 API는 제품 안의 프로그램끼리 쓰는 것입니다. 외부 공개용이 아니고, 버전이 바뀔 때 모양을 지킨다는 약속도 없습니다.

## 들어가는 문 둘

| | 키 API | 로컬 관리 소켓 |
| --- | --- | --- |
| 주소 | 설정의 `listen` (8200) | `/run/dvc-kms/admin.sock` |
| 누가 | 포털, 게이트 노드 같은 다른 서버의 프로그램 | 키 노드 서버의 root |
| 확인하는 방법 | TLS 1.3과 클라이언트 인증서. 인증서의 이름(CN)을 설정의 `clients`에서 찾음 | 파일 권한 |
| 할 수 있는 일 | `clients`에 적어 준 것만 | 아래 두 가지를 뺀 전부 |

로컬 관리 소켓도 **사람을 대신하는 계정 요청**은 할 수 없고, **키 노드만 쓰는 키**(`otp-seed`, `mail-cred`, `node-ca`, `recovery`)는 쓸 수 없습니다.

키 노드가 여러 대면 리더의 8200만 열려 있습니다. 부르는 쪽은 모든 주소를 갖고 있다가 열려 있는 곳에 묻습니다. 리더가 아닌 노드의 소켓은 상태 조회, 봉인과 봉인 해제, `GET /v1/cluster`, 들어오기와 승격만 답합니다.

## 권한

`clients`의 한 줄은 이렇게 생겼습니다.

```json
{
  "name": "portal-kr-01",
  "allow": ["accounts.apply", "accounts.login", "accounts.self"],
  "door": "portal"
}
```

| 권한 | 할 수 있는 일 |
| --- | --- |
| `sys.status` | 봉인 상태를 읽기 |
| `sys.unseal` · `sys.seal` | 키 조각 입력 · 봉인 |
| `keys.read` | 키 목록과 공개 키 |
| `keys.manage` | 키 생성, 회전, 비활성화, 삭제 예약, 금고 옮겨 감싸기 |
| `keys.encrypt` · `keys.decrypt` · `keys.sign` | `keys`에 적은 키로 암호화 · 복호화 · 서명 |
| `vault.read` · `vault.write` · `vault.list` | 금고에서 꺼내기 · 넣고 지우기 · 값 없이 목록 |
| `accounts.apply` | 신청, 이메일 인증, 활성화를 전달 |
| `accounts.login` | 로그인을 전달하고 누가 로그인했는지 받기 |
| `accounts.read` | 계정, 신청, 변경, 방화벽, 노드, 복구 상태의 목록 |
| `accounts.self` | 내 계정, 변경 요청 |
| `accounts.decide` | 승인, 거부, 잠금 해제 |
| `accounts.manage` | 잠금, 활성화 코드 다시 보내기, 메일 다시 보내기 |
| `accounts.ips` | 방화벽이 들일 주소 |

설정에 적을 수 없는 것이 둘 있습니다. 표에서 **로컬**이라고 적은 것은 로컬 관리 소켓만, **노드**라고 적은 것은 이 키 노드가 발급한 인증서를 가진 쪽만 할 수 있습니다.

지켜지는 규칙:

- `keys`에는 이름이나 `vault-cred-*`처럼 앞부분을 적습니다. 적지 않으면 아무 키도 쓸 수 없습니다.
- `accounts.login`이 있으면 `door`(`portal` 또는 `console`)를 꼭 적습니다. 요청이 문을 고를 수 없습니다.
- `accounts.read` · `self` · `decide` · `manage`는 `accounts.login`이 있어야 줄 수 있습니다.
- `accounts.ips`에는 `sys.status` 말고 다른 권한을 함께 줄 수 없습니다.
- 모르는 권한이나 되풀이된 이름이 있으면 키 노드가 뜨지 않습니다.

## 보내고 받는 모양

- 본문은 JSON 하나이고 1 MiB까지입니다. **모르는 항목이 있으면 거부합니다.**
- 이진 값(`plaintext`, `message`, `value`, `csr`)은 base64입니다. 키 조각은 16진수 글자입니다.
- 시각은 RFC 3339(UTC)입니다.
- 답에는 늘 `Cache-Control: no-store`가 붙습니다.
- 사람을 대신하는 요청에는 `source`(그 사람의 PC 주소)를 함께 보냅니다. 감사 로그에 남고 횟수를 세는 데 씁니다.
- 로그인한 사람을 대신하는 요청에는 `session`과 `source`를 보냅니다. 누구인지는 키 노드가 세션에서 알아냅니다. 이메일로 사람을 지정할 수 없습니다.

## 오류

```json
{"error": "that did not match", "reason": "mismatch"}
```

`error`는 사람이 읽는 말이고, `reason`은 화면이 안내를 고를 때 쓰는 이름입니다. `reason`은 있을 때만 옵니다.

| 상태 코드 | 언제 |
| --- | --- |
| 400 | 모양이 틀림, 복호화 실패, 약한 비밀번호, 조각이 맞지 않음 |
| 401 | 클라이언트 인증서가 없음, 로그인하지 않음(`session`) |
| 403 | 권한 없음, 비밀번호 · OTP · 코드가 맞지 않음(`mismatch`). 어느 것이 틀렸는지는 말하지 않음 |
| 404 | 없음 |
| 409 | 지금 상태에서는 안 됨, 이미 있음, 아직 쓰이고 있음 |
| 429 | 너무 많은 요청 |
| 500 | 감사 로그를 쓸 수 없어 하지 않음, 디스크가 확정하지 않음, 도중에 리더를 잃음 |
| 502 | 메일 서버가 받지 않음 (로컬 소켓의 메일 시험만) |
| 503 | 봉인됨, 초기화 전, 다른 노드가 리더, 복구 저장 서버가 확인해 주지 않아 새 키를 만들 수 없음, 노드 인증서가 더는 유효하지 않음(`node`) |

`reason`의 이름: `mismatch`, `session`, `password`, `node`, `email`, `phone`, `ip`, `role`, `kind`, `approvers`, `requester`, `follower`(다른 노드가 리더), `email.domain`(회사 메일이 아님), `password.same`(지금 비밀번호와 같음), `last.approver` · `last.auditor` · `last.security`(남는 사람이 없음), 그리고 입력 칸마다 `이름.required` · `이름.long` · `이름.characters` · `이름.link`.

> [!important] 500과 503은 다릅니다
> 503은 아무것도 하지 않았다는 뜻입니다. 500 가운데 "디스크가 확정하지 않음"과 "도중에 리더를 잃음"은 **됐는지 알 수 없다**는 뜻입니다. 다시 보내기 전에 상태를 먼저 봅니다.

## 주소 목록

- [[키 API와 금고 API]]
- [[계정 API]]
- [[로컬 관리 소켓 API]]
- [[노드끼리의 API]]
- [[화면 주소]] (사람의 브라우저가 여는 것)
