# the DVC Gate KMS

스토리지와 SAN 스위치 같은 관리 대상 장비에 들어가는 길을 하나로 모으고(접속 통제), 그 장비 비밀번호를 지키는 키를 따로 관리하는(키 관리) 제품입니다.

지금 저장소에는 **화면 시안, 설명 문서, 개발 1단계인 키 노드의 첫 부분, 릴리스에 서명하는 도구와 서명된 릴리스를 설치하는 도구, 그리고 키 노드 서버용 설치 패키지(Rocky Linux 9 · 10)**가 있습니다. 포털, 게이트 노드, 관리 콘솔은 아직 코드가 없습니다. 시안에 나오는 계정, IP, 장비 이름, 숫자는 모두 예시입니다.

> 키 노드, 서명 도구, 설치 도구의 코드는 아직 외부 보안 검토를 받지 않았고, 키 노드는 한 대로만 동작합니다. 실제 장비의 비밀번호를 넣어 운영하기 전에 검토와 3중화가 먼저 필요합니다.

## 들어 있는 것

| 위치 | 내용 |
| --- | --- |
| `docs/the_DVC_Gate_KMS_process_guide.pdf` | 전체 프로세스 안내 (A4 가로). 처음 보는 사람이 구성과 흐름을 이해하도록 그림 위주로 정리한 문서 |
| `docs/guide/` | 위 PDF를 만드는 스크립트 |
| `design/mockup/project/` | 화면 시안. 화면 한 장이 `.dc.html` 파일 하나이고 `canvas.json`이 배치를 담습니다 |
| `design/mockup/gen.py` | 시안을 만드는 스크립트. 화면 문구를 고칠 때는 이 파일을 고칩니다 |
| `design/mockup/gw/` | 장비 접속 화면의 바탕이 된 이전 시안. `gen.py`가 읽어서 씁니다 |
| `cmd/kmsd/` | 키 노드 실행 파일 (Go) |
| `cmd/dvc-release/` | 릴리스에 서명하는 도구. 릴리스를 만드는 사람의 PC에서 씁니다 |
| `cmd/dvc-upgrade/` | 서명된 릴리스를 확인해 설치하고, 올라오지 않으면 되돌리는 설치 도구. 서버에서 씁니다 |
| `internal/` | 키 노드를 이루는 부분: `shamir`(키 조각), `kms`(키 계층 · 금고), `audit`(감사 로그), `storage`(저장), `api`(키 API). 업그레이드: `release`(릴리스 서명 확인), `signing`(서명 정책 · 서명 키 파일), `upgrade`(설치 · 되돌리기) |
| `configs/kmsd.example.json` | 키 노드 설정 파일 예시 |
| `configs/upgrade.example.json` | 설치 도구 설정 파일 예시 |
| `configs/dvc-release.example.json` | 서명 정책 파일 예시 |
| `.github/workflows/ci.yml`, `scripts/fuzz.sh` | 자동 검사와 퍼즈 테스트 |
| `scripts/bundle.sh` | 릴리스 묶음을 만드는 스크립트 |
| `packaging/` | 키 노드 서버용 설치 패키지: 서비스 등록 파일(`systemd/`), rpm 명세와 빌드 스크립트(`rpm/`), 설치 시험(`rpm/test/`) |
| `docs/the_DVC_Gate_KMS_all.pdf` | 안내서, 설계 내용, 시안 화면 전체, 저장소 문서를 한 파일로 묶은 것. `docs/all/`의 스크립트로 만듭니다 |

## 키 노드

키 노드는 장비 비밀번호와 OTP 비밀 값을 암호화해 보관하고, 게이트 노드가 요청할 때만 풀어 주는 서버입니다.

### 지금 되는 것

| 기능 | 내용 |
| --- | --- |
| 키 조각과 봉인 | 처음 한 번 루트 키를 만들고 5조각으로 나눕니다. 3조각이 모여야 키 노드가 열립니다(봉인 해제). 조각은 저장하지 않으며 다시 볼 수 없습니다 |
| 용도별 키 | 금고용 `vault-cred-<리전>`, OTP 시드용 `otp-seed`, 감사 로그 서명용 `audit-sign`. 새 버전으로 회전, 키 전체를 즉시 멈추는 비활성화와 재활성화, 30일 유예 뒤 삭제(취소 가능), 다 옮긴 옛 버전의 폐기 |
| 암호화 | 값마다 데이터 키를 하나씩 만들어 AES-256-GCM으로 암호화하고, 그 데이터 키를 용도별 키로 감쌉니다. 암호문은 키 이름과 맥락(리전, 장비, 계정)에 묶여 있어 다른 자리에 옮기면 풀리지 않습니다 |
| 금고 | 장비 계정의 비밀번호와 SSH 키를 버전별로 보관. 꺼낼 때마다 누가 어떤 사유로 꺼냈는지 기록 |
| 감사 로그 | 앞 기록의 해시를 이어 붙이고 Ed25519로 서명. 키 노드 없이도 `kmsd audit-verify`로 검증 |
| 키 API | TLS 1.3, 클라이언트 인증서 필수. 설정 파일에 적은 호출자만, 적어 준 일만, 적어 준 키(`vault-cred-*`처럼 앞부분으로도 지정)로만 할 수 있습니다 |
| 로컬 관리 소켓 | 서버 자신에서만 열리는 관리 통로. 초기화, 봉인 해제 같은 운영 명령이 이쪽으로 갑니다 |

감사 로그를 쓸 수 없으면 키를 쓰는 요청은 실패합니다. 기록 없이 비밀번호가 나가는 일이 없도록 한 것입니다.

### 아직 없는 것

- 계정, 역할, 결재 (포털 가입, OTP, 결재자 2명 승인)
- 키 노드 3중화와 대기 복제본, 복구 저장 서버로의 실시간 전송
- 노드 인증서 발급 (지금은 따로 만든 인증서 파일을 설정에 적어 줍니다)
- 루트 키 교체와 조각 재분배, HSM 연동, 호출 횟수 제한

### 빌드와 테스트

Go 1.26 이상이 필요합니다.

```bash
go build -o kmsd ./cmd/kmsd
```

```bash
go test -race ./...
```

### 자동 검사

푸시와 풀 리퀘스트마다 `.github/workflows/ci.yml`이 아래를 돌립니다. 액션은 커밋 해시로, 도구는 버전으로 고정했고 읽기 전용 토큰만 씁니다.

| 검사 | 내용 |
| --- | --- |
| 형식 · vet · 테스트 | `gofmt`, `go vet`, `go test -race`, `go mod tidy -diff`, `go mod verify` |
| 정적 분석 | staticcheck |
| 알려진 취약점 | govulncheck. 아무도 푸시하지 않아도 매주 월요일에 한 번 돕니다 |
| 퍼즈 테스트 | 밖에서 들어오는 데이터를 읽는 곳 11군데를 30초씩: 릴리스 버전 · 목록 · 서명 파일 · 압축 파일, 암호문, 키 조각, 감사 로그 |

퍼즈 테스트를 직접 더 오래 돌리려면:

```bash
scripts/fuzz.sh 5m
```

실패하는 입력이 나오면 Go가 그 패키지의 `testdata/fuzz/` 아래에 적어 둡니다. 고친 코드와 함께 저장소에 넣습니다.

### 띄워 보기

설정 파일에는 리전과 저장 위치가 꼭 있어야 합니다. `listen`을 적지 않으면 네트워크로는 열지 않고 로컬 관리 소켓만 엽니다. 전체 항목은 `configs/kmsd.example.json`에 있습니다.

```bash
echo '{"region":"kr","data_dir":"./kms-data"}' > kmsd.json
```

```bash
./kmsd server -config kmsd.json
```

다른 터미널에서 초기화하고 조각 3개를 넣습니다. `unseal`은 조각을 하나씩 물어봅니다.

```bash
./kmsd init -config kmsd.json
```

```bash
./kmsd unseal -config kmsd.json
```

```bash
./kmsd status -config kmsd.json
```

| 설정 항목 | 뜻 |
| --- | --- |
| `region` | 이 키 노드의 리전. 금고 키 이름과 금고 암호문에 들어갑니다 |
| `data_dir` | 저장 파일(`kms.db`)을 두는 디렉터리 |
| `audit_dir` | 감사 로그(`audit.log`)를 두는 디렉터리. 적지 않으면 `data_dir` |
| `admin_socket` | 로컬 관리 소켓 경로. 적지 않으면 `data_dir/admin.sock` |
| `listen` | 키 API의 주소와 포트. 예: `10.20.0.11:8200` |
| `tls` | 이 노드의 인증서와 키, 호출자 인증서를 서명한 CA. `listen`을 적으면 필수 |
| `clients` | 키 API를 부를 수 있는 호출자와 각자 할 수 있는 일 |

## 업그레이드

시안의 "업그레이드"와 "릴리스 서명" 화면이 설명하는 흐름 가운데, **릴리스에 서명하는 부분**과 **서버 한 대에서 릴리스를 확인하고 교체하는 부분**이 코드로 있습니다. 새 버전을 주기적으로 확인하고 서버들에 나눠 주는 부분은 아직 없습니다.

### 지금 되는 것

| 기능 | 내용 |
| --- | --- |
| 서명하기 | `dvc-release`가 서명 키를 만들어 비밀번호로 암호화한 파일로 두고(Argon2id + AES-256-GCM), 릴리스 목록(manifest)을 만들어 서명합니다. 비밀번호는 터미널에서만 입력받고, 12자 이상이어야 합니다 |
| 서명 확인 | 릴리스 목록에 붙은 Ed25519 서명을 서버에 고정해 둔 공개키로 확인합니다. 서명이 맞지 않으면 목록의 내용을 읽지도 않습니다. 이 확인을 끄는 설정은 없습니다 |
| 필요한 서명 수 | 서버의 신뢰 공개키 파일에 적은 수만큼, 서로 다른 키의 서명이 있어야 합니다. 키 2개를 두고 2개를 요구하면 서명 하나로는 설치되지 않습니다. 이 수는 꼭 적어야 하고, 적지 않은 파일은 읽지 않습니다 |
| 유효 기간 | 서명할 때 만료일을 목록에 적습니다. 서버는 만료된 릴리스와, 서버가 허용하는 기간(기본 90일)보다 길게 서명된 릴리스를 설치하지 않습니다. 이미 설치된 버전은 만료와 상관없이 계속 동작합니다 |
| 파일 확인 | 받은 파일의 크기와 SHA-256이 목록과 같아야 하고, 파일 안에 적힌 버전이 목록의 버전과 같아야 합니다. 확인한 사본만 풀어서, 확인 뒤에 파일이 바뀌는 일을 막습니다 |
| 풀기 | 일반 파일과 디렉터리만 받습니다. 링크, 장치 파일, 설치 디렉터리 밖을 가리키는 경로가 하나라도 있으면 전체를 거부합니다 |
| 더 높은 버전만 | 설치된 버전과 같거나 낮은 릴리스는 서명이 맞아도 거부합니다 |
| 서명 키 폐기 | 서명된 목록이 폐기한다고 적은 키는 그 뒤로 계속 거부합니다. 목록이 폐기하는 키의 서명은 그 목록의 서명 수에 넣지 않습니다. 폐기로 남은 키가 필요한 서명 수보다 적어지면, 신뢰 공개키 파일을 바꾸기 전까지 어떤 릴리스도 설치되지 않습니다 |
| 교체와 확인 | 링크 하나를 바꿔 한 번에 교체하고 서비스를 재시작한 뒤, 키 노드가 **새 버전이라고 스스로 답할 때까지** 기다립니다 |
| 자동 되돌림 | 정해 둔 시간 안에 새 버전으로 올라오지 않으면 이전 버전으로 돌리고 다시 확인합니다 |
| 되돌리기 | 이전 버전을 2개까지 남겨 두고, `rollback`으로 바로 앞 버전으로 돌아갑니다 |
| 중단된 작업 | 교체 도중에 멈췄으면 다음 실행은 거부하고, `recover`가 교체 전 버전으로 되돌립니다 |
| 기록 | 설치 도구는 자기 감사 로그에 시작, 완료, 거부, 되돌림을 남깁니다. 시작 기록을 쓸 수 없으면 아무것도 바꾸지 않습니다 |
| 권한 | 설치 디렉터리는 설치 도구(root)만 쓸 수 있어야 하고, 다른 계정이 쓸 수 있으면 실행을 거부합니다. 서비스 계정은 자기 프로그램을 고칠 수 없습니다 |

키 노드는 재시작하면 봉인됩니다. 설치 도구는 봉인된 키 노드를 정상으로 보며, 봉인 해제는 사람이 키 조각으로 합니다.

### 아직 없는 것

- **보안 토큰으로 서명하는 부분**. 서명 정책 파일은 토큰 방식(토큰 2개 또는 3개, 모두 서명)을 알고 서버도 여러 서명을 요구할 수 있지만, 토큰과 통신해 서명하는 코드는 토큰 없이 시험할 수 없어 만들지 않았습니다. 토큰 방식으로 `sign`을 실행하면 거부합니다
- 서명 방식을 바꿀 때 **신뢰 공개키를 서명된 변경으로 서버에 보내는 부분**. 지금은 서버의 신뢰 공개키 파일을 root가 직접 바꿉니다
- 만료가 다가오는 릴리스의 알림, 서명 정책을 관리 콘솔에서 내려받는 부분, 묶음 여러 개(플랫폼 여러 개)를 한 목록에 담아 서명하는 부분
- 새 버전을 주기적으로 확인하고 내려받는 부분, 게이트 노드에서 다른 서버로 나눠 주는 부분
- 적용 시간대, 한 대씩 순서대로 올리기, 진행 중인 세션을 기다리기
- 키 노드 업그레이드의 결재자 2명 승인, 알람 메일, 관리 콘솔의 "업그레이드" 화면
- 설치 도구의 감사 로그에는 해시 체인만 있고 서명이 없습니다(키 노드가 봉인된 상태에서도 돌아야 하기 때문입니다). 키 노드의 감사 로그로 옮기는 일이 남아 있습니다
- 컨테이너가 아닌 실제 서버에서의 시험

### 써 보기

릴리스를 만들 때 버전을 넣어 빌드합니다. 설치 도구는 키 노드가 답하는 버전을 이 값과 비교합니다.

```bash
go build -ldflags "-X main.version=1.5.0" -o kmsd ./cmd/kmsd
```

```bash
go build -o dvc-release ./cmd/dvc-release
```

```bash
go build -o dvc-upgrade ./cmd/dvc-upgrade
```

**릴리스를 만드는 PC에서.** 서명 키는 한 번만 만듭니다. 비밀번호를 두 번 묻고, 암호화한 키 파일과 공개키 파일(`release-key.json.pub`)을 씁니다.

```bash
dvc-release keygen -out release-key.json
```

서버에 둘 신뢰 공개키 파일을 만듭니다. `-required`는 릴리스에 필요한 서명 수입니다.

```bash
dvc-release trust -required 1 -out release-keys.json release-key.json.pub
```

묶음은 맨 위에 버전을 적은 `VERSION` 파일과 `bin/kmsd`가 있는 tar.gz입니다. 스크립트가 커밋된 코드로 빌드해 `dist/`에 만듭니다. 같은 커밋, 같은 버전, 같은 Go로 만들면 파일이 바이트까지 같아서, 다른 사람이 직접 만들어 SHA-256을 비교할 수 있습니다.

```bash
scripts/bundle.sh 1.5.0
```

서명 정책 파일(`configs/dvc-release.example.json`을 `dvc-release.json`으로 복사)이 있는 디렉터리에서 서명합니다. 묶음을 서버와 같은 방법으로 풀어 본 뒤에 비밀번호를 묻고, `manifest.json`과 `manifest.json.sig`를 씁니다. 이미 있는 파일은 덮어쓰지 않습니다.

```bash
dvc-release sign -version 1.5.0 -bundle dist/dvc-gate-kms-1.5.0-linux-amd64.tar.gz
```

서버로 보내기 전에 서버와 같은 방법으로 확인합니다.

```bash
dvc-release verify -trust release-keys.json -bundle dist/dvc-gate-kms-1.5.0-linux-amd64.tar.gz
```

| 서명 정책 항목 | 뜻 |
| --- | --- |
| `method` | `password`(비밀번호로 보호한 키) 또는 `token`(보안 토큰. 서명은 아직 만들지 않음) |
| `required` | 릴리스에 붙는 서명 수. `password`는 1, `token`은 2 또는 3 |
| `validity_days` | 서명 유효 기간. 7 ~ 365일 |

서명 정책 파일에는 비밀 값이 없습니다. 세 항목은 모두 적어야 하고, 모르는 항목이 있으면 읽지 않습니다. 키 파일은 본인만 읽을 수 있어야 하며(`chmod 600`), 다른 계정이 읽을 수 있으면 서명을 거부합니다.

**서버에서.** `release-keys.json`을 설치 도구 설정의 `trusted_keys` 위치에 둡니다. 다른 계정이 쓸 수 있으면 설치 도구가 거부합니다.

설치하지 않고 확인만 합니다.

```bash
dvc-upgrade verify -manifest manifest.json -sig manifest.json.sig -bundle bundle.tar.gz
```

확인하고 교체합니다.

```bash
dvc-upgrade install -manifest manifest.json -sig manifest.json.sig -bundle bundle.tar.gz
```

```bash
dvc-upgrade rollback
```

```bash
dvc-upgrade status
```

| 설정 항목 | 뜻 |
| --- | --- |
| `root` | 설치 디렉터리. 아래에 `releases/<버전>/`과 지금 쓰는 버전을 가리키는 `current` 링크가 생깁니다 |
| `trusted_keys` | 믿는 릴리스 서명 공개키와 필요한 서명 수(`required`)를 적은 파일. 지문(`SHA256:…`)과 키가 맞아야 읽습니다 |
| `audit_log` | 설치 도구의 감사 로그 |
| `restart` | 서비스를 재시작하는 명령. 절대 경로여야 하고 셸을 거치지 않습니다 |
| `admin_socket` | 키 노드의 로컬 관리 소켓. 여기로 실행 중인 버전을 묻습니다 |
| `health_timeout_seconds` | 새 버전이 올라올 때까지 기다리는 시간. 기본 60초 |
| `keep` | 남겨 둘 이전 버전 수. 기본 2 |
| `max_validity_days` | 받아들이는 서명 유효 기간의 상한. 7 ~ 365일, 기본 90일 |

## 서버에 설치하기 (Rocky Linux 9 · 10)

키 노드 서버용 rpm 패키지가 있습니다. 포털과 게이트 노드는 아직 코드가 없어 패키지도 없습니다.

| 패키지 | 내용 |
| --- | --- |
| `dvc-gate-kms-keynode` | 서비스 계정 `dvc-kms`, 서비스 `dvc-kmsd`, 디렉터리와 권한, 설치 도구 `dvc-upgrade` |
| `dvc-gate-kms-release-tools` | 서명 도구 `dvc-release`. 릴리스를 만드는 PC에 설치합니다. 서버에는 필요 없습니다 |

**키 노드 프로그램은 패키지에 들어 있지 않습니다.** 첫 버전도 그 뒤의 버전과 똑같이, 서명된 릴리스를 `dvc-upgrade`가 확인해서 설치합니다. 서명 없이 프로그램이 서버에 들어가는 길을 두지 않기 위해서입니다.

### 패키지 만들기

Rocky Linux 9 또는 10에서 만듭니다. `rpm-build`, `systemd-rpm-macros`, `golang`, `git`이 필요합니다. 소스 묶음을 만드는 단계만 네트워크를 쓰고(Go 모듈을 받습니다), 빌드 단계는 네트워크 없이 돕니다. 빌드하면서 테스트도 함께 돌립니다.

```bash
packaging/rpm/build.sh all 0.1.0 dist/rpm
```

패키지에는 서명이 없습니다. 저장소에 올리기 전에 회사의 키로 서명해야 합니다(`rpmsign`).

### 설치 순서

```bash
sudo dnf install ./dvc-gate-kms-keynode-0.1.0-1.el9.x86_64.rpm
```

키 노드 설정 파일을 씁니다. `configs/kmsd.example.json`이 예시입니다. 서비스 계정이 읽을 수 있어야 합니다.

```bash
sudo install -m 0640 -g dvc-kms kmsd.json /etc/dvc-kms/kmsd.json
```

릴리스를 만든 쪽에서 받은 신뢰 공개키 파일을 둡니다.

```bash
sudo install -m 0644 release-keys.json /etc/dvc-kms/release-keys.json
```

서명된 릴리스를 설치합니다. 서명, 유효 기간, 파일을 확인한 뒤 서비스를 시작하고, 키 노드가 그 버전이라고 답할 때까지 기다립니다.

```bash
sudo dvc-upgrade install -manifest manifest.json -sig manifest.json.sig -bundle dvc-gate-kms-1.5.0-linux-amd64.tar.gz
```

```bash
sudo systemctl enable dvc-kmsd
```

처음 한 번 초기화하고, 키 조각 3개로 봉인을 해제합니다. 키 조각은 이때 한 번만 화면에 나옵니다.

```bash
sudo kmsd init
```

```bash
sudo kmsd unseal
```

```bash
sudo kmsd status
```

`memory locked`와 `core dumps off`가 둘 다 `yes`여야 합니다.

### 설치되는 것

| 위치 | 소유 · 권한 | 내용 |
| --- | --- | --- |
| `/etc/dvc-kms/` | root:dvc-kms 750 | 설정. 서비스 계정은 읽기만 합니다. `tls/`에 노드 인증서와 키(640)를 둡니다 |
| `/etc/dvc-kms/upgrade.json` | root 644 | 설치 도구 설정. 패키지를 올려도 고친 내용은 그대로 남습니다 |
| `/opt/dvc-kms/` | root 755 | 릴리스. `releases/<버전>/`과 `current` 링크. root만 쓸 수 있습니다 |
| `/var/lib/dvc-kms/` | dvc-kms 700 | 키 저장 파일 |
| `/var/log/dvc-kms/` | dvc-kms 700 | 키 감사 로그 |
| `/var/log/dvc-upgrade/` | root 700 | 설치 도구의 감사 로그 |
| `/run/dvc-kms/admin.sock` | dvc-kms 600 | 로컬 관리 소켓. root만 닿을 수 있어 `kmsd` 명령은 `sudo`로 실행합니다 |
| `/usr/sbin/kmsd` | 링크 | 지금 설치된 릴리스의 `kmsd`를 가리킵니다 |

서비스 계정 `dvc-kms`는 비밀번호, 셸, 홈 디렉터리가 없습니다.

### 서비스에 건 제한

`packaging/systemd/dvc-kmsd.service`에 있습니다.

- 메모리 잠금에 필요한 권한(`CAP_IPC_LOCK`) 하나만 남기고 나머지 권한은 모두 없앱니다. 새 권한을 얻을 수도 없습니다
- 쓸 수 있는 곳은 `/var/lib/dvc-kms`, `/var/log/dvc-kms`, `/run/dvc-kms`뿐이고 나머지 파일 시스템은 읽기 전용입니다. 홈 디렉터리, 장치, 다른 프로세스는 보이지 않습니다
- 시스템 호출은 서비스에 필요한 묶음만 허용하고, 네트워크는 TCP/IP와 유닉스 소켓만 씁니다
- 코어 덤프와 스왑을 끕니다
- 설정 파일이나 설치된 릴리스가 없으면 시작하지 않습니다
- 패키지를 올리거나 지워도 키 노드를 재시작하지 않습니다. 재시작하면 봉인되기 때문입니다. 패키지를 지워도 키, 감사 로그, 설치된 릴리스는 남습니다

`systemd-analyze security dvc-kmsd`의 노출 점수는 1.5(OK)입니다.

### 확인한 것과 못 한 것

Rocky Linux 9.9와 10.3 컨테이너에서 패키지를 네트워크 없이 빌드하고, systemd를 띄운 컨테이너에 설치해 `packaging/rpm/test/server-test.sh`로 확인했습니다. 계정과 권한, 바뀐 묶음의 거부, 첫 릴리스 설치, 메모리 잠금, 서비스 계정이 프로그램을 고칠 수 없는 것, 초기화와 봉인 해제, 업그레이드, 낮은 버전의 거부, 되돌리기, 패키지 제거 뒤 데이터가 남는 것까지 두 OS에서 같은 결과가 나왔습니다. 패키지를 올릴 때 키 노드가 재시작하지 않는 것은 Rocky Linux 10에서 확인했습니다.

확인하지 못한 것:

- **SELinux.** 컨테이너에서는 SELinux가 꺼져 있습니다. 실제 서버(Enforcing)에서 `/opt/dvc-kms` 아래의 프로그램 실행과 소켓 생성이 정책에 걸리는지는 보지 못했습니다. 전용 SELinux 정책은 만들지 않았습니다
- **메모리 잠금 한도.** 시험 환경이 한도를 올리지 못하게 막혀 있어, 잠금은 `CAP_IPC_LOCK`으로만 확인했습니다
- 재부팅 뒤의 자동 시작, firewalld 설정, arm64 빌드
- 패키지 서명, 사내 패키지 저장소에 올리는 일

## 시안과 안내서 다시 만들기

시안:

```bash
python3 design/mockup/gen.py
```

PDF (Python 3, Node.js, Playwright의 Chromium이 필요합니다):

```bash
sh docs/guide/fetch_fonts.sh
```

```bash
python3 docs/guide/build.py
```

```bash
node docs/guide/render.js docs/the_DVC_Gate_KMS_process_guide.pdf
```

`render.js`는 쪽마다 남은 여백과 잘린 글자 수를 함께 출력합니다. `clip`이 비어 있지 않거나 `wide`가 0이 아니면 그 쪽의 내용이 넘친 것입니다.

전체 묶음 PDF (위에 더해 Python의 `pypdf`가 필요합니다). 안내서 PDF와 시안을 먼저 만든 뒤에 실행합니다:

```bash
python3 docs/all/build.py
```

## 읽을 때 알아 둘 점

- 포트 번호, 서버 대수, 승인 인원, 시간 값은 대부분 **가정한 값**입니다. 정해진 것과 가정, 미정 항목은 PDF 마지막 쪽에 나눠 적었습니다.
- `[회사 도메인]`, `[전화번호]`처럼 대괄호로 적은 곳은 아직 채우지 않은 자리입니다.
