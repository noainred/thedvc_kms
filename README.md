# the DVC Gate KMS

스토리지와 SAN 스위치 같은 관리 대상 장비에 들어가는 길을 하나로 모으고(접속 통제), 그 장비 비밀번호를 지키는 키를 따로 관리하는(키 관리) 제품의 설계 자료입니다.

지금 저장소에 있는 것은 **화면 시안과 설명 문서**이며, 실제로 동작하는 프로그램 코드는 아직 없습니다. 화면에 나오는 계정, IP, 장비 이름, 숫자는 모두 예시입니다.

## 들어 있는 것

| 위치 | 내용 |
| --- | --- |
| `docs/the_DVC_Gate_KMS_process_guide.pdf` | 전체 프로세스 안내 (A4 가로). 처음 보는 사람이 구성과 흐름을 이해하도록 그림 위주로 정리한 문서 |
| `docs/guide/` | 위 PDF를 만드는 스크립트 |
| `design/mockup/project/` | 화면 시안. 화면 한 장이 `.dc.html` 파일 하나이고 `canvas.json`이 배치를 담습니다 |
| `design/mockup/gen.py` | 시안을 만드는 스크립트. 화면 문구를 고칠 때는 이 파일을 고칩니다 |
| `design/mockup/gw/` | 장비 접속 화면의 바탕이 된 이전 시안. `gen.py`가 읽어서 씁니다 |

## 다시 만들기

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

## 읽을 때 알아 둘 점

- 포트 번호, 서버 대수, 승인 인원, 시간 값은 대부분 **가정한 값**입니다. 정해진 것과 가정, 미정 항목은 PDF 마지막 쪽에 나눠 적었습니다.
- `[회사 도메인]`, `[전화번호]`처럼 대괄호로 적은 곳은 아직 채우지 않은 자리입니다.
