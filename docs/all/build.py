# -*- coding: utf-8 -*-
"""Builds docs/the_DVC_Gate_KMS_all.pdf: everything written so far in one file.

  part 1  the process guide          (docs/the_DVC_Gate_KMS_process_guide.pdf, as is)
  part 2  the design specification   (written here, from what the code and the mockup say)
  part 3  every mockup screen        (design/mockup/project, one page per screen)
  part 4  the documents in the repository (README.md, CLAUDE.md, docs/, example configurations)

Needs Python 3 with pypdf, Node.js and Playwright's Chromium, and the fonts
that docs/guide/fetch_fonts.sh downloads.

    python3 docs/all/build.py
"""
import html, json, os, re, subprocess, sys
from pypdf import PdfReader, PdfWriter

D = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(D))
FONTS = os.path.join(ROOT, 'docs', 'guide', 'fonts')
BOARDS = os.path.join(ROOT, 'design', 'mockup', 'project')
GUIDE = os.path.join(ROOT, 'docs', 'the_DVC_Gate_KMS_process_guide.pdf')
OUT = os.path.join(ROOT, 'docs', 'the_DVC_Gate_KMS_all.pdf')
TMP = os.path.join(D, '.build')
DATE = '2026-12-25'
A4W = 841.89  # A4 landscape width in points

CSS = """
@font-face{font-family:'NK';src:url('file://%(f)s/NotoSansKR.ttf');font-weight:100 900}
@font-face{font-family:'JM';src:url('file://%(f)s/JetBrainsMono.ttf');font-weight:100 800}
@page{size:A4 landscape;margin:14mm 16mm 14mm}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:'NK',sans-serif;color:#111827;font-size:11.5px;line-height:1.6;-webkit-print-color-adjust:exact;print-color-adjust:exact}
h1{font-size:24px;font-weight:700;margin:0 0 4px;letter-spacing:-0.3px;line-height:1.3}
h2{font-size:16px;font-weight:700;margin:22px 0 6px;padding-top:8px;border-top:1px solid #E5E7EB;break-after:avoid}
h3{font-size:13px;font-weight:700;margin:14px 0 4px;break-after:avoid}
p{margin:0 0 7px}
.kick{font-size:11px;font-weight:700;color:#1D4ED8;margin:0 0 2px}
.lead{font-size:13px;color:#374151;margin:4px 0 12px;max-width:900px}
.note{font-size:10.5px;color:#4B5563}
table{border-collapse:collapse;width:100%%;margin:4px 0 10px;font-size:11px;break-inside:avoid}
th{background:#F3F4F6;text-align:left;font-weight:600;padding:5px 8px;border:1px solid #D1D5DB}
td{padding:5px 8px;border:1px solid #E5E7EB;vertical-align:top}
tr{break-inside:avoid}
code{font-family:'JM',monospace;font-size:10px;background:#F3F4F6;padding:1px 4px;border-radius:3px}
pre{font-family:'JM',monospace;font-size:10px;line-height:1.55;background:#F9FAFB;border:1px solid #E5E7EB;border-radius:6px;padding:8px 10px;margin:4px 0 10px;white-space:pre-wrap;break-inside:avoid}
pre code{background:none;padding:0}
ul,ol{margin:0 0 8px;padding-left:20px}
li{margin:1px 0}
blockquote{margin:6px 0 10px;padding:6px 12px;border-left:3px solid #F59E0B;background:#FFFBEB;color:#78350F}
blockquote p{margin:0}
.part{break-before:page}
.file{font-family:'JM',monospace;font-size:10px;color:#6B7280;margin:0 0 10px}
.cover{height:182mm;display:flex;flex-direction:column;justify-content:center;break-after:page}
.cover h1{font-size:40px}
.cover .sub{font-size:16px;color:#374151;margin:8px 0 26px}
.cover table{width:auto;font-size:12px}
.cover td{border:none;padding:3px 18px 3px 0}
.toc{columns:2;column-gap:28px;font-size:11px}
.toc .p{font-weight:700;font-size:13px;margin:10px 0 3px;break-after:avoid;display:flex;justify-content:space-between;border-bottom:1px solid #D1D5DB;padding-bottom:2px}
.toc .g{font-weight:600;color:#374151;margin:6px 0 1px;break-after:avoid}
.toc .i{display:flex;justify-content:space-between;gap:10px;padding-left:10px;break-inside:avoid}
.toc .i span:last-child,.toc .p span:last-child{font-family:'JM',monospace;font-size:10px;color:#6B7280;white-space:nowrap}
.st-y{color:#047857;font-weight:600}.st-n{color:#B45309;font-weight:600}.st-x{color:#6B7280;font-weight:600}
.st-y,.st-n,.st-x{white-space:nowrap}
""" % {'f': FONTS}


def esc(s):
    return html.escape(s, quote=False)


def inline(s):
    """Inline markdown: `code` and **bold**. Everything else is text."""
    out, parts = [], re.split(r'(`[^`]*`)', s)
    for part in parts:
        if len(part) >= 2 and part[0] == '`' and part[-1] == '`':
            out.append('<code>' + esc(part[1:-1]) + '</code>')
        else:
            out.append(re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', esc(part)))
    return ''.join(out)


def md(text):
    """Converts the markdown the repository's documents use: headings,
    paragraphs, tables, fenced code, quotes and one level of lists."""
    lines, out, i = text.split('\n'), [], 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith('```'):
            j = i + 1
            while j < len(lines) and not lines[j].startswith('```'):
                j += 1
            out.append('<pre><code>' + esc('\n'.join(lines[i + 1:j])) + '</code></pre>')
            i = j + 1
        elif re.match(r'#{1,4} ', ln):
            n = len(ln) - len(ln.lstrip('#'))
            out.append('<h%d>%s</h%d>' % (min(n + 1, 4), inline(ln[n + 1:]), min(n + 1, 4)))
            i += 1
        elif ln.startswith('|'):
            j = i
            while j < len(lines) and lines[j].startswith('|'):
                j += 1
            rows = [[c.strip() for c in r.strip().strip('|').split('|')] for r in lines[i:j]]
            body = ''.join('<tr>' + ''.join('<td>%s</td>' % inline(c) for c in r) + '</tr>' for r in rows[2:])
            out.append('<table><tr>' + ''.join('<th>%s</th>' % inline(c) for c in rows[0]) + '</tr>' + body + '</table>')
            i = j
        elif ln.startswith('>'):
            j = i
            while j < len(lines) and lines[j].startswith('>'):
                j += 1
            out.append('<blockquote>' + ''.join('<p>%s</p>' % inline(l[1:].strip()) for l in lines[i:j] if l[1:].strip()) + '</blockquote>')
            i = j
        elif re.match(r'(- |\d+\. )', ln):
            tag = 'ul' if ln.startswith('- ') else 'ol'
            j, items = i, []
            while j < len(lines) and (re.match(r'(- |\d+\. )', lines[j]) or (lines[j].startswith('  ') and lines[j].strip())):
                if re.match(r'(- |\d+\. )', lines[j]):
                    items.append(re.sub(r'^(- |\d+\. )', '', lines[j]))
                else:
                    items[-1] += ' ' + lines[j].strip()
                j += 1
            out.append('<%s>%s</%s>' % (tag, ''.join('<li>%s</li>' % inline(x) for x in items), tag))
            i = j
        elif not ln.strip():
            i += 1
        else:
            j = i
            while j < len(lines) and lines[j].strip() and not re.match(r'(```|#{1,4} |\||>|- |\d+\. )', lines[j]):
                j += 1
            out.append('<p>%s</p>' % inline(' '.join(l.strip() for l in lines[i:j])))
            i = j
    return '\n'.join(out)


def table(head, rows):
    return ('<table><tr>' + ''.join('<th>%s</th>' % h for h in head) + '</tr>' +
            ''.join('<tr>' + ''.join('<td>%s</td>' % c for c in r) + '</tr>' for r in rows) + '</table>')


def c(s):
    return '<code>%s</code>' % esc(s)


Y, N, X = '<span class="st-y">코드 있음</span>', '<span class="st-n">시안만</span>', '<span class="st-x">미정</span>'


def design():
    """The design specification. Every statement about code here was read
    from the code; everything else is the mockup's design, and says so."""
    h = []
    a = h.append
    a('<p class="kick">2부</p><h1>설계서</h1>')
    a('<p class="lead">무엇을 어떻게 만들기로 했는지를 한곳에 적은 문서입니다. 흐름을 그림으로 보려면 1부 안내서를, 화면을 보려면 3부 시안을 보면 됩니다. '
      '서버 이름, 대수, 포트, 승인 인원, 시간 값은 설계하면서 가정한 값이고 정해진 요구가 아닙니다. 요구와 가정의 구분은 1부 마지막 쪽에 있습니다.</p>')

    a('<h2>1. 목적과 범위</h2>')
    a('<p>the DVC Gate KMS는 스토리지와 SAN 스위치 같은 관리 대상 장비에 들어가는 길을 하나로 모으는 <b>접속 통제</b>와, 그 장비의 비밀번호를 지키는 키를 따로 관리하는 <b>키 관리</b>를 한 제품으로 묶은 것입니다.</p>')
    a(table(['하는 일', '내용'], [
        ['접속 통제', '사용자는 장비에 직접 붙지 않고 게이트 노드를 거칩니다. 게이트 노드가 금고에서 비밀번호를 받아 대신 로그인하므로 사용자는 장비 비밀번호를 모릅니다.'],
        ['기록', '누가 언제 어떤 장비에 붙어 무엇을 했는지 모두 남깁니다. 세션은 녹화하고, 검색과 내보내기를 할 수 있습니다.'],
        ['결재', '계정, 접속, 삭제 명령, 설정 변경은 결재 권한이 있는 사람의 승인을 거칩니다. 단계마다 메일로 알립니다.'],
        ['점검', '장비의 ACL에 이 시스템이 지정하지 않은 IP나 정책이 있는지, 장비 로그에 허가되지 않은 접속이 있는지 주기적으로 확인해 메일로 알립니다.'],
        ['키 관리', '장비 비밀번호와 OTP 비밀 값을 암호화해 보관하고, 요청이 기록될 때에만 풀어 줍니다.'],
    ]))
    a('<h3>만드는 원칙</h3>')
    a('<ul><li>임시방편을 넣지 않습니다. 제대로 된 설계를 당장 못 넣으면 넣지 않고, 빠진 것으로 적습니다.</li>'
      '<li>암호와 프로토콜은 검증된 표준을 씁니다. 직접 만든 부분은 독립 검토 전까지 "검토 전"으로 표시합니다.</li>'
      '<li>기본은 거부입니다. 허용은 명시한 것만, 권한은 필요한 만큼만 줍니다.</li>'
      '<li>확인할 수 없으면 막습니다. 감사 기록을 쓸 수 없으면 그 작업은 실패합니다.</li>'
      '<li>비밀 값은 로그, 오류 메시지, 화면, 디스크에 평문으로 남기지 않습니다.</li>'
      '<li>보안에 관한 판단에는 테스트가 따릅니다. 거부되어야 하는 경우도 테스트합니다.</li></ul>')

    a('<h2>2. 구성</h2>')
    a(table(['서버', '대수', '하는 일', '여는 포트'], [
        ['포털 ' + c('kms-portal-01'), '1', '계정 신청, 이메일 인증, 계정 활성화, 내 보안 설정', c('8443')],
        ['게이트 노드 ' + c('gate-kr-01~03'), '3', '장비 접속 화면(SSH 웹 터미널, HTTPS 웹 콘솔), 관리 콘솔, 로컬 방화벽', c('9443') + ' 장비 접속 · ' + c('9444') + ' 관리 콘솔'],
        ['키 노드 ' + c('kms-kr-01~03'), '3', '키, 금고, 키 감사 로그', c('8200') + ' 키 API · ' + c('8201') + ' 클러스터'],
        ['대기 복제본 ' + c('kms-us-01'), '1', '주 리전이 모두 멈췄을 때 승격하는 키 노드', '키 노드와 같음'],
        ['복구 저장 서버 ' + c('kms-rec-01'), '1', '서버를 다시 세우는 데 필요한 데이터를 실시간으로 받아 둠', c('8300')],
    ]))
    a(table(['어디서 → 어디로', '무엇을', '인증'], [
        ['사용자 → 포털', '계정 신청과 내 설정', '이메일 인증번호, 로그인'],
        ['사용자 → 게이트 노드', '장비 접속(9443), 결재와 관리(9444)', '비밀번호 + OTP + 이메일 인증, 신청한 IP만 방화벽에서 허용'],
        ['게이트 노드 → 키 노드', '금고 비밀번호를 감싸고 푸는 요청', '상호 TLS(노드 인증서)'],
        ['게이트 노드 → 장비', 'SSH, HTTPS', '금고의 장비 계정'],
        ['키 노드 → 복구 저장 서버', '복구용 데이터', '노드 인증서'],
        ['키 노드 → 회사 메일 서버', '인증번호, 활성화 코드, 통보 메일(587, 나가는 방향만)', 'TLS · 메일 서버 인증서 확인'],
        ['게이트 노드 → 릴리스 저장소', '새 버전 확인과 내려받기(나가는 방향만)', 'TLS + 릴리스 서명'],
    ]))
    a('<p class="note">키 노드가 밖으로 나가는 곳은 복구 저장 서버와 회사 메일 서버 두 곳뿐이고, 릴리스 저장소로는 나가지 않습니다. 장비 접속 포트(9443), 관리 포트(9444), 포털 포트(8443)는 설정 화면에서 바꿀 수 있고, 8200 · 8201 · 8300은 키 노드의 설정 파일에서 정합니다.</p>')

    a('<h2>3. 계정, 역할, 결재</h2>')
    a('<p>계정은 회사 이메일입니다. 신청하면 그 주소로 인증번호를 보내고, 인증을 마친 신청만 결재자에게 갑니다. 승인되면 활성화 코드로 비밀번호와 OTP를 등록합니다. 로그인할 때는 OTP와 이메일 인증을 함께 합니다. 처음 설치할 때의 관리자는 서버에서 직접 등록합니다.</p>')
    a(table(['역할', '할 수 있는 일'], [
        ['장비 사용자', '허용된 장비에 접속하고, 접속과 명령을 요청'],
        ['보안 관리자', '접근 정책, 금고, 보안 점검, 사용자와 역할'],
        ['키 관리자', '키 회전과 비활성화, 호출자, 인증서'],
        ['감사자', '세션 기록과 감사 로그를 읽기만'],
        ['운영자', '서버 상태, 설정, 복구, 업그레이드'],
        ['결재 권한', '역할과 따로 주는 권한. 가진 사람 모두가 결재 대상이 되고, 신청자에게 가는 메일에 이름, 이메일, 전화번호가 표시됩니다'],
    ]))
    a(table(['결재가 필요한 일', '승인 인원 (가정)'], [
        ['계정 신청, 역할 추가, 결재 권한 변경, MFA 초기화, ACL 예외 등록, 비상 계정 공개', '2명'],
        ['민감한 장비 접속, 삭제 명령, 루트 키 교체, 키 노드 업그레이드', '2명'],
        ['접속 IP 변경, 정책을 넓히는 변경, 점검 주기를 늘리는 변경', '1명'],
        ['포트 · 저장 위치 · 원격지 보관 · 업그레이드 설정 변경', '1명'],
    ]))

    a('<h3>코드로 있는 부분: 계정 디렉터리</h3>')
    a('<p>' + c('internal/account') + '는 키 노드 안에서 계정을 맡는 부분입니다. 설정에 ' + c('accounts') + '와 ' + c('mail') + '을 적으면 키 노드가 계정 요청을 받고 메일을 직접 보냅니다. 자동 테스트에서는 시험용 메일 서버로 메일 시험 → 최초 관리자 등록 → 활성화 → 로그인까지 확인했고, 실제 회사 메일 서버와 실제 OTP 앱으로는 아직 확인하지 않았습니다. 독립 검토 전입니다.</p>')
    a(table(['항목', '내용', '상태'], [
        ['신청 · 이메일 인증', '회사 도메인의 주소, 고정 IP 1개, 역할 1개. 인증번호 6자리 10분, 5번 틀리면 폐기, 주소당 하루 3번. 계정이 있는 주소에도 똑같이 응답하고 접수하지 않음', Y],
        ['결재', '결재 권한이 있는 서로 다른 2명, 승인 · 거부마다 OTP 재확인, 거부는 1명 · 사유 필수, 7일 뒤 만료', Y],
        ['활성화', '한 번 쓰는 코드(24시간, 5번 틀리면 폐기)로 비밀번호와 OTP 등록, 복구 코드 6개. 30일 안에 하지 않으면 계정 삭제(최초 관리자는 제외)', Y],
        ['로그인 확인', '비밀번호 → 메일 인증번호(5분) → OTP와 인증번호를 함께. 쓴 OTP 거부. 관리 콘솔 로그인은 승인된 IP에서만', Y],
        ['틀린 시도의 제한', '비밀번호는 그 계정 × 틀린 그 PC만(5번, 15분부터 두 배씩 하루까지, 포털과 콘솔을 따로 셈), 쓰인 적 없는 여러 PC를 합치면 20번에서 그런 PC만. OTP · 인증번호는 계정 전체 15분. 한 PC가 15분에 20번 시작하고 끝내지 못하면 그 PC를 15분 돌려보냄. 본인과 보안 관리자에게 메일', Y],
        ['비밀 값의 보관', '비밀번호는 Argon2id로 해시한 뒤 ' + c('otp-seed') + ' 키로 암호화. OTP 시드 · 복구 코드 · 인증번호 · 활성화 코드도 암호문으로만 저장. 봉인 중에는 로그인 불가', Y],
        ['같은 단계', '계정이 있든 없든, 비밀번호가 맞든 틀리든 키 사용 횟수와 기록 수가 같음(테스트로 비교). 응답 시간 자체는 재지 않음', Y],
        ['계정 잠금 · 해제 · 허용 IP 목록', '보안 관리자가 사유와 함께 즉시 잠금. 해제는 결재자 1명이 OTP로 확인하고 승인(본인 계정은 불가). 활성화된 계정의 IP 목록을 내줌', Y],
        ['키 API의 계정 요청', '호출자 권한 ' + c('accounts.apply') + ' · ' + c('accounts.login') + ' · ' + c('accounts.read') + ' · ' + c('accounts.self') + ' · ' + c('accounts.decide') + ' · ' + c('accounts.manage') + ' · ' + c('accounts.ips') + '. 로그인 호출자는 설정에 문(portal · console)을 적음. 사람을 대신하는 요청은 그 사람의 세션과 주소가 함께 와야 함. ' + c('otp-seed') + ' 키는 어떤 호출자도 쓸 수 없음. 최초 관리자 등록은 로컬 관리 소켓으로만', Y],
        ['메일 발송', '키 노드가 회사 메일 서버로 직접 발송. TLS와 메일 서버 인증서 확인 필수(둘 중 하나라도 안 되면 보내지 않음). 시안의 메일 문구, 3번 시도, 누구에게 어떤 종류를 보냈는지만 감사 로그에 기록. 로그인을 요구하는 메일 서버면 비밀번호를 ' + c('kmsd mail-password') + '로 입력해 전용 키 ' + c('mail-cred') + '로 암호화해 두고, 암호문은 메일 서버 주소와 아이디에 묶임', Y],
        ['kmsd 연결', '설정의 ' + c('accounts') + ' · ' + c('mail') + ', 명령 ' + c('kmsd mail-test') + '와 ' + c('kmsd accounts-setup') + '. 메일 시험이 성공해야 최초 관리자를 등록할 수 있고, 등록은 한 번뿐', Y],
        ['포털 화면', c('dvc-portal') + '. 계정 신청 → 이메일 인증 → 접수 확인, 활성화 코드 확인 → 비밀번호 · QR 코드 · OTP → 복구 코드(한 번만 표시), 로그인 뒤의 내 보안 설정(비밀번호 변경, OTP 재등록, 복구 코드 재발급, 접속 IP 변경 신청, 최근 인증 기록). 포털은 판단도 보관도 하지 않고 키 API로 넘김. 스크립트 없음, 포털이 내보내는 스타일 · 글꼴만 사용(CSP), 다른 사이트의 요청 거부, 화면 사이 상태는 포털만 읽는 암호화 쿠키(용도 · 주소 · 15분), 한 주소당 양식 횟수 제한, 브라우저와는 TLS 1.3만. 실제 키 노드와 메일 서버를 띄운 전 과정 테스트', Y],
        ['세션', '로그인하면 키 노드가 세션을 만들고 브라우저에는 무작위 값만 감(저장소에는 해시만). 화면 서버는 요청마다 키 노드에 그 값과 보낸 주소를 물음. 15분 쓰지 않으면 끝, 최대 8시간, 계정 하나에 문마다 하나. 다른 주소에서 쓰이면 그 자리에서 끝내고 기록. 계정을 잠그면 세션이 모두 바로 끝남. 승인 · 거부 · 잠금 · 해제 · 재발송은 이름이 아니라 그 사람의 세션을 달고 와, 게이트 노드가 결재자를 지어낼 수 없음', Y],
        ['관리 콘솔 (로그인 · 결재 · 사용자)', c('dvc-gate') + '. 로그인 2단계(인증번호 다시 받기, 복구 코드), 계정 신청과 변경 요청의 대기 목록 · 상세 · 최근 처리, 승인 · 거부마다 확인 화면에서 OTP, 사용자 표와 상세, 역할 · 결재 권한 · MFA 초기화 요청, 계정 잠금과 해제, 메일 발송 실패와 재발송, 활성화 코드 재발송, 머리글의 계정 · 로그아웃. 신청한 IP의 PC에서, 장비 사용자 외의 역할이나 결재 권한이 있는 계정만 로그인. 시안의 메뉴를 모두 보여 주고 만들지 않은 것은 흐리게. 포털과 같은 화면 서버 규칙(' + c('internal/web') + '). 실제 키 노드와 메일 서버를 띄워 결재자 두 명의 승인과 거부돼야 하는 경우를 테스트', Y],
        ['계정 변경', '접속 IP 변경은 본인이 포털에서 신청하고 결재자 1명, 역할 변경 · 결재 권한 · MFA 초기화는 보안 관리자가 요청하고 결재자 2명. 요청한 사람과 대상이 된 사람은 결재할 수 없음. 요청 때와 마지막 승인 때 조건을 두 번 확인. 7일 뒤 만료', Y],
        ['콘솔 포트의 방화벽', '키 노드가 주소를 정하고, 게이트 노드의 따로 도는 서비스가 5초마다 받아 nftables의 자기 표 하나에 넣음. 막기만 함. 손으로 고친 규칙은 되돌리고 알림. 키 노드와 10분 끊기면 모두 차단. 콘솔은 이 서비스가 포트를 닫은 뒤에야 뜸', Y],
        ['비상 복구', c('kmsd emergency') + '. 결재자가 아무도 콘솔에 들어올 수 없을 때 키 노드 서버에서 키 조각 3개로 접속 IP 변경 · 잠금 해제 · 초기화 · 결재 권한 부여 중 하나. 로컬 소켓으로만, 관련된 전원에게 메일', Y],
        ['메일 발송 상태', '신청과 요청에 딸린 메일마다 상태를 남기고, 3번 실패하면 운영자에게 알리며, 보안 관리자가 실패한 메일만 다시 보냄. 코드가 든 메일은 새 코드로', Y],
        ['빠진 부분', '설치 화면(설치 토큰), 보안키(FIDO2), 인사 정보 대조, 결재자가 아닌 사람의 잠금 해제 요청, ACL 예외 등록', N],
    ]))

    a('<h2>4. 장비 접속과 점검</h2>')
    a('<ol><li>사용자는 접속 대상 목록에서 장비를 고르고, 접속 직전에 OTP를 한 번 더 입력합니다.</li>'
      '<li>게이트 노드가 키 노드에 그 장비 계정의 비밀번호를 요청합니다. 키 노드는 요청을 감사 로그에 쓴 뒤에만 값을 줍니다.</li>'
      '<li>게이트 노드가 장비에 대신 로그인하고, 사용자는 브라우저의 터미널(SSH)이나 웹 콘솔(HTTPS)로 작업합니다.</li>'
      '<li>세션은 녹화됩니다. 삭제 명령처럼 지정한 명령은 결재를 받아야 실행됩니다. 관리자는 진행 중인 세션을 보고 끊을 수 있습니다.</li>'
      '<li>끝난 세션은 사용자, 장비, 기간으로 검색하고 파일로 내보낼 수 있습니다.</li></ol>')
    a(table(['점검', '무엇을 보나', '알림'], [
        ['장비 ACL 보안 점검', '스토리지와 SAN 스위치의 ACL에 이 시스템이 지정한 것 말고 다른 IP나 접근 허가 정책이 들어 있는지', '발견 즉시 메일'],
        ['장비 로그 점검', '장비의 로그인 기록을 주기적으로 가져와, 이 시스템의 세션 기록에 없는 접속이 있는지. 가져오는 주기는 설정에서 바꿉니다', '발견 즉시 메일'],
        ['원격지 보관', '세션 녹화와 로그를 SSH 위의 rsync나 SFTP로 원격지 스토리지에 보냄', '3번 실패하면 메일'],
    ]))

    a('<h2>5. 키와 암호</h2>')
    a(table(['항목', '설계', '상태'], [
        ['루트 키', '256비트. 처음 한 번 만들고 Shamir 비밀 분산(GF(2^8))으로 5조각으로 나눕니다. 3조각이 모여야 키 노드가 열립니다. 조각은 보관할 사람에게 한 명씩 자기 것만 보여 주고 다시 입력해 확인합니다. 조각과 루트 키는 저장하지 않습니다', Y],
        ['루트 키 교체 · 조각 재분배', c('kmsd rekey') + '. 현재 조각 3개와 결재자 2명의 OTP로 루트 키를 바꾸고 새 조각을 나눔. 모두 확인되기 전에는 아무것도 바뀌지 않음. ' + c('kmsd rekey-stop') + '으로 중단. 바뀐 뒤에는 저장 파일을 새로 써서 앞의 키 묶음을 남기지 않음. 보관자를 기록하고, 보관자의 계정을 잠그면 재분배하라고 알림', Y],
        ['봉인', '키 노드는 시작할 때와 봉인 명령 뒤에 잠겨 있습니다. 잠긴 동안에는 어떤 키도 메모리에 없습니다', Y],
        ['용도별 키', c('vault-cred-<리전>') + '(금고, AES-256), ' + c('otp-seed') + '(사용자 인증 정보: OTP 시드 · 비밀번호 해시, AES-256), ' + c('mail-cred') + '(메일 서버 로그인 비밀번호, AES-256), ' + c('audit-sign') + '(감사 로그 서명, Ed25519). ' + c('otp-seed') + '와 ' + c('mail-cred') + '는 키 노드만 쓰고 호출자에게 닫혀 있음. 루트 키로 암호화해 저장하고, 회전하면 새 버전이 생깁니다', Y],
        ['봉투 암호화', '값마다 데이터 키를 하나 만들어 AES-256-GCM으로 암호화하고, 그 데이터 키를 용도별 키로 감쌉니다. 키 이름, 버전, 맥락(리전, 장비, 계정)을 함께 인증하므로 암호문을 다른 자리에 옮기면 풀리지 않습니다', Y],
        ['금고', '장비 계정의 비밀번호와 SSH 키. 계정마다 최근 5개 버전을 둡니다. 꺼낼 때마다 누가 왜 꺼냈는지 남깁니다', Y],
        ['감사 로그', '한 줄에 기록 하나. 앞 기록의 SHA-256 해시를 이어 붙이고 Ed25519로 서명합니다. 키 노드 없이도 검증할 수 있습니다. 기록을 쓸 수 없으면 요청은 실패합니다', Y],
        ['메모리 보호', '메모리 잠금(스왑 방지), 코어 덤프 차단, 프로세스 덤프 차단', Y],
        ['백업과 복원', '매일 그리고 키가 바뀔 때마다 암호화한 전체 사본(age 형식)을 만들고 다시 읽어 확인. 여는 데는 봉인 해제와 같은 조각 3개. ' + c('kmsd restore') + '로 새 서버에 되살리고, ' + c('-check') + '로 아무것도 바꾸지 않고 시험', Y],
        ['복구 저장 서버', '모든 변경과 감사 기록을 일어나는 대로 암호화해 다른 서버로 보냄. 새 키는 그쪽에 닿았다는 답을 받은 뒤에만 만들어짐. 한 번 쓰는 코드로 잇고 서로의 공개 키를 기억함. 읽거나 지우는 통로가 없음. 30일 안의 어느 시점으로도 되살림. 보내는 형식은 직접 만든 것으로 독립 검토 전', Y],
        ['노드 인증서', '회사나 오프라인 루트 CA가 서명한 노드 CA를 키 노드 안에 두고(' + c('node-ca') + ', ECDSA P-256), 게이트 노드와 포털의 인증서를 한 번 쓰는 코드로 발급. 수명 24시간, 8시간마다 스스로 갱신. 지금 유효하다고 적힌 인증서만 받으므로 폐기는 바로 듣고, 복제된 인증서가 쓰이면 그 노드를 막음', Y],
        ['3중화 · 대기 복제본', '키 노드 3대가 같은 데이터를 갖고, 다른 리전에 대기 복제본을 둡니다. 과반의 디스크에 적힌 뒤에만 답하고, 한 대가 죽으면 다른 노드가 이어받음. 마지막 한 대의 승격은 키 조각 3개로. 컨테이너 세 대로 확인했고, 실제 서버와 리전 사이에서는 확인하지 못함', Y],
        ['자동 회전', '비밀번호 30일, 키 90일 (가정)', N],
        ['HSM', '', N],
    ]))
    a(table(['키 상태', '뜻'], [
        [c('active'), '쓸 수 있음'],
        [c('disabled'), '즉시 멈춤. 다시 켤 수 있음'],
        [c('pending-deletion'), '삭제 예정. 30일 유예 동안 취소할 수 있고, 비활성화한 키만 삭제 예정으로 보낼 수 있음. 시스템 키와 금고 값이 걸려 있는 키는 거부'],
        [c('destroyed'), '키 값이 지워짐. 되돌릴 수 없음'],
    ]))
    a(table(['버전 상태', '뜻'], [
        [c('current'), '새로 암호화하거나 서명할 때 쓰는 버전'],
        [c('decrypt-only') + ' / ' + c('verify-only'), '옛 버전. 풀거나 검증하는 데만 씀'],
        [c('retired'), '폐기한 버전. 그 버전으로 암호화된 값이 남아 있으면 폐기할 수 없음'],
    ]))

    a('<h2>6. 키 API</h2>')
    a('<p>키 노드는 두 통로로만 요청을 받습니다. <b>네트워크</b>는 TLS 1.3과 클라이언트 인증서가 필수이고, 인증서의 이름이 설정 파일의 호출자 목록에 있어야 하며, 호출자마다 적어 준 권한과 키로만 요청할 수 있습니다. 목록에 없으면 거부합니다. <b>로컬 관리 소켓</b>은 그 서버 안에서만 열리고, 초기화와 봉인 해제 같은 운영 명령이 이쪽으로 갑니다.</p>')
    a(table(['요청', '권한', '하는 일'], [
        [c('GET /v1/sys/status'), c('sys.status'), '봉인 상태, 메모리 보호 상태, 프로그램 버전'],
        [c('POST /v1/sys/init/…') + ' · ' + c('…/rekey/…') + ' · ' + c('…/share/…') + ' · ' + c('GET /v1/sys/root-key'), '로컬 관리 소켓만', '루트 키를 만들거나 바꾸고, 조각을 하나씩 보여 주고 확인'],
        [c('POST /v1/sys/unseal') + ' · ' + c('/unseal/reset'), c('sys.unseal'), '조각 하나 제출 · 제출한 조각 버리기'],
        [c('POST /v1/sys/seal'), c('sys.seal'), '모든 키를 메모리에서 지움'],
        [c('GET /v1/keys') + ' · ' + c('/v1/keys/{name}') + ' · ' + c('/public'), c('keys.read'), '키 목록, 키 하나, 서명 키의 공개키'],
        [c('POST /v1/keys') + ' · ' + c('/rotate') + ' · ' + c('/disable') + ' · ' + c('/enable') + ' · ' + c('/schedule-deletion') + ' · ' + c('/cancel-deletion') + ' · ' + c('/versions/{n}/retire'), c('keys.manage'), '키 만들기, 회전, 비활성화, 삭제 예정, 버전 폐기'],
        [c('POST /v1/keys/{name}/encrypt') + ' · ' + c('/rewrap'), c('keys.encrypt'), '암호화, 새 버전으로 다시 감싸기 (허용된 키만)'],
        [c('POST /v1/keys/{name}/decrypt'), c('keys.decrypt'), '복호화 (허용된 키만)'],
        [c('POST /v1/keys/{name}/sign') + ' · ' + c('/verify'), c('keys.sign'), '서명과 검증 (허용된 키만)'],
        [c('GET /v1/vault'), c('vault.list'), '금고 목록. 값은 없음'],
        [c('POST /v1/accounts/signup') + ' · ' + c('…/signup/verify') + ' · ' + c('…/activation/start') + ' · ' + c('…/activation/finish'), c('accounts.apply'), '계정 신청, 이메일 인증, 활성화'],
        [c('POST /v1/accounts/login/start') + ' · ' + c('…/login/resend') + ' · ' + c('…/login/finish') + ' · ' + c('…/session') + ' · ' + c('…/logout'), c('accounts.login'), '로그인(맞으면 세션 값을 돌려줌), 세션 확인, 로그아웃'],
        [c('POST /v1/accounts/list') + ' · ' + c('…/approvers/list') + ' · ' + c('…/requests/list') + ' · ' + c('…/changes/list') + ' · ' + c('…/firewall') + ' · ' + c('…/nodes') + ' · ' + c('…/recovery'), c('accounts.read'), '계정, 결재자, 신청, 변경 요청, 방화벽 상태, 노드 인증서, 복구 저장 서버의 상태. 볼 수 있는 역할의 세션이 함께 와야 함'],
        [c('POST /v1/accounts/self') + ' · ' + c('…/self/otp/…') + ' · ' + c('…/self/password') + ' · ' + c('…/self/recovery') + ' · ' + c('…/changes'), c('accounts.self'), '내 계정, OTP 재등록, 비밀번호 변경, 복구 코드 재발급, 변경 요청'],
        [c('POST /v1/accounts/requests/{id}/approve') + ' · ' + c('…/reject') + ' · ' + c('…/changes/{id}/approve') + ' · ' + c('…/reject') + ' · ' + c('…/unlock'), c('accounts.decide'), '승인, 거부, 잠금 해제. 결재자의 OTP 필요'],
        [c('POST /v1/accounts/lock') + ' · ' + c('…/activation/resend') + ' · ' + c('…/mail/resend'), c('accounts.manage'), '계정 잠금, 새 활성화 코드, 실패한 메일 다시 보내기'],
        [c('POST /v1/firewall/sync'), c('accounts.ips'), '방화벽 노드가 허용할 주소를 받고, 적용한 목록을 알림. 주소만 나감'],
        [c('POST /v1/node/renew'), '그 노드의 인증서', '노드가 자기 인증서를 갱신'],
        [c('/v1/nodes') + ' · ' + c('…/ca/…') + ' · ' + c('/v1/recovery') + ' · ' + c('…/set') + ' · ' + c('…/off') + ' · ' + c('/v1/sys/backup'), '로컬 관리 소켓만', '노드 등록 코드 · 폐기 · 노드 CA, 복구 저장 서버 잇기 · 끊기, 백업. 결재자의 OTP가 필요한 것이 있음'],
        [c('POST /v1/accounts/emergency/plan') + ' · ' + c('…/emergency'), '로컬 관리 소켓만', '비상 복구. 키 조각 필요'],
        [c('POST /v1/mail/test') + ' · ' + c('PUT /v1/mail/password') + ' · ' + c('POST /v1/accounts/setup'), '로컬 관리 소켓만', '메일 발송 시험, 메일 서버 비밀번호 입력, 최초 관리자 등록(한 번)'],
        [c('GET /v1/vault/{device}/{account}'), c('vault.read'), '장비 계정의 비밀 값 꺼내기'],
        [c('PUT') + ' · ' + c('DELETE /v1/vault/{device}/{account}'), c('vault.write'), '비밀 값 넣기, 지우기'],
        [c('POST /v1/vault/rewrap'), c('keys.manage'), '금고 전체를 새 키 버전으로 다시 감싸기'],
    ]))
    a('<p class="note">아직 없는 것: 세션 승인 증명과 일회용 증명, 호출 횟수 제한, 키 작업 결재. 계정과 결재가 생기는 개발 2단계 뒤에 붙습니다.</p>')

    a('<h2>7. 업그레이드</h2>')
    a('<p>새 버전을 주기적으로 확인하고, 서명이 맞는 릴리스만 정해 둔 시간대에 한 대씩 올리며, 올라오지 않으면 이전 버전으로 되돌립니다. the DVC의 자동 업그레이드와 같은 흐름에, 키를 다루는 제품에 필요한 것을 더했습니다.</p>')
    a(table(['단계', '내용', '상태'], [
        ['서명하기', c('dvc-release') + '가 서명 키를 비밀번호로 암호화한 파일로 두고(Argon2id + AES-256-GCM), 릴리스 목록을 만들어 서명. 비밀번호는 터미널에서만 입력, 12자 이상', Y],
        ['서명 확인', '릴리스 목록에 붙은 Ed25519 서명을 서버에 고정해 둔 공개키로 확인. 맞지 않으면 목록을 읽지도 않음. 끄는 설정 없음', Y],
        ['필요한 서명 수', '서버의 신뢰 공개키 파일에 적은 수만큼 서로 다른 키의 서명이 있어야 함. 적지 않은 파일은 읽지 않음', Y],
        ['유효 기간', '서명할 때 만료일을 적고, 서버는 만료된 릴리스와 허용 기간(기본 90일)보다 길게 서명된 릴리스를 거부. 설치된 버전은 계속 동작', Y],
        ['파일 확인', '크기와 SHA-256이 목록과 같고, 파일 안의 버전이 목록의 버전과 같아야 함. 확인한 사본만 풂', Y],
        ['풀기', '일반 파일과 디렉터리만. 링크, 장치 파일, 설치 디렉터리 밖을 가리키는 경로는 거부', Y],
        ['더 높은 버전만', '같거나 낮은 버전은 서명이 맞아도 거부', Y],
        ['서명 키 폐기', '서명된 목록이 폐기한 키는 그 뒤로 계속 거부', Y],
        ['교체', '서비스 계정이 아닌 별도의 설치 도구가 링크 하나를 바꿔 한 번에 교체. 설치 디렉터리는 설치 도구만 쓸 수 있음', Y],
        ['상태 점검과 되돌림', '재시작한 키 노드가 새 버전이라고 스스로 답할 때까지 기다리고, 시간 안에 답하지 않으면 이전 버전으로 되돌림. 이전 버전 2개 보관', Y],
        ['기록', '시작, 완료, 거부, 되돌림을 설치 도구의 감사 로그에 남김. 시작 기록을 쓸 수 없으면 아무것도 바꾸지 않음. 이 로그는 해시 체인만 있고 서명은 아직 없음', Y],
        ['보안 토큰으로 서명', '토큰 2개 또는 3개를 나눠 갖고 모두 서명. 정책 파일과 서버 쪽 확인은 있고, 토큰과 통신해 서명하는 부분은 토큰 없이 시험할 수 없어 만들지 않음', N],
        ['서명 방식 변경의 배포', '새 신뢰 공개키를 지금의 키로 서명해 서버에 보내는 부분. 지금은 서버의 파일을 직접 바꿈', N],
        ['주기적 확인과 내려받기', '게이트 노드 한 대가 릴리스 저장소를 확인(기본 60분). 인터넷이 없으면 감시 폴더', N],
        ['내부 배포', '받은 릴리스를 모든 서버에 나눠 주고, 서버마다 서명을 다시 확인', N],
        ['적용 시간대와 순서', '기본 02~04시. 포털 → 게이트 노드 한 대씩 → 복구 저장 서버 → 대기 복제본 → 키 노드 한 대씩(리더는 마지막)', N],
        ['세션 보호', '진행 중인 세션은 끊지 않고, 2시간 안에 끝나지 않으면 다음 날로 미룸', N],
        ['키 노드 승인', '키 노드는 재시작하면 봉인되므로 결재자 2명 승인 뒤에만 적용하고, 한 대마다 조각 3개로 봉인 해제', N],
        ['알람 메일과 화면', '새 버전 발견, 실패, 되돌림, 서명 불일치', N],
    ]))
    a('<pre><code>' + esc('''<설치 디렉터리>/releases/<버전>/   릴리스 하나씩
<설치 디렉터리>/current            지금 쓰는 릴리스를 가리키는 링크
<설치 디렉터리>/state.json         설치된 버전, 남겨 둔 버전, 폐기된 서명 키
<설치 디렉터리>/staging/           확인 중인 파일''') + '</code></pre>')

    a('<h2>8. 개발 단계와 지금 상태</h2>')
    a(table(['단계', '범위', '상태'], [
        ['1. 키 노드', '키, 금고, 감사 로그, 봉인 해제, 키 API', Y + ' (한 대로도, 세 대로도 동작. 백업, 복구 저장 서버, 노드 인증서 있음. 여러 키 노드의 자동 업그레이드는 없음)'],
        ['2. 포털 · 로그인', '계정 신청과 결재, OTP와 이메일 인증, 방화벽 허용', '<span class="st-n">일부 코드</span> (포털, 관리 콘솔의 로그인 · 결재 · 사용자 · 방화벽 · 인증서 · 복구, 비상 복구. 설치 화면과 보안키는 없음)'],
        ['3. SSH 세션', '대신 접속, 금고 주입, 녹화, 접근 정책', N],
        ['4. 결재 · 명령 통제', '민감 접속과 삭제 명령의 결재, 모니터링', N],
        ['5. 보안 점검 · 로그 점검', '장비 ACL과 로그인 기록 수집, 비교, 알람 메일', N],
        ['6. 웹 세션 · 복구 · 리전', '격리 브라우저, 실시간 복구 저장, 리전 확장', '<span class="st-n">일부 코드</span> (실시간 복구 저장만)'],
        ['업그레이드', '릴리스 서명(비밀번호 키), 확인, 한 대에서의 설치 · 되돌림', Y + ' (토큰 서명 · 배포 · 일정 · 승인은 없음)'],
        ['서버 설치', 'Rocky Linux 9 · 10용 rpm: 서비스 계정, 권한을 줄인 서비스 등록, 디렉터리 권한, 설치 도구', Y + ' (키 노드 · 게이트 노드 · 포털 · 복구 저장 서버. 패키지 서명은 없음)'],
    ]))
    a('<p><b>확인한 것.</b> ' + c('gofmt') + ', ' + c('go vet') + ', ' + c('go test -race') + '가 모두 통과합니다. 키 노드, 서명 도구, 설치 도구는 실행 파일로 직접 돌려 초기화, 봉인 해제, 암호화, 금고, 감사 로그 검증, 서명 키 만들기, 서명, 설치, 자동 되돌림, 수동 되돌리기를 확인했습니다. 정적 분석(staticcheck)과 퍼즈 테스트 24개도 통과합니다. 설치 패키지는 Rocky Linux 9.9와 10.3 컨테이너에서 네트워크 없이 빌드하고, systemd를 띄운 컨테이너에 설치해 서명된 릴리스 설치, 봉인 해제, 업그레이드, 되돌리기, 패키지 제거까지 확인했습니다.</p>')
    a('<p><b>확인하지 못한 것.</b> 컨테이너가 아닌 실제 서버에서의 설치와 운전(SELinux 적용 상태, 재부팅, 키 노드 여러 대, 며칠 동안의 운전), 시안 화면의 버튼 동작, 보안 토큰으로 하는 서명. <b>외부 보안 검토는 아직 받지 않았습니다.</b> 실제 장비의 비밀번호를 넣어 운영하기 전에 검토가 먼저 필요합니다. 키 노드 여러 대(3중화)는 컨테이너 세 대로만 확인했습니다.</p>')
    return '\n'.join(h)


def docs_part():
    files = [('README.md', '저장소 안내'), ('CLAUDE.md', '개발 원칙'),
             ('docs/decisions.md', '확인이 필요한 결정'), ('docs/design/cluster.md', '키 노드 여러 대의 설계'),
             ('configs/kmsd.example.json', '키 노드 설정 예시'), ('configs/upgrade.example.json', '설치 도구 설정 예시'),
             ('configs/dvc-release.example.json', '서명 정책 예시'),
             ('packaging/systemd/dvc-kmsd.service', '키 노드 서비스 등록 파일'),
             ('packaging/systemd/dvc-gate-firewall.service', '게이트 노드 방화벽 서비스 등록 파일')]
    h = ['<p class="kick">4부</p><h1>저장소 문서</h1><p class="lead">저장소에 들어 있는 문서를 그대로 옮긴 것입니다.</p>']
    marks = []
    for n, (rel, title) in enumerate(files):
        text = open(os.path.join(ROOT, rel), encoding='utf-8').read()
        h.append('<div class="%s" data-mark="%s"><p class="file">%s · %s</p>' % ('part' if n else '', rel, rel, title))
        h.append(md(text) if rel.endswith('.md') else '<pre><code>%s</code></pre>' % esc(text))
        h.append('</div>')
        marks.append((rel, title))
    return '\n'.join(h), marks


def page(body):
    return '<!doctype html><html lang="ko"><head><meta charset="utf-8"><style>%s</style></head><body>%s</body></html>' % (CSS, body)


def boards():
    canvas = json.load(open(os.path.join(BOARDS, 'canvas.json'), encoding='utf-8'))
    notes = sorted((n['y'], n['text']) for n in canvas['notes'].values() if n.get('kind') == 'title1')
    out = []
    for f in canvas['order']:
        b = canvas['boards'][f]
        group = [t for y, t in notes if y <= b['y']][-1]
        out.append({'file': f, 'title': b['title'], 'group': group})
    return out


def front(toc, counts):
    h = ['<div class="cover"><p class="kick">%s</p><h1>the DVC Gate KMS</h1>' % DATE,
         '<p class="sub">지금까지 만든 시안, 설계서, 문서, 프로세스 안내를 한 파일로 묶은 것</p>',
         '<table>',
         '<tr><td><b>1부 프로세스 안내서</b></td><td>처음 보는 사람이 구성과 흐름을 이해하도록 그림 위주로 정리 · %d쪽</td></tr>' % counts['guide'],
         '<tr><td><b>2부 설계서</b></td><td>구성, 계정과 결재, 키와 암호, 키 API, 업그레이드, 지금 상태 · %d쪽</td></tr>' % counts['design'],
         '<tr><td><b>3부 시안</b></td><td>화면 %d개 전체. 화면 하나가 한 쪽 · %d쪽</td></tr>' % (counts['boards'], counts['boards']),
         '<tr><td><b>4부 저장소 문서</b></td><td>README, 개발 원칙, 설정 파일 예시 · %d쪽</td></tr>' % counts['docs'],
         '</table>',
         '<p class="note" style="margin-top:26px;max-width:760px">시안과 설계 기준의 문서입니다. 코드는 키 노드의 첫 부분, 릴리스 서명 · 설치 도구, 포털의 신청 · 활성화 화면, 관리 콘솔의 로그인 · 계정 신청 결재까지 있고, 장비 접속과 그 밖의 화면은 아직 코드가 없습니다. '
         '시안에 나오는 계정, IP, 장비 이름, 숫자, 날짜는 모두 예시입니다. 포트, 서버 대수, 승인 인원, 시간 값은 대부분 가정한 값입니다. 외부 보안 검토는 아직 받지 않았습니다.</p></div>',
         '<h1>차례</h1><p class="note">오른쪽 숫자는 이 PDF 파일의 쪽 번호입니다. 1부 안의 쪽 번호(1 / %d …)는 안내서 자체의 번호입니다.</p><div class="toc">' % counts['guide']]
    for kind, text, pg in toc:
        if kind == 'g':
            h.append('<div class="g">%s</div>' % esc(text))
        else:
            h.append('<div class="%s"><span>%s</span><span>%s</span></div>' % (kind, esc(text), pg))
    h.append('</div>')
    return page('\n'.join(h))


def render(job):
    path = os.path.join(TMP, 'job.json')
    json.dump(job, open(path, 'w', encoding='utf-8'), ensure_ascii=False)
    subprocess.run(['node', os.path.join(D, 'render.js'), path], check=True, cwd=D)


def text_page_of(pdf, needles):
    """Finds the first page whose text contains each needle."""
    found, reader = {}, PdfReader(pdf)
    for n, pg in enumerate(reader.pages):
        text = re.sub(r'\s+', '', pg.extract_text() or '')
        for needle in needles:
            if needle not in found and re.sub(r'\s+', '', needle) in text:
                found[needle] = n
    return found


def main():
    os.makedirs(TMP, exist_ok=True)
    tmp = lambda name: os.path.join(TMP, name)
    bs = boards()
    docs_html, doc_files = docs_part()
    open(tmp('design.html'), 'w', encoding='utf-8').write(page(design()))
    open(tmp('docs.html'), 'w', encoding='utf-8').write(page(docs_html))
    items = [{'file': b['file'], 'out': tmp('b%02d.pdf' % n), 'label': '%s  ·  %s' % (b['group'], b['title']),
              'count': '시안 %d / %d' % (n + 1, len(bs))} for n, b in enumerate(bs)]
    render({'pages': [{'src': tmp('design.html'), 'out': tmp('design.pdf')}, {'src': tmp('docs.html'), 'out': tmp('docs.pdf')}],
            'boards': {'dir': BOARDS, 'fonts': FONTS, 'items': items}})

    counts = {'guide': len(PdfReader(GUIDE).pages), 'design': len(PdfReader(tmp('design.pdf')).pages),
              'boards': len(bs), 'docs': len(PdfReader(tmp('docs.pdf')).pages)}
    sections = ['1. 목적과 범위', '2. 구성', '3. 계정, 역할, 결재', '4. 장비 접속과 점검', '5. 키와 암호', '6. 키 API', '7. 업그레이드', '8. 개발 단계와 지금 상태']
    sec_at = text_page_of(tmp('design.pdf'), sections)
    doc_at = text_page_of(tmp('docs.pdf'), [rel + ' · ' + title for rel, title in doc_files])

    # The front matter's own length shifts every number after it, so it is
    # laid out twice: once to learn its length, once with the real numbers.
    n_front = 2
    for _ in range(3):
        start = {'guide': n_front + 1}
        start['design'] = start['guide'] + counts['guide']
        start['boards'] = start['design'] + counts['design']
        start['docs'] = start['boards'] + counts['boards']
        toc = [('p', '1부 프로세스 안내서', start['guide']), ('p', '2부 설계서', start['design'])]
        toc += [('i', s, start['design'] + sec_at[s]) for s in sections]
        toc.append(('p', '3부 시안 · 화면 %d개' % len(bs), start['boards']))
        group = None
        for n, b in enumerate(bs):
            if b['group'] != group:
                group = b['group']
                toc.append(('g', group, ''))
            toc.append(('i', b['title'], start['boards'] + n))
        toc.append(('p', '4부 저장소 문서', start['docs']))
        toc += [('i', '%s · %s' % (rel, title), start['docs'] + doc_at[rel + ' · ' + title]) for rel, title in doc_files]
        open(tmp('front.html'), 'w', encoding='utf-8').write(front(toc, counts))
        render({'pages': [{'src': tmp('front.html'), 'out': tmp('front.pdf')}]})
        got = len(PdfReader(tmp('front.pdf')).pages)
        if got == n_front:
            break
        n_front = got
    else:
        sys.exit('the front matter does not settle on a length')

    w = PdfWriter()
    def add(pdf, scale_to=None):
        first = len(w.pages)
        for pg in PdfReader(pdf).pages:
            if scale_to:
                pg.scale_by(scale_to / float(pg.mediabox.width))
            w.add_page(pg)
        return first
    add(tmp('front.pdf'))
    w.add_outline_item('차례', 1)
    w.add_outline_item('1부 프로세스 안내서', add(GUIDE))
    p2 = w.add_outline_item('2부 설계서', add(tmp('design.pdf')))
    for s in sections:
        w.add_outline_item(s, start['design'] - 1 + sec_at[s], parent=p2)
    at_board = [add(tmp('b%02d.pdf' % n), A4W) for n in range(len(bs))]
    p3 = w.add_outline_item('3부 시안', at_board[0])
    group, parent = None, p3
    for n, b in enumerate(bs):
        at = at_board[n]
        if b['group'] != group:
            group = b['group']
            parent = w.add_outline_item(group, at, parent=p3)
        w.add_outline_item(b['title'], at, parent=parent)
    p4 = w.add_outline_item('4부 저장소 문서', add(tmp('docs.pdf')))
    for rel, title in doc_files:
        w.add_outline_item('%s · %s' % (rel, title), start['docs'] - 1 + doc_at[rel + ' · ' + title], parent=p4)
    w.add_metadata({'/Title': 'the DVC Gate KMS — 시안, 설계서, 문서, 프로세스 안내', '/Subject': DATE})
    w.compress_identical_objects(remove_duplicates=True, remove_unreferenced=True)
    with open(OUT, 'wb') as f:
        w.write(f)
    print('pages', len(w.pages), counts, 'front', n_front, 'size %.1f MB' % (os.path.getsize(OUT) / 1e6))


if __name__ == '__main__':
    main()
