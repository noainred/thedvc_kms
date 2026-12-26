# -*- coding: utf-8 -*-
import os
D = os.path.dirname(os.path.abspath(__file__))

ZC = {  # text, background, border
    'user': ('#111827', '#FFFFFF', '#9CA3AF'),
    'portal': ('#0F766E', '#F0FDFA', '#5EEAD4'),
    'gate': ('#1D4ED8', '#EFF6FF', '#93C5FD'),
    'console': ('#6D28D9', '#F5F3FF', '#C4B5FD'),
    'key': ('#B45309', '#FFFBEB', '#FCD34D'),
    'dev': ('#1F2937', '#F3F4F6', '#9CA3AF'),
    'mail': ('#BE185D', '#FDF2F8', '#F9A8D4'),
    'appr': ('#9A3412', '#FFF7ED', '#FDBA74'),
    'ok': ('#047857', '#ECFDF5', '#6EE7B7'),
    'bad': ('#B91C1C', '#FEF2F2', '#FCA5A5'),
}
GRAY, RED, PINK = '#4B5563', '#B91C1C', '#BE185D'
MK = {GRAY: 'g', RED: 'r', PINK: 'p'}

CSS = """
@font-face{font-family:'NK';src:url('fonts/NotoSansKR.ttf');font-weight:100 900}
@font-face{font-family:'JM';src:url('fonts/JetBrainsMono.ttf');font-weight:100 800}
@page{size:A4 landscape;margin:0}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:'NK',sans-serif;color:#111827;font-size:12px;line-height:1.55;-webkit-print-color-adjust:exact;print-color-adjust:exact}
.pg{width:297mm;height:210mm;padding:10mm 14mm 9mm;position:relative;page-break-after:always;display:flex;flex-direction:column;overflow:hidden;background:#fff}
.hd{display:flex;justify-content:space-between;font-size:10px;color:#6B7280;margin-bottom:10px;border-bottom:1px solid #E5E7EB;padding-bottom:6px}
.kick{font-size:11px;font-weight:700;color:#1D4ED8;margin:0 0 2px}
h1{font-size:23px;font-weight:700;margin:0;letter-spacing:-0.3px;line-height:1.3}
.lead{font-size:13px;color:#374151;margin:5px 0 12px;max-width:940px}
h2{font-size:14px;font-weight:700;margin:0 0 6px}
.row{display:flex;gap:14px}
.cards{display:grid;gap:10px}
.card{border:1px solid #DFE3EA;border-radius:10px;padding:10px 12px;background:#fff}
.card h3{margin:0 0 3px;font-size:13px;font-weight:700}
.card p{margin:0;font-size:11.5px;color:#374151;line-height:1.5}
.card p+p{margin-top:4px}
.note{font-size:11px;color:#4B5563;line-height:1.5;margin:6px 0 0}
table.t{width:100%;border-collapse:collapse;font-size:11.5px;border:1px solid #DFE3EA}
table.t th{background:#F4F5F7;text-align:left;padding:5px 8px;font-weight:600;color:#374151}
table.t td{border-top:1px solid #E5E7EB;padding:5px 8px;vertical-align:top;line-height:1.45}
.tag{display:inline-block;font-size:10px;font-weight:600;padding:1px 7px;border-radius:999px;white-space:nowrap}
.mono{font-family:'JM',monospace;font-size:.92em}
.bx{height:100%;padding:4px 8px;display:flex;flex-direction:column;justify-content:center;gap:1px;font-family:'NK',sans-serif;font-size:10.5px;line-height:1.35;color:#374151;text-align:center}
.bx b{font-size:11.5px;font-weight:700}
.bx.l{text-align:left}
.al{font-size:10.5px;fill:#374151;paint-order:stroke;stroke:#fff;stroke-width:4px;stroke-linejoin:round;font-family:'NK',sans-serif}
.chain{display:flex;align-items:stretch}
.st{flex:1 1 0;border:1.2px solid #9CA3AF;border-radius:9px;padding:9px 10px 8px;background:#fff;min-width:0}
.st .n{display:inline-flex;width:19px;height:19px;border-radius:50%;align-items:center;justify-content:center;font-size:10.5px;font-weight:700;color:#fff;margin-right:6px;flex:none}
.st h3{margin:0 0 3px;font-size:12px;font-weight:700;display:flex;align-items:center}
.st p{margin:0;font-size:10.8px;color:#374151;line-height:1.45}
.st .x{margin-top:5px;padding-top:5px;border-top:1px dashed #D1D5DB;font-size:10.3px;color:#B91C1C}
.aw{flex:0 0 20px;display:flex;align-items:center;justify-content:center}
ol.s{margin:0;padding:0;list-style:none;counter-reset:s;display:flex;flex-direction:column;gap:7px}
ol.s li{counter-increment:s;position:relative;padding-left:28px;font-size:11.8px;line-height:1.5;color:#1F2937}
ol.s li:before{content:counter(s);position:absolute;left:0;top:1px;width:19px;height:19px;border-radius:50%;background:#1D4ED8;color:#fff;font-size:10.5px;font-weight:700;display:flex;align-items:center;justify-content:center}
ul.b{margin:0;padding-left:16px;font-size:11.5px;color:#374151;line-height:1.55}
ul.b li{margin:1px 0}
.band{border-radius:10px;padding:10px 12px}
.cover{justify-content:center}
"""


def esc(s):
    return s


def defs():
    o = '<defs>'
    for col, i in MK.items():
        o += f'<marker id="a{i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0.8 L10,5 L0,9.2 z" fill="{col}"/></marker>'
    return o + '</defs>'


def svg(w, h, inner):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" style="display:block;max-width:100%">{defs()}{inner}</svg>'


def bx(x, y, w, h, t, s='', z='user', n=None, left=False):
    c, bg, bd = ZC[z]
    o = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="7" fill="{bg}" stroke="{bd}" stroke-width="1.2"/>'
    sub = f'<span>{s}</span>' if s else ''
    o += f'<foreignObject x="{x}" y="{y}" width="{w}" height="{h}"><div xmlns="http://www.w3.org/1999/xhtml" class="bx{" l" if left else ""}"><b style="color:{c}">{t}</b>{sub}</div></foreignObject>'
    if n is not None:
        o += f'<circle cx="{x+1}" cy="{y+1}" r="9.5" fill="{c}"/><text x="{x+1}" y="{y+4.8}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#fff" font-family="NK">{n}</text>'
    return o


def ar(pts, lab='', col=GRAY, dash=False, lp=None, anchor='middle'):
    d = 'M' + ' L'.join(f'{x},{y}' for x, y in pts)
    o = f'<path d="{d}" fill="none" stroke="{col}" stroke-width="1.4"{" stroke-dasharray=\"5 4\"" if dash else ""} marker-end="url(#a{MK[col]})"/>'
    if lab:
        if lp is None:
            (x1, y1), (x2, y2) = pts[0], pts[-1]
            lp = ((x1 + x2) / 2, (y1 + y2) / 2 - 5)
        o += f'<text x="{lp[0]}" y="{lp[1]}" text-anchor="{anchor}" class="al"{" style=\"fill:"+col+"\"" if col != GRAY else ""}>{lab}</text>'
    return o


def cross(x, y, r=5):
    return f'<circle cx="{x}" cy="{y}" r="{r+3.5}" fill="#fff" stroke="{RED}" stroke-width="1.4"/><path d="M{x-r+1},{y-r+1} L{x+r-1},{y+r-1} M{x+r-1},{y-r+1} L{x-r+1},{y+r-1}" stroke="{RED}" stroke-width="1.8"/>'


def txt(x, y, s, size=12, w=700, col='#374151', anchor='start'):
    return f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{w}" fill="{col}" text-anchor="{anchor}" font-family="NK">{s}</text>'


def swim(lanes, steps, W=1016, rh=40, gap=12, hh=26, pad=14):
    n = len(lanes)
    lw = W / n
    H = hh + 10 + len(steps) * (rh + gap)
    o = ''
    for i, (nm, z) in enumerate(lanes):
        c, bg, bd = ZC[z]
        o += f'<rect x="{i*lw+3}" y="0" width="{lw-6}" height="{H}" rx="8" fill="{bg if z!="user" else "#F9FAFB"}" opacity="0.6"/>'
        o += txt(i * lw + lw / 2, 18, nm, 12, 700, c, 'middle')
    pos = []
    for k, st in enumerate(steps):
        ln = st[0]
        pos.append((ln * lw + pad, hh + 10 + k * (rh + gap), lw - 2 * pad))
    for k in range(len(steps) - 1):
        x1, y1, w1 = pos[k]
        x2, y2, w2 = pos[k + 1]
        c1, c2 = x1 + w1 / 2, x2 + w2 / 2
        if abs(c1 - c2) < 1:
            o += ar([(c1, y1 + rh), (c2, y2 - 1)])
        else:
            ym = y1 + rh + gap / 2 - 1
            o += ar([(c1, y1 + rh), (c1, ym), (c2, ym), (c2, y2 - 1)])
    for k, st in enumerate(steps):
        ln, t, s = st[0], st[1], st[2]
        x, y, w = pos[k]
        o += bx(x, y, w, rh, t, s, lanes[ln][1], n=k + 1)
        if len(st) > 3 and st[3]:
            ml = n - 1
            mx = ml * lw + pad
            o += ar([(x + w, y + rh / 2), (mx - 1, y + rh / 2)], col=PINK, dash=True)
            o += bx(mx, y, lw - 2 * pad, rh, st[3][0], st[3][1], 'mail')
    return svg(W, H, o)


AW = '<div class="aw"><svg width="16" height="12" viewBox="0 0 16 12"><path d="M0,6 L11,6" stroke="#6B7280" stroke-width="1.5"/><path d="M9,1.5 L15.5,6 L9,10.5 z" fill="#6B7280"/></svg></div>'


def chain(steps, z='gate'):
    out = []
    for i, st in enumerate(steps):
        t, p = st[0], st[1]
        zz = st[3] if len(st) > 3 and st[3] else z
        c, bg, bd = ZC[zz]
        x = f'<div class="x">{st[2]}</div>' if len(st) > 2 and st[2] else ''
        out.append(f'<div class="st" style="border-color:{bd};background:{bg}"><h3 style="color:{c}"><span class="n" style="background:{c}">{i+1}</span>{t}</h3><p>{p}</p>{x}</div>')
    return '<div class="chain">' + AW.join(out) + '</div>'


def card(t, *ps, z=None, style=''):
    st = ''
    col = '#111827'
    if z:
        c, bg, bd = ZC[z]
        st = f'border-color:{bd};background:{bg};'
        col = c
    return f'<div class="card" style="{st}{style}"><h3 style="color:{col}">{t}</h3>' + ''.join(f'<p>{p}</p>' for p in ps) + '</div>'


def cards(items, cols, z=None):
    return f'<div class="cards" style="grid-template-columns:repeat({cols},1fr)">' + ''.join(card(*it, z=z) if not isinstance(it, str) else it for it in items) + '</div>'


def table(cols, rows):
    h = ''.join(f'<th style="width:{w}%">{c}</th>' for c, w in cols)
    b = ''.join('<tr>' + ''.join(f'<td>{c}</td>' for c in r) + '</tr>' for r in rows)
    return f'<table class="t"><tr>{h}</tr>{b}</table>'


def tag(t, z):
    c, bg, bd = ZC[z]
    return f'<span class="tag" style="color:{c};background:{bg};border:1px solid {bd}">{t}</span>'


def mono(t):
    return f'<span class="mono">{t}</span>'


PAGES = []


def pg(kick, title, lead, body):
    PAGES.append((kick, title, lead, body))


# ------------------------------------------------------------------ 1 cover
cover = f'''
<div style="display:flex;flex-direction:column;gap:22px;height:100%;justify-content:center">
<div>
<div style="font-size:13px;font-weight:700;color:#1D4ED8;letter-spacing:.3px">스토리지 · SAN 장비 접속 통제와 키 관리</div>
<div style="font-size:54px;font-weight:800;letter-spacing:-1.5px;line-height:1.15;margin-top:6px">the DVC Gate KMS</div>
<div style="font-size:24px;font-weight:500;color:#374151;margin-top:8px">전체 프로세스 안내 · 처음 보는 분을 위한 그림 설명</div>
</div>
<div style="display:flex;align-items:center;gap:0">
<div class="st" style="border-color:#9CA3AF"><h3>사람</h3><p>계정을 신청하고, 승인된 PC에서 로그인합니다.</p></div>{AW}
<div class="st" style="border-color:{ZC['gate'][2]};background:{ZC['gate'][1]}"><h3 style="color:{ZC['gate'][0]}">the DVC Gate KMS</h3><p>본인 확인, 접근 정책, 결재, 녹화, 비밀번호 금고, 키 관리, 보안 점검, 로그 점검.</p></div>{AW}
<div class="st" style="border-color:{ZC['dev'][2]};background:{ZC['dev'][1]}"><h3>스토리지 · SAN 스위치</h3><p>이 시스템에서 온 접속만 받습니다.</p></div>
</div>
<div style="display:grid;grid-template-columns:1.25fr 1fr;gap:16px">
<div class="card"><h3>이 문서로 알 수 있는 것</h3><ul class="b">
<li>무엇을 막으려는 제품이고, 어떤 원칙으로 설계했는지</li>
<li>서버와 접속 창구가 어떻게 나뉘는지</li>
<li>설치, 계정 신청, 결재, 로그인, 장비 접속이 어떤 순서로 흘러가는지</li>
<li>보안 점검과 로그 점검, 키와 금고, 장애 복구가 어떻게 동작하는지</li>
<li>무엇이 정해졌고, 무엇이 아직 가정이거나 미정인지</li></ul></div>
<div class="card"><h3>읽기 전에</h3><ul class="b">
<li>설계 시안(화면 38개) 기준입니다. 코드는 키 노드의 첫 부분, 릴리스 서명 · 설치 도구, 포털, 관리 콘솔의 계정 · 결재 · 방화벽, 세 종류 서버의 설치 패키지(rpm)까지 있습니다. 장비 접속은 아직 없습니다.</li>
<li><b>[대괄호]</b>는 아직 정하지 않은 값입니다.</li>
<li><b>가정</b>이라고 적은 숫자는 임시로 넣은 값이라 바꿀 수 있습니다.</li>
<li>계정 이름, IP, 장비 이름은 모두 예시입니다.</li></ul></div>
</div>
<div style="font-size:12px;color:#6B7280">작성 기준일 2026-12-25 · 설계 단계</div>
</div>'''

# ------------------------------------------------------------------ 2 overview
o = ''
o += '<rect x="0" y="0" width="490" height="218" rx="10" fill="#FEF2F2" stroke="#FCA5A5"/>'
o += txt(16, 24, '도입 전 · 사람이 장비에 직접 접속', 13, 700, '#991B1B')
o += bx(22, 52, 132, 50, '관리자 PC', '비밀번호를 알고 있음')
o += bx(22, 138, 132, 50, '침입자', '관리망에 들어온 공격자', 'bad')
o += bx(338, 86, 132, 66, '스토리지 · SAN 스위치', '관리 화면', 'dev')
o += ar([(154, 77), (338, 108)], '직접 로그인', lp=(246, 82))
o += ar([(154, 163), (338, 132)], '같은 길로 들어와 비밀번호 변경 · 파일 암호화', col=RED, lp=(300, 204))
o += '<rect x="526" y="0" width="490" height="218" rx="10" fill="#EFF6FF" stroke="#93C5FD"/>'
o += txt(542, 24, '도입 후 · 반드시 이 시스템을 거쳐 접속', 13, 700, '#1E40AF')
o += bx(540, 46, 122, 50, '승인된 PC', '허용된 IP · 본인 확인')
o += bx(540, 122, 122, 50, '침입자', '허용되지 않은 PC', 'bad')
o += bx(704, 40, 152, 112, 'the DVC Gate KMS', '본인 확인 · 접근 정책 · 결재 · 녹화 · 금고가 비밀번호를 대신 입력', 'gate')
o += bx(886, 62, 122, 68, '관리 대상 장비', '스토리지 · SAN 스위치. 게이트 접속만 허용', 'dev')
o += ar([(662, 71), (704, 80)])
o += ar([(856, 96), (886, 96)])
o += ar([(662, 143), (694, 128)], col=RED) + cross(688, 131)
o += ar([(601, 172), (601, 193), (947, 193), (947, 131)], '게이트를 거치지 않은 직접 접속은 장비 ACL에서 차단', col=RED, dash=True, lp=(774, 209)) + cross(947, 160)
fig2 = svg(1016, 218, o)
princ = cards([
    ('1. 장비로 가는 길은 하나', '장비는 게이트 노드에서 온 접속만 받습니다. 사람의 PC는 장비에 직접 닿지 못합니다.'),
    ('2. 비밀번호를 사람이 모릅니다', '금고가 장비 비밀번호를 대신 넣고, 쓰고 나면 새 값으로 바꿉니다.'),
    ('3. 중요한 일은 혼자 못 합니다', '계정 발급, 민감한 접속, 삭제 명령은 결재 권한이 있는 다른 사람이 승인해야 합니다.'),
    ('4. 전부 기록하고 스스로 점검합니다', '세션을 녹화하고, 지울 수 없는 감사 로그를 남기고, 장비 ACL이 기준과 같은지 주기적으로 확인합니다.'),
    ('5. 서버가 죽어도 되살립니다', '복원에 필요한 데이터를 바뀌는 즉시 다른 서버에 저장합니다.'),
], 5)
gl = [('게이트 노드', '사용자를 대신해 장비에 접속해 주는 서버. 장비 접속 화면과 관리 콘솔이 여기서 돕니다.'),
      ('키 노드', '암호화 키, 금고, 계정과 권한, 감사 로그의 원본을 보관하는 서버.'),
      ('금고', '장비 계정의 비밀번호를 암호화해 보관하는 곳. 사람에게는 보여 주지 않습니다.'),
      ('결재 권한', '다른 사람의 요청을 승인할 수 있는 권한. 역할과 따로 줍니다.'),
      ('OTP', '휴대폰 인증 앱에 30초마다 바뀌어 표시되는 6자리 숫자.'),
      ('봉인 해제', '키 노드는 켜진 직후 키를 쓸 수 없는 상태(봉인)이고, 키 조각 3개가 모여야 풀립니다.'),
      ('ACL', '장비가 "이 주소에서 오는 접속만 받는다"고 적어 둔 허용 목록.'),
      ('SIEM', '여러 시스템의 보안 로그를 모아 감시하는 사내 관제 시스템.')]
gloss = '<div class="cards" style="grid-template-columns:repeat(4,1fr);gap:6px 14px">' + ''.join(f'<div style="font-size:11px;line-height:1.5;color:#374151"><b style="color:#111827">{a}</b> — {b}</div>' for a, b in gl) + '</div>'
pg('한 장 요약', '무엇을 하는 제품인가',
   '스토리지와 SAN 스위치의 관리 화면에 사람이 직접 들어가지 못하게 하고, 반드시 이 시스템을 거쳐서만 들어가게 하는 접속 통제 제품입니다. 이름의 KMS는 키 관리 시스템으로, 금고의 장비 비밀번호를 암호화하는 키까지 이 제품이 직접 관리한다는 뜻입니다.',
   fig2 + '<h2 style="margin-top:14px">설계 원칙 다섯 가지</h2>' + princ + '<h2 style="margin-top:14px">자주 나오는 말</h2>' + gloss)

# ------------------------------------------------------------------ 3 architecture
o = ''
o += '<rect x="226" y="6" width="536" height="440" rx="12" fill="none" stroke="#9CA3AF" stroke-dasharray="6 5" stroke-width="1.2"/>'
o += txt(532, 26, 'the DVC Gate KMS', 12.5, 700, '#374151')
o += bx(0, 34, 176, 52, '사내 PC · 누구나', '계정 신청 · 활성화 · 내 설정')
o += bx(0, 150, 176, 52, '허용된 PC · 장비 사용자', '신청해서 승인된 IP')
o += bx(0, 224, 176, 52, '허용된 PC · 관리 · 결재', '관리 역할 · 결재 권한 계정의 IP')
o += bx(0, 336, 176, 52, '목록에 없는 PC · 침입자', '허용되지 않은 IP', 'bad')
o += bx(246, 34, 240, 54, '포털 서버 · 포트 8443', '계정 신청 · 이메일 인증 · 활성화', 'portal')
c, bg, bd = ZC['gate']
o += f'<rect x="246" y="112" width="240" height="188" rx="9" fill="#F8FAFC" stroke="{bd}" stroke-width="1.2"/>'
o += txt(366, 131, '게이트 노드 3대', 12, 700, '#1E3A8A', 'middle')
o += f'<rect x="240" y="140" width="7" height="146" rx="2" fill="{RED}"/>'
o += bx(262, 142, 208, 62, '장비 접속 · 포트 9443', '접속 대상 · SSH와 웹 세션 · 내 요청', 'gate')
o += bx(262, 216, 208, 68, '관리 콘솔 · 포트 9444', '결재 · 정책 · 금고 · 사용자 · 모니터링 · 점검 · 키', 'console')
o += bx(246, 334, 240, 94, '키 노드 3대 · 포트 8200', '키 · 금고(암호문) · 계정과 권한 · 감사 로그의 원본. 노드끼리 8201로 복제', 'key')
o += bx(548, 232, 196, 58, '대기 복제본 · 다른 리전', '주 리전이 모두 죽으면 승격', 'key')
o += bx(548, 346, 196, 70, '복구 저장 서버 · 포트 8300', '암호문만 실시간 수신 · 추가만 가능 · 다른 전산실', 'key')
c, bg, bd = ZC['dev']
o += f'<rect x="806" y="112" width="210" height="192" rx="9" fill="#F9FAFB" stroke="{bd}" stroke-width="1.2"/>'
o += txt(911, 131, '관리 대상 장비', 12, 700, '#1F2937', 'middle')
o += bx(822, 142, 178, 42, 'Isilon 스토리지', '', 'dev')
o += bx(822, 194, 178, 42, 'SAN 스토리지', '', 'dev')
o += bx(822, 246, 178, 42, 'FC(SAN) 스위치', '', 'dev')
o += bx(806, 6, 210, 38, '회사 메일 서버', '', 'mail')
o += bx(806, 54, 210, 38, 'SIEM · 보안 관제', '', 'dev')
o += ar([(176, 60), (246, 60)], '8443', lp=(211, 54))
o += ar([(176, 176), (262, 176)], '9443', lp=(208, 170))
o += ar([(176, 250), (262, 250)], '9444', lp=(208, 244))
o += ar([(176, 352), (232, 292)], col=RED) + cross(222, 303)
o += txt(88, 322, '방화벽에서 차단', 10.5, 500, RED, 'middle')
o += ar([(486, 172), (806, 172)], 'SSH · HTTPS — 금고의 장비 계정으로 대신 접속', lp=(646, 165))
o += ar([(366, 300), (366, 333)], '8200 · 비밀번호 풀기 요청', lp=(376, 321), anchor='start')
o += ar([(486, 360), (516, 360), (516, 261), (548, 261)], '복제', lp=(522, 312), anchor='start')
o += ar([(486, 394), (548, 394)], '8300', lp=(517, 388))
o += ar([(762, 25), (806, 25)], '메일', lp=(784, 19))
o += ar([(762, 73), (806, 73)], '로그', lp=(784, 67))
o += ar([(88, 388), (88, 467), (911, 467), (911, 305)], '게이트를 거치지 않은 직접 접속 — 장비 ACL에서 차단 · 보안 점검이 ACL을, 로그 점검이 로그인 기록을 감시', col=RED, dash=True, lp=(500, 461)) + cross(911, 330)
fig3 = svg(1016, 478, o)
n3 = cards([
    ('왜 서버를 나누나', '사내망 전체에 열린 포털이나 사용자가 드나드는 게이트 노드가 뚫려도, 키와 계정 원본이 있는 키 노드에는 바로 닿지 않게 하기 위해서입니다.'),
    ('빨간 띠는 로컬 방화벽', '게이트 노드 각자의 방화벽이 허용 목록에 있는 IP만 9443과 9444로 들여보냅니다. 목록에 없는 주소는 로그인 화면조차 볼 수 없습니다.'),
    ('가정과 미정', '포트 번호와 서버 대수는 가정한 값입니다. 메일은 코드가 다른 서버를 거치지 않도록 키 노드가 직접 보냅니다. 해외 리전에 둘 중계 노드, 녹화 저장 위치는 아직 정하지 않았습니다.'),
], 3)
pg('전체 구성', '서버 네 종류, 사람이 쓰는 창구 셋',
   '왼쪽이 사람, 가운데 점선 안이 이 제품, 오른쪽이 지켜야 할 장비입니다. 화살표에 적힌 숫자는 포트 번호의 기본값이며, 사람이 접속하는 세 포트는 설정에서 바꿀 수 있습니다.',
   fig3 + '<div style="margin-top:10px">' + n3 + '</div>')

# ------------------------------------------------------------------ 4 doors
def door(z, name, port, rows):
    c, bg, bd = ZC[z]
    r = ''.join(f'<tr><td style="width:74px;color:#6B7280;font-size:11px;padding:4px 0;vertical-align:top">{a}</td><td style="font-size:11.8px;padding:4px 0;line-height:1.5">{b}</td></tr>' for a, b in rows)
    return f'<div style="border:1.4px solid {bd};border-radius:12px;overflow:hidden;background:#fff"><div style="background:{bg};padding:10px 14px;display:flex;justify-content:space-between;align-items:baseline"><b style="font-size:17px;color:{c}">{name}</b><span class="mono" style="font-size:13px;font-weight:700;color:{c}">포트 {port}</span></div><table style="border-collapse:collapse;margin:6px 14px 10px">{r}</table></div>'

d4 = '<div class="cards" style="grid-template-columns:repeat(3,1fr);gap:14px">'
d4 += door('portal', '포털', '8443', [('누가', '사내 누구나. 계정이 없어도 됩니다.'), ('어디서', '사내망 전체'), ('하는 일', '계정 신청, 이메일 인증, 계정 활성화, 내 보안 설정(OTP, 복구 코드), 접속 IP 변경 신청'), ('본인 확인', '신청은 이메일 인증번호, 내 설정은 로그인'), ('볼 수 없는 것', '장비 목록, 정책, 키')])
d4 += door('gate', '장비 접속', '9443', [('누가', '장비 사용자 역할이 있는 계정'), ('어디서', '신청해서 승인된 내 PC의 IP 1개'), ('하는 일', '접속 대상 목록, SSH 터미널, 웹 콘솔, 접속과 명령 요청, 내 요청의 진행 상황'), ('본인 확인', '이메일 + 비밀번호, 그리고 OTP + 이메일 인증번호'), ('볼 수 없는 것', '장비 비밀번호, 정책, 키, 다른 사람의 세션 기록')])
d4 += door('console', '관리 콘솔', '9444', [('누가', '보안 관리자, 키 관리자, 감사자, 운영자, 그리고 결재 권한이 있는 사람'), ('어디서', '관리 역할이나 결재 권한이 있는 계정의 IP'), ('하는 일', '<b>접속 통제</b> 모니터링, 접속 승인, 세션 기록, 접근 정책, 금고, 보안 점검, 로그 점검, 사용자와 역할, 계정 · 권한 결재, 방화벽<br><b>키 관리</b> 키, 봉인과 백업, 호출자, 인증서, 키 작업 승인<br><b>시스템</b> 상태와 알림, 복구, 키 감사 로그'), ('본인 확인', '장비 접속과 같은 로그인 · 역할에 따라 보이는 메뉴가 다름')])
d4 += '</div>'
t4 = table([('사람이 쓰지 않는 연결', 16), ('포트', 8), ('어디서 어디로', 26), ('하는 일', 30), ('인증', 20)], [
    ['키 API', mono('8200'), '게이트 노드 → 키 노드', '금고 비밀번호를 감싸고 푸는 요청', '노드 인증서 (서로 확인)'],
    ['클러스터', mono('8201'), '키 노드끼리', '복제와 리더 선출', '서로 기억한 공개 키'],
    ['복구 전송', mono('8300'), '키 노드 → 복구 저장 서버 (한 방향)', '복구용 데이터 실시간 전송', '서로 기억한 공개 키'],
    ['장비 쪽 연결', '장비별', '게이트 노드 → 장비 관리 주소', 'SSH와 HTTPS로 장비에 대신 접속', '금고의 장비 계정'],
    ['설치 화면', '로컬', '서버 자신에서만', '최초 관리자 등록. 설치를 마치면 닫힘', '설치 토큰'],
    ['서버 직접 접속', '없음', '서버실 로컬 터미널만', '방화벽이나 계정이 모두 잠겼을 때의 비상 복구', '키 조각 3개 · 보관자들이 함께'],
])
pg('접속 창구', '하는 일에 따라 들어가는 문이 다릅니다',
   '계정을 다루는 문, 장비에 들어가는 문, 시스템을 관리하는 문을 포트와 서버로 나눴습니다. 한 문이 열려 있다고 다른 문까지 열리지 않습니다.',
   d4 + '<div style="margin-top:14px">' + t4 + '</div><p class="note">포트 번호는 모두 가정한 값입니다.</p>')

# ------------------------------------------------------------------ 5 roles
rl = [('장비 사용자', 'gate', '허가된 장비에 SSH와 웹으로 접속하고, 승인이 필요한 접속과 명령을 요청합니다.', '정책, 금고, 키는 볼 수 없습니다.'),
      ('보안 관리자', 'console', '접근 정책, 명령어 통제, 금고, 장비 ACL 기준, 사용자 계정을 관리합니다.', '키와 감사 설정은 바꿀 수 없습니다.'),
      ('키 관리자', 'key', '키 생성, 회전, 비활성화, 삭제 예약, 호출자 정책 변경을 요청합니다.', '감사 로그의 보존과 전송 설정은 바꿀 수 없습니다.'),
      ('감사자', 'dev', '세션 녹화, 요청 기록, 설정 변경 이력을 보고 기록이 위조되지 않았는지 검증합니다.', '정책, 금고, 키는 바꿀 수 없습니다.'),
      ('운영자', 'portal', '노드 상태, 백업, 봉인 해제, 인증서 폐기와 재발급 요청을 맡습니다.', '키와 정책은 바꿀 수 없습니다.')]
r5 = '<div class="cards" style="grid-template-columns:repeat(5,1fr)">' + ''.join(f'<div class="card" style="border-color:{ZC[z][2]};background:{ZC[z][1]}"><h3 style="color:{ZC[z][0]}">{a}</h3><p>{b}</p><p style="color:#6B7280">{c}</p></div>' for a, z, b, c in rl) + '</div>'
ap5 = f'<div class="card" style="border:1.6px solid {ZC["appr"][2]};background:{ZC["appr"][1]}"><h3 style="color:{ZC["appr"][0]};font-size:14px">결재 권한 — 역할과 따로 주는 권한</h3><p>계정 신청, 접속 IP 변경, 장비 접속과 명령, 키 작업 요청을 승인할 수 있습니다. 요청은 결재 권한이 있는 사람 <b>전원</b>에게 가고, 자기 요청은 스스로 승인할 수 없습니다. 결재는 관리 콘솔에서 합니다.</p><p>결재 권한을 주거나 빼는 일도 결재자 2명의 승인이 필요합니다. 결재자 본인이 요청할 때도 다른 2명이 남도록 결재 권한 보유자는 <b>3명 이상</b>이어야 합니다.</p></div>'
u5 = table([('계정 (예시)', 20), ('역할', 34), ('결재 권한', 16), ('접속 IP', 30)], [
    [mono('jung.ciso'), '감사자', tag('있음', 'appr'), mono('10.20.1.11')],
    [mono('park.sec'), '보안 관리자 · 키 관리자', tag('있음', 'appr'), mono('10.20.1.30')],
    [mono('kim.storage'), '장비 사용자 · 운영자', tag('있음', 'appr'), mono('10.20.1.15')],
    [mono('oh.san'), '장비 사용자', '없음', mono('10.20.1.22')],
    [mono('admin'), '비상 계정', '없음', '서버실 로컬 터미널 전용'],
])
rules5 = card('겸직 규칙 (가정한 값)', '한 계정이 역할을 여러 개 가질 수 있습니다. 다만 감사자는 다른 역할과 겸할 수 없고, 키 관리자와 운영자도 겸할 수 없습니다. 감시하는 사람과 감시받는 사람, 키를 요청하는 사람과 서버를 만지는 사람을 나누기 위해서입니다.') + \
    '<div style="height:10px"></div>' + card('계정의 모양', '계정은 회사 이메일입니다. 화면에는 @ 앞부분만 표시합니다. 결재자의 이름, 이메일, 전화번호는 계정 정보에 등록해 두고 접수 메일과 접수 화면에 보여 줍니다.')
pg('사람과 권한', '역할은 "무엇을 할 수 있나", 결재 권한은 "누가 승인하나"',
   '하는 일은 역할 다섯 가지로 나누고, 승인하는 자격은 역할과 별개인 결재 권한으로 정합니다. 역할이 높다고 저절로 결재자가 되지 않습니다.',
   r5 + '<div class="row" style="margin-top:12px"><div style="flex:1.15">' + ap5 + '<div style="height:10px"></div>' + u5 + '</div><div style="flex:1">' + rules5 + '</div></div>')

# ------------------------------------------------------------------ 6 approval
o = ''
o += bx(0, 92, 150, 62, '요청자', '계정 신청 · 접속 · 명령 · IP 변경 · 키 작업')
o += bx(206, 92, 172, 62, '시스템 접수', '접수 번호 발급 · 감사 로그 기록', 'gate')
o += bx(206, 4, 172, 56, '접수 완료 메일', '결재자 이름 · 이메일 · 전화번호 포함', 'mail')
c, bg, bd = ZC['appr']
o += f'<rect x="470" y="10" width="226" height="226" rx="9" fill="{bg}" stroke="{bd}" stroke-width="1.2"/>'
o += txt(583, 30, '결재 권한 보유자 전원', 12, 700, c, 'middle')
o += bx(484, 42, 198, 50, '정○○ · 감사자', '콘솔에서 내용 확인 · OTP 재인증')
o += bx(484, 102, 198, 50, '박○○ · 보안 관리자', '콘솔에서 내용 확인 · OTP 재인증')
o += bx(484, 162, 198, 58, '김○○ · 운영자', '요청자 본인이면 결재 대상에서 빠짐')
o += bx(770, 10, 246, 62, '필요한 인원이 승인 → 실행', '결과 메일 → 요청자. 승인된 접근은 시간이 지나면 자동 회수', 'ok')
o += bx(770, 92, 246, 62, '한 명이라도 거부 → 종료', '거부 사유를 반드시 적고, 사유가 요청자에게 메일로 감', 'bad')
o += bx(770, 174, 246, 62, '기한 안에 처리 안 됨 → 만료', '계정 신청 7일 · 접속과 명령 요청 24시간 (가정)', 'dev')
o += ar([(150, 123), (206, 123)], '요청', lp=(178, 117))
o += ar([(292, 92), (292, 61)], col=PINK, dash=True)
o += ar([(206, 32), (75, 32), (75, 91)], '요청자에게', col=PINK, dash=True, lp=(140, 26))
o += ar([(378, 123), (470, 123)], '결재 요청 메일', col=PINK, dash=True, lp=(424, 116))
o += ar([(696, 41), (770, 41)], '승인', lp=(733, 35))
o += ar([(696, 123), (770, 123)], '거부', lp=(733, 117))
o += ar([(696, 205), (770, 205)], '무응답', lp=(733, 199))
fig6 = svg(1016, 244, o)
t6 = table([('요청', 37), ('필요한 승인', 13), ('결재하는 화면', 17), ('비고', 33)], [
    ['새 계정 신청', '결재자 2명', '계정 · 권한 결재', '신청한 역할 그대로 승인하거나 거부'],
    ['접속 IP 변경 · 접근 정책을 넓히는 변경 · 점검 주기를 늘리는 변경', '결재자 1명', '계정 · 권한 결재', '좁히거나 조이는 변경은 승인 없이 즉시 적용'],
    ['역할 추가 · 결재 권한 변경 · MFA 초기화 · ACL 예외 등록 · 비상 계정 공개', '결재자 2명', '계정 · 권한 결재', ''],
    ['승인이 필요한 장비 접속 · 파괴적인 명령 (스냅샷 삭제 등)', '결재자 2명', '접속 승인', '승인 전에는 장비에 전달되지 않고, 시간이 지나면 자동 회수'],
    ['키 회전 · 재활성화 · 삭제 예약 · 인증서 재발급', '요청자 외 1명', '키 작업 승인', '비활성화와 인증서 폐기처럼 막는 조치는 즉시 실행'],
    ['루트 키 교체 · 키 조각 재분배', '결재자 2명', '키 노드 서버에서 그 자리에', '현재 키 조각 3개도 필요 · 새 조각을 받을 사람들이 함께'],
    ['남은 키 노드 한 대를 새 원본으로 승격 (대기 복제본 포함)', '키 조각 3개', '키 노드 서버에서 그 자리에', '다른 키 노드가 모두 없어졌을 때만'],
])
m6 = f'''<div class="card" style="border-color:{ZC['mail'][2]}"><div style="font-size:10.5px;color:#6B7280">접수 완료 메일 예시 · 받는 사람: 요청자</div>
<h3 style="margin-top:3px">[the DVC Gate KMS] 계정 신청이 접수됐습니다 (R-0031)</h3>
<p>한○○ 님의 계정 신청을 접수했습니다. 아래 결재자 중 2명이 승인하면 결과를 이 주소로 알려 드립니다.</p>
<div style="background:#F4F5F7;border-radius:7px;padding:7px 10px;margin-top:6px;font-size:11px;line-height:1.6">
<b>정○○</b> · 감사자 · jung.ciso@[회사 도메인] · [전화번호]<br>
<b>박○○</b> · 보안 관리자 · park.sec@[회사 도메인] · [전화번호]<br>
<b>김○○</b> · 운영자 · kim.storage@[회사 도메인] · [전화번호]</div>
<p style="color:#6B7280;margin-top:6px">메일에는 IP, 내부 주소, 링크, 비밀번호를 싣지 않습니다. 승인은 메일이 아니라 관리 콘솔에서만 할 수 있습니다.</p></div>'''
pg('결재', '요청하면 누구에게 가고, 어떻게 끝나는가',
   '무엇이든 요청하면 요청자는 접수 완료 메일을 받고, 그 메일과 접수 화면에서 누가 결재하는지 이름, 이메일, 전화번호로 확인할 수 있습니다. 요청은 결재 권한이 있는 사람 모두에게 갑니다.',
   fig6 + '<div class="row" style="margin-top:12px"><div style="flex:1.35"><h2>무엇에 몇 명의 승인이 필요한가</h2>' + t6 + '<p class="note">인원 수는 가정한 값입니다.</p></div><div style="flex:1">' + m6 + '</div></div>')

# ------------------------------------------------------------------ 7 install
c7 = chain([
    ('서버 설치', '설치가 끝나면 서버 콘솔에 설치 토큰이 한 번 출력됩니다. 30분 뒤 만료됩니다.'),
    ('설치 화면 열기', '서버 자신에서만 열립니다. 토큰을 넣어야 들어갈 수 있습니다.'),
    ('최초 관리자 등록', '이름, 회사 이메일, 전화번호, 역할, 결재 권한, 접속 IP를 손으로 입력합니다.'),
    ('닫기 전 확인', '결재 권한 보유자 3명 이상, 감사자와 보안 관리자 각 1명 이상, 메일 발송 시험 성공.'),
    ('설치 화면 닫기', '닫으면 다시 열 수 없습니다. 누가 등록됐는지가 감사 로그의 첫 기록이 됩니다.'),
    ('각자 활성화', '등록된 사람은 메일로 받은 활성화 코드로 비밀번호와 OTP를 직접 등록합니다.', '', 'portal'),
], 'console')
n7 = cards([
    ('왜 손으로 등록하나', '계정은 결재자 2명이 승인해야 만들어지는데, 설치 직후에는 결재할 사람이 아직 없습니다. 그래서 처음 한 번만 결재 없이 등록할 수 있는 문을 열어 둡니다.'),
    ('이 문이 위험하지 않도록', '서버 자신에서만 열리고, 한 번 쓰는 토큰이 필요하고, 닫으면 다시 열리지 않습니다. 설치하는 사람도 다른 사람의 비밀번호와 OTP는 정할 수 없습니다.'),
    ('그 뒤의 계정', '설치가 끝난 뒤에는 누구든 포털에서 신청하고 결재를 받아야 계정이 생깁니다. 관리자가 직접 계정을 만들어 주는 기능은 없습니다.'),
], 3)
k7 = card('같은 날 함께 해야 하는 일 · 키 조각 나누기', '키 노드를 처음 켤 때 루트 키가 만들어지고, 이를 다섯 조각으로 나눠 다섯 사람이 하나씩 보관합니다. 이후 키 노드를 다시 켤 때마다 그중 3명이 조각을 제출해야 동작합니다. 시안의 설치 화면에는 이 단계가 아직 없어, 설치 절차에 넣을지 정해야 합니다.', z='key')
r7 = chain([
    ('장비 등록', '관리할 스토리지와 스위치를 등록하고, 장비 계정을 금고에 넣습니다.'),
    ('접근 정책', '누가 어느 장비에 언제 들어갈 수 있는지 정합니다.'),
    ('사용자 계정', '사용자들이 포털에서 신청하고 결재를 받습니다.'),
    ('게이트로 접속 시험', '게이트를 거친 접속, 녹화, 비밀번호 자동 변경이 되는지 확인합니다.'),
    ('장비 ACL 조이기', '장비가 게이트 노드에서 온 접속만 받도록 바꿉니다.', '', 'bad'),
    ('점검 켜기', '장비 ACL(보안 점검)과 로그인 기록(로그 점검)의 주기 점검을 시작합니다.'),
], 'gate')
pg('흐름 1 · 설치', '처음 설치할 때만, 최초 관리자를 손으로 등록합니다',
   '설치 직후에는 승인해 줄 사람이 없으므로, 설치 화면에서 최초 관리자를 직접 등록하고 그 화면을 닫습니다.',
   c7 + '<div style="height:16px"></div>' + n7 + '<div style="height:12px"></div>' + k7 + '<p class="note">30분, 최소 인원(결재자 3명, 감사자 1명, 보안 관리자 1명)은 가정한 값입니다. 결재자 본인이 요청할 때도 다른 2명이 남아야 해서 3명입니다.</p><h2 style="margin-top:14px">설치한 뒤 운영을 시작하기까지 (제안)</h2>' + r7 + '<p class="note">5번을 하기 전까지는 예전처럼 장비에 직접 접속하는 길이 남아 있습니다. 5번은 4번을 충분히 확인한 뒤에 하고, 잘못 조여 아무도 못 들어가는 일이 없도록 비상 계정과 복구 방법을 먼저 준비합니다. 이 순서는 시안에 없는 제안입니다.</p>')

# ------------------------------------------------------------------ 8 account
f8 = swim([('신청자', 'user'), ('시스템', 'gate'), ('결재자', 'appr'), ('보내는 메일', 'mail')], [
    (0, '포털에서 신청서 작성', '이메일 · 접속 IP · 역할 · 사유'),
    (1, '인증번호 발송', '입력한 이메일로 6자리', ('신청 인증번호 → 신청자', '10분 동안 유효')),
    (0, '인증번호 입력', '5번 틀리면 폐기 · 인증 전에는 접수 안 됨'),
    (1, '접수 · 접수 번호 발급', '상태: 승인 대기', ('접수 완료 + 결재자 연락처 → 신청자', '결재 요청 → 결재 권한 보유자 전원')),
    (2, '첫 번째 승인', '신청 내용 확인 · OTP 재인증'),
    (2, '두 번째 승인', '첫 번째와 다른 사람'),
    (1, '일회용 활성화 코드 발급', '상태: 활성화 대기', ('승인 통보 + 활성화 코드 → 신청자', '24시간 안에 한 번만 사용')),
    (0, '포털에서 계정 활성화', '비밀번호 설정 · OTP 등록 · 복구 코드 수령'),
    (1, '신청한 IP를 방화벽에 허용', '게이트 노드 3대 모두', ('활성화 완료 → 신청자 · 승인자', '')),
    (0, '허용된 PC에서 첫 로그인', '상태: 정상'),
])
pg('흐름 2 · 계정', '계정 신청부터 첫 로그인까지',
   '계정은 본인이 포털에서 신청하고, 결재 권한이 있는 서로 다른 2명이 승인해야 만들어집니다. 단계마다 신청자에게 메일이 갑니다.',
   f8 + '<p class="note">결재자 한 명이 거부하면 바로 끝나고 사유가 메일로 갑니다. 7일 동안 처리되지 않으면 만료됩니다. 승인 전에는 신청한 IP를 방화벽에 넣지 않습니다. 10분, 5번, 24시간, 7일은 가정한 값입니다.</p>')

# ------------------------------------------------------------------ 9 login & gates
g9 = chain([
    ('방화벽', '허용 목록에 있는 IP인가', '아니면 연결조차 되지 않음', 'bad'),
    ('로그인', '이메일 + 비밀번호, 그리고 OTP와 이메일 인증번호를 함께', '5회 틀리면 15분 막힘 · 알림', 'gate'),
    ('접근 정책', '이 사람이, 이 장비에, 이 시간에, 이 IP에서, 만료 전인가', '아니면 목록에 장비가 보이지 않음', 'console'),
    ('결재', '민감한 장비는 결재자 2명의 승인', '거부되거나 만료되면 접속 불가', 'appr'),
    ('OTP 재인증', '접속 직전에 새 OTP로 한 번 더', '3회 실패하면 요청 취소 · 알림', 'gate'),
    ('장비 세션', '금고가 비밀번호를 대신 넣고 녹화를 시작', '', 'dev'),
])
l9 = '<h2>로그인은 두 단계, 인증은 두 가지를 동시에</h2><ol class="s">' + ''.join(f'<li>{t}</li>' for t in [
    '계정(회사 이메일)과 비밀번호를 입력합니다.',
    '비밀번호가 맞으면 그 이메일로 인증번호가 갑니다. 5분 동안 유효합니다.',
    '<b>OTP 6자리와 이메일 인증번호를 한 화면에 함께</b> 입력합니다. 둘 다 맞아야 로그인됩니다.',
    '장비 사용자는 접속 대상 목록으로, 관리 역할이나 결재 권한이 있으면 관리 콘솔로 들어갑니다.']) + '</ol>' + \
    '<p class="note">보안키(FIDO2)는 OTP 대신 쓸 수 있습니다. 메일을 받을 수 없을 때는 활성화 때 받은 복구 코드(6개, 한 번씩만 사용)가 이메일 인증번호를 대신합니다.</p>'
i9 = '<h2>접속 IP가 방화벽에 들어가고 빠지는 때</h2>' + table([('때', 34), ('방화벽', 66)], [
    ['계정 신청', '신청서에 고정 IP 1개를 적습니다. 대역은 받지 않습니다. 아직 허용하지 않습니다.'],
    ['결재 2명 + 활성화 완료', '게이트 노드 3대의 방화벽에 그 IP를 허용합니다.'],
    ['IP 변경', '포털에서 신청하고 결재자 1명이 승인하면 이전 IP를 빼고 새 IP를 넣습니다.'],
    ['계정 잠금 · 삭제', '바로 뺍니다. 잠금을 풀면(결재자 1명 승인) 다시 넣습니다.'],
    ['서버에서 손으로 고친 규칙', '5초마다 확인해 되돌리고 보안 관리자에게 알립니다.'],
]) + '<p class="note">IP는 본인 확인이 아닙니다. 같은 주소를 다른 사람이 쓸 수 있으므로 방화벽은 문을 하나 더하는 것이고, 로그인 인증은 그대로 거칩니다. 허용 목록이 잘못돼 아무도 못 들어오면 키 조각 보관자 3명이 키 노드 서버에서 되돌립니다.</p>'
pg('흐름 3 · 로그인', '장비에 닿기까지 통과하는 문',
   '사용자가 장비 화면을 보기까지 아래 문을 차례로 지납니다. 빨간 글씨는 그 문에서 막혔을 때 일어나는 일입니다.',
   g9 + '<div class="row" style="margin-top:16px;gap:22px"><div style="flex:1">' + l9 + '</div><div style="flex:1.25">' + i9 + '</div></div><h2 style="margin-top:14px">막혔을 때</h2>' + cards([('메일이 오지 않을 때', '인증번호를 다시 받습니다. 그래도 오지 않으면 복구 코드가 이메일 인증번호를 대신합니다. OTP는 그대로 필요합니다.'), ('OTP 기기를 잃었을 때', '복구 코드로는 대신할 수 없습니다. 결재자 2명의 승인으로 초기화한 뒤 포털에서 다시 등록합니다.'), ('PC의 IP가 바뀌었을 때', '포털은 사내망 어디서나 열리므로, 포털에서 접속 IP 변경을 신청하고 결재자 1명의 승인을 받습니다.'), ('여러 번 틀렸을 때', '비밀번호는 틀린 그 PC만, OTP는 계정 전체가 15분 막힙니다. 본인과 보안 관리자에게 알림이 갑니다.')], 4))

# ------------------------------------------------------------------ 10 device access
f10 = swim([('장비 사용자', 'user'), ('게이트 노드', 'gate'), ('결재자', 'appr'), ('금고 · 키 노드', 'key'), ('장비', 'dev')], [
    (0, '접속할 장비 선택', '권한 있는 장비만 보임'),
    (1, '접근 정책 확인', '사람 · 장비 · 시간 · IP · 만료'),
    (2, '결재 (필요한 장비만)', '관리 콘솔에서 2명이 승인'),
    (0, 'OTP 재인증', '민감한 접속일 때'),
    (3, '장비 계정 꺼내기', '이 세션에 쓸 1개만 풂'),
    (1, '대신 로그인 · 녹화 시작', '비밀번호는 화면에 안 나옴'),
    (4, '게이트의 접속만 수락', 'SSH 또는 웹(HTTPS)'),
    (1, '명령 감시 · 차단', '삭제 명령은 결재 뒤에 전달'),
    (1, '세션 종료 · 기록 저장', '15분 동안 안 쓰면 자동 종료'),
    (3, '장비 비밀번호 변경', '쓴 계정은 바로 새 값으로'),
], rh=40, gap=12)
pg('흐름 4 · 장비 접속', '장비에 접속해서 일하고 끝날 때까지',
   '사용자는 자기 PC의 브라우저만 씁니다. 실제 SSH와 웹 연결은 게이트 노드가 대신 열고, 사용자는 그 화면을 넘겨받아 봅니다.',
   f10 + '<p class="note">웹(HTTPS) 세션은 게이트 노드 안의 격리된 브라우저에서 열고 화면만 보냅니다. 주소를 바꿀 수 없고 파일 올리기와 내려받기는 막습니다. 진행 중인 세션은 관리 콘솔의 모니터링에서 실시간으로 보고 강제로 끊을 수 있습니다. 차단할 명령의 목록은 예시이며 장비와 OS 버전에 맞춰 확정해야 합니다.</p>')

# ------------------------------------------------------------------ 11 ACL check
o = ''
o += bx(12, 76, 150, 68, '기준 만들기', '접근 정책 + 등록한 예외 = "게이트 노드만 허용"', 'console', n=1)
o += bx(200, 76, 158, 68, '장비 설정 읽기', '읽기 전용 계정 · 30분마다 · 세션이 끝난 직후', 'gate', n=2)
o += bx(400, 76, 150, 68, '기준과 비교', '허용 IP · 관리 서비스 · 로컬 계정', 'gate', n=3)
o += bx(606, 8, 170, 52, '기준과 일치', '기록만 남김', 'ok')
o += bx(606, 84, 170, 52, '지정 외 항목 발견', '화면에 표시', 'bad')
o += bx(606, 160, 170, 52, '수집 실패', '"일치"로 치지 않음', 'appr')
o += bx(826, 84, 190, 52, '알람 메일', '보안 관리자 · 감사자 · SIEM', 'mail', n=4)
o += bx(826, 164, 190, 62, '사람이 조사', '승인된 세션에서 고치거나, 결재자 2명 승인으로 예외 등록', 'user', n=5)
o += ar([(162, 110), (200, 110)])
o += ar([(358, 110), (400, 110)])
o += ar([(550, 110), (578, 110), (578, 34), (606, 34)])
o += ar([(550, 110), (606, 110)])
o += ar([(550, 110), (578, 110), (578, 186), (606, 186)])
o += ar([(776, 110), (826, 110)])
o += ar([(776, 186), (801, 186), (801, 124), (826, 124)])
o += ar([(921, 136), (921, 163)])
o += ar([(921, 226), (921, 250), (279, 250), (279, 145)], '6. 다음 점검에서 사라졌는지 확인 — 해결되거나 예외로 등록될 때까지 메일을 하루 한 번 다시 보냄', lp=(600, 244))
fig11 = svg(1016, 262, o)
t11 = table([('장비 (예시)', 21), ('장비에서 발견된 설정', 37), ('지정한 기준', 20), ('종류', 22)], [
    [mono('san-sw-core-a'), '관리 접속 허용 주소에 ' + mono('10.20.3.0/24') + ' 추가됨', '게이트 노드 3대만', '허용 IP 추가'],
    [mono('san-sw-core-a'), 'telnet 접속이 켜져 있음', 'SSH만', '접근 방식 추가'],
    [mono('san-array-01'), '허용 호스트에 벤더 주소가 남아 있음', '작업이 끝나면 삭제', '만료된 허용'],
    [mono('san-sw-core-b'), '로그인 불가로 읽지 못함', '—', '수집 실패 · 따로 알림'],
])
n11 = cards([
    ('스스로 고치지 않습니다', '이 시스템은 알리기만 합니다. 장비 설정을 자동으로 바꾸면 그 기능 자체가 공격 통로가 될 수 있어, 고치는 일은 승인된 세션에서 사람이 합니다.'),
    ('사용자 PC 주소는 장비에 넣지 않습니다', '사용자는 게이트 노드를 거쳐서만 장비에 닿아야 하므로, 장비에는 게이트 노드와 등록한 예외만 남아야 합니다.'),
    ('확정이 필요한 것', '장비마다 ACL을 읽는 명령이 다릅니다. Isilon, SAN 어레이, FC 스위치의 모델과 OS 버전을 알아야 정할 수 있습니다. 30분 주기는 가정한 값입니다.'),
], 1)
pg('보안 점검', '장비 ACL이 지정한 기준과 같은지 스스로 확인합니다',
   '누군가 장비에 직접 들어가 허용 IP를 몰래 늘리면 게이트를 우회하는 길이 생깁니다. 그래서 장비의 접근 허용 설정을 주기적으로 읽어 와 기준과 비교하고, 다른 것이 있으면 메일로 알립니다.',
   fig11 + '<div class="row" style="margin-top:12px"><div style="flex:1.5"><h2>발견 예시</h2>' + t11 + '<p class="note">메일에는 발견된 IP와 설정 값을 싣지 않고 "어느 장비에 몇 건"만 알립니다. 자세한 내용은 관리 콘솔의 보안 점검 화면에서만 봅니다.</p></div><div style="flex:1">' + n11 + '</div></div>')

# ------------------------------------------------------------------ log check
c11b = chain([
    ('로그인 기록 가져오기', '금고의 읽기 전용 계정으로 장비의 로그인 기록을 읽습니다. 주기는 설정에서 바꾸고, 세션이 끝난 직후에도 한 번 더 읽습니다.'),
    ('세션 기록과 대조', '로그인마다, 같은 시각에 그 장비로 연 게이트 세션이 있는지 찾습니다.'),
    ('판정', '출발지, 시각, 계정, 방식이 모두 맞으면 "세션과 일치", 하나라도 어긋나면 허가되지 않은 접속입니다.', '', 'bad'),
    ('알람 메일', '보안 관리자와 감사자에게 바로 알리고, 닫을 때까지 하루 한 번 다시 보냅니다.', '', 'mail'),
    ('조사하고 닫기', '조사한 뒤 사유를 적어 닫습니다. 닫은 사람과 사유는 감사 로그에 남고 감사자에게 갑니다.', '', 'console'),
], 'gate')
t11b = table([('확인하는 것', 13), ('장비 로그에서 읽는 값', 22), ('게이트 노드 기록과 비교', 36), ('어긋나면', 29)], [
    ['출발지', '로그인한 쪽의 주소', '게이트 노드 3대 중 하나인지', '게이트 노드를 거치지 않은 접속'],
    ['세션', '로그인 · 로그아웃 시각', '같은 시각에 그 장비로 연 게이트 세션이 있는지 (오차 2분 이내)', '짝이 되는 세션이 없는 접속'],
    ['계정', '로그인한 장비 계정', '금고가 그 세션에 꺼내 준 계정인지', '금고에 없는 계정 · 꺼내 주지 않은 계정'],
    ['방식', 'SSH · HTTPS · 콘솔 등', '접근 정책이 허용한 방식인지', '허용하지 않은 방식 (telnet, 직렬 콘솔 등)'],
])
e11b = table([('장비 (예시)', 18), ('장비 로그의 로그인', 22), ('어긋난 점', 44), ('상태', 16)], [
    [mono('san-sw-core-a'), mono('12-24 09:21') + ' · SSH', '출발지가 게이트 노드가 아님 · 짝이 되는 세션 없음', '새 항목'],
    [mono('san-array-01'), mono('12-19 16:40') + ' · SSH', '금고에 없는 계정 · 출발지가 게이트 노드가 아님', '조사 중'],
    [mono('san-sw-core-b'), '로그인 불가로 읽지 못함', '—', '수집 실패 · 따로 알림'],
])
n11b = cards([
    ('주기는 설정에서 바꿉니다', '기본은 30분마다이고 5분에서 1시간 사이에서 고릅니다. 줄이는 변경은 바로 적용되고, 늘리거나 세션 종료 직후 점검을 끄는 변경은 탐지를 늦추므로 결재자 1명의 승인이 필요합니다. 범위와 기본값은 가정한 값입니다.'),
    ('보안 점검과 짝을 이룹니다', '보안 점검은 들어올 수 있는 길(장비 ACL)을, 로그 점검은 실제로 들어온 흔적(로그인 기록)을 봅니다. 예시의 san-sw-core-a는 허용 주소가 몰래 늘어난 것과 그 주소에서 들어온 로그인이 함께 잡혔습니다.'),
    ('한계와 확정이 필요한 것', '관리자 권한으로 들어와 장비 로그를 지우면 놓칠 수 있어, 로그가 줄거나 비는 구간도 알립니다. 장비마다 로그인 기록을 읽는 방법이 달라 모델과 OS 버전이 필요하고, 실시간 전송(syslog)을 더할지는 정하지 않았습니다.'),
], 1)
pg('로그 점검', '장비에 남은 로그인 기록으로 허가되지 않은 접속을 찾습니다',
   '장비 ACL을 조여도 누군가 게이트를 거치지 않고 장비에 들어올 수 있습니다. 그래서 장비의 로그인 기록을 주기적으로 가져와 게이트 노드의 세션 기록과 대조하고, 짝이 맞지 않는 로그인을 메일로 알립니다.',
   c11b + '<div class="row" style="margin-top:16px"><div style="flex:1.5"><h2>무엇을 대조하나</h2>' + t11b + '<p class="note">등록한 예외와 이 시스템이 점검하려고 한 로그인은 빼고 셉니다. 2분은 가정한 값입니다.</p><h2 style="margin-top:12px">발견 예시</h2>' + e11b + '<p class="note">메일에는 출발지 주소와 계정 이름을 싣지 않고 "어느 장비에 몇 건"만 알립니다. 이 시스템은 장비의 계정이나 설정을 스스로 바꾸지 않습니다.</p></div><div style="flex:1">' + n11b + '</div></div>')

# ------------------------------------------------------------------ 12 keys & vault
o = ''
o += bx(0, 0, 470, 56, '키 조각 5개 — 다섯 사람이 하나씩 보관', '3개가 모여야 루트 키를 쓸 수 있습니다 (봉인 해제). 한 사람이 2개 이상 갖지 않습니다.')
o += bx(70, 84, 330, 50, '루트 키', '봉인 해제된 키 노드의 메모리에만 존재', 'key')
c, bg, bd = ZC['key']
o += f'<rect x="0" y="162" width="470" height="84" rx="9" fill="#FFFDF5" stroke="{bd}" stroke-width="1.2"/>'
o += txt(235, 180, '용도별 키 — 90일마다 새 버전으로 회전 (가정)', 11.5, 700, c, 'middle')
o += bx(12, 190, 142, 46, '금고용', '장비 비밀번호 · 리전별', 'key')
o += bx(164, 190, 142, 46, '사용자 인증 정보용', 'OTP 시드 · 비밀번호 해시', 'key')
o += bx(316, 190, 142, 46, '서명용', '감사 로그 · 녹화 해시', 'key')
o += bx(70, 274, 330, 46, '데이터 키', '값마다 하나씩 · AES-256-GCM', 'key')
o += bx(0, 348, 470, 52, '금고에 저장되는 암호문', '장비 계정 비밀번호 · SSH 키. 리전과 장비 ID를 함께 묶어 암호화', 'dev')
o += ar([(235, 56), (235, 83)], '3개 제출', lp=(243, 74), anchor='start')
o += ar([(235, 134), (235, 161)], '감쌈', lp=(243, 152), anchor='start')
o += ar([(235, 246), (235, 273)], '감쌈', lp=(243, 264), anchor='start')
o += ar([(235, 320), (235, 347)], '암호화', lp=(243, 338), anchor='start')
fig12 = svg(470, 402, o)
r12 = '<h2>장비 비밀번호를 한 번 쓰는 과정</h2><ol class="s">' + ''.join(f'<li>{t}</li>' for t in [
    '게이트 노드가 <b>승인된 세션의 증명</b>을 붙여 키 노드에 풀기를 요청합니다. 증명은 60초 안에 한 번만 쓸 수 있습니다.',
    '키 노드가 확인합니다. 요청한 서버의 인증서가 맞는지, 1분에 20건을 넘지 않는지, 그 세션의 리전과 장비에 해당하는 값인지.',
    '풀린 비밀번호는 게이트 노드의 메모리에 잠깐 있다가 장비 로그인에 쓰이고, 사용자 화면에는 나오지 않습니다.',
    '세션이 끝나면 그 계정의 비밀번호를 새 값으로 바꾸고 다시 암호화합니다. 쓰지 않아도 30일마다 바꿉니다.']) + '</ol>'
n12 = cards([
    ('게이트 노드가 장악돼도', '승인된 세션 없이는 풀기 요청이 거부되고 속도 제한도 걸려 있어, 금고 전체를 한꺼번에 훑어 갈 수 없습니다.'),
    ('키를 잃으면 끝', '키를 잃으면 금고의 모든 장비 계정을 복구할 수 없습니다. 그래서 암호화된 스냅샷과 키 조각을 서로 다른 곳에 보관합니다.'),
    ('서버끼리의 신원 확인', '게이트 노드와 키 노드는 내부 CA가 발급한 24시간짜리 인증서로 서로를 확인합니다. 탈취가 의심되면 그 인증서를 즉시 폐기합니다.'),
    ('키에 손대는 일', '회전, 재활성화, 삭제 예약은 다른 결재자의 승인 뒤에 실행되고, 삭제는 30일 유예 뒤에 이뤄집니다. 급할 때 쓰는 비활성화는 바로 할 수 있습니다.'),
], 2)
pg('키와 금고', '비밀번호는 어떻게 잠겨 있고, 언제 풀리나',
   '장비 비밀번호는 여러 겹의 키로 감싸서 보관합니다. 맨 위의 루트 키는 조각으로 나뉘어 있어, 한 사람이 혼자서는 금고를 열 수 없습니다.',
   '<div class="row" style="gap:26px"><div style="flex:0 0 470px">' + fig12 + '</div><div style="flex:1">' + r12 + '<div style="height:12px"></div>' + n12 + '<p class="note">60초, 20건, 30일, 90일, 조각 5개 중 3개는 가정한 값입니다.</p></div></div>')

# ------------------------------------------------------------------ 13 recovery
o = ''
c, bg, bd = ZC['key']
o += f'<rect x="0" y="8" width="420" height="150" rx="9" fill="#FFFDF5" stroke="{bd}" stroke-width="1.2"/>'
o += txt(210, 28, '주 리전 · 키 노드 3대 (같은 데이터를 함께 씀)', 12, 700, c, 'middle')
o += bx(14, 44, 122, 58, '키 노드 1', '리더', 'key')
o += bx(149, 44, 122, 58, '키 노드 2', '', 'key')
o += bx(284, 44, 122, 58, '키 노드 3', '', 'key')
o += '<foreignObject x="14" y="108" width="392" height="44"><div xmlns="http://www.w3.org/1999/xhtml" class="bx">한 대가 죽거나 봉인돼 있어도 나머지 2대가 몇 초 안에 이어받습니다. 과반의 디스크에 적힌 뒤에만 답합니다.</div></foreignObject>'
o += bx(560, 8, 456, 62, '대기 복제본 · 다른 리전', '바로 승격할 수 있는 키 노드. 평소에는 봉인된 채로 복제만 받음', 'key')
o += bx(560, 96, 456, 62, '복구 저장 서버 · 다른 전산실', '저장만 하는 서버. 암호문만 받고, 추가만 되며 지우거나 고칠 수 없음', 'ok')
o += ar([(420, 50), (560, 39)], '복제', lp=(490, 36))
o += ar([(420, 118), (560, 127)], '8300 · 바뀌는 즉시 전송', lp=(490, 142))
fig13 = svg(1016, 166, o)
t13a = table([('보내는 데이터', 30), ('전송 시점', 30), ('보내지 않는 것', 40)], [
    ['키 저장소 (감싼 용도별 키와 모든 버전)', '저장이 확인돼야 작업 완료', '루트 키와 키 조각은 보내지 않습니다. 복구 저장 서버는 혼자서는 아무것도 풀 수 없습니다.'],
    ['계정 · 역할 · 방화벽 · 금고 · 정책 · CA · 감사 로그', '요청 처리 직후 바로', '연결이 30초 넘게 끊기면 알리고, 그동안 키 생성과 회전은 멈춥니다.'],
    ['세션 녹화', '세션이 끝난 뒤 · [저장 위치 미정]', ''],
])
t13 = table([('상황', 22), ('복구 방법', 50), ('잃는 데이터', 28)], [
    ['키 노드 1대 고장', '저절로 이어집니다. 새 서버를 한 번 쓰는 코드로 들이면 남은 노드에서 모두 받습니다.', '없음'],
    ['주 리전 3대 모두 고장', '옛 노드를 네트워크에서 뗀 뒤, 키 조각 3개로 대기 복제본을 승격합니다.', '복제 지연만큼 (키는 복구 저장 서버에 있음)'],
    ['모든 키 노드 손실', '새 서버에 설치한 뒤 복구 저장 서버에서 복원합니다. (오른쪽 절차)', '키는 없음 · 그 밖은 전송 지연만큼'],
    ['복구 저장 서버 고장', '서비스는 계속됩니다. 새 저장 서버를 세우고 전체를 다시 보냅니다.', '없음'],
])
r13 = '<h2>복구 저장 서버에서 되살리는 절차</h2><ol class="s">' + ''.join(f'<li>{t}</li>' for t in [
    '복구 저장 서버에서 되살릴 파일을 만들고, 새 서버에 키 노드를 설치합니다.',
    '그 파일로 복원합니다. 전체 사본과 그 뒤의 기록이 빠지거나 바뀌지 않았는지 검증합니다.',
    '키 조각 보유자 3명이 조각을 제출해 봉인을 해제합니다.',
    '노드 인증서를 다시 발급하고, 방화벽 허용 목록과 정책을 다시 적용합니다.',
    '게이트 노드가 새 키 노드로 요청을 보낼 수 있는지 확인한 뒤 서비스를 엽니다.']) + '</ol><p class="note">훈련으로 확인하지 않은 백업은 믿을 수 없습니다. 분기 1회 복구 훈련을 권하고, [복구 목표 시간]은 훈련 결과로 정합니다.</p>'
pg('장애와 복구', '서버가 죽어도 새 서버에 설치해 되살립니다',
   '복원에 필요한 데이터를 바뀌는 즉시 다른 서버로 보냅니다. 키를 새로 만드는 작업은 그 서버가 받았다고 확인해야 끝납니다. 새 키가 저장되기 전에 서버가 죽으면 그 키로 감싼 데이터를 영영 풀 수 없기 때문입니다.',
   fig13 + '<div style="margin-top:10px">' + t13a + '</div><div class="row" style="margin-top:12px;gap:20px"><div style="flex:1.45"><h2>서버가 죽었을 때</h2>' + t13 + '</div><div style="flex:1">' + r13 + '</div></div>')

# ------------------------------------------------------------------ settings
o = ''
o += bx(0, 0, 250, 62, '게이트 노드 3대', '세션 녹화 · 세션 기록 · 접속 감사 로그', 'gate')
o += bx(0, 92, 250, 62, '키 노드 3대', '키 감사 로그', 'key')
o += bx(400, 30, 250, 94, '원격지 스토리지', 'NAS나 백업 서버 · 추가만 할 수 있는 계정 · 서버 이름과 날짜별로 저장', 'dev')
o += ar([(250, 31), (399, 62)], 'rsync 또는 SFTP', lp=(322, 34))
o += ar([(250, 123), (399, 92)], 'SSH로 암호화', lp=(322, 128))
o += ar([(399, 77), (290, 77)], '해시 대조', dash=True, lp=(345, 71))
fig_set = svg(650, 158, o)
t_set1 = table([('포트', 22), ('기본값', 12), ('쓰는 사람', 30), ('바꾸는 곳', 36)], [
    ['서비스 포트 (장비 접속)', mono('9443'), '장비 사용자', '관리 콘솔의 설정 화면'],
    ['관리 포트 (관리 콘솔)', mono('9444'), '결재자 · 관리자 · 감사자', '관리 콘솔의 설정 화면'],
    ['포털 포트', mono('8443'), '계정 신청자 · 모든 사용자', '관리 콘솔의 설정 화면'],
    ['키 API · 클러스터 · 복구 전송', mono('8200 · 8201 · 8300'), '서버끼리', '키 노드의 설정 파일'],
])
t_set2 = table([('데이터', 30), ('저장하는 서버', 18), ('기본 디렉터리', 34), ('바꾸는 곳', 18)], [
    ['세션 녹화', '게이트 노드', mono('/data/dvc-gate/recordings'), '설정 화면'],
    ['세션 기록 · 접속 감사 로그', '게이트 노드', mono('/data/dvc-gate/audit'), '설정 화면'],
    ['내보내기 파일 (CSV)', '게이트 노드', mono('/data/dvc-gate/export'), '설정 화면'],
    ['키 감사 로그 · 키 저장 파일', '키 노드', mono('/var/log/dvc-kms') + ' · ' + mono('/var/lib/dvc-kms'), '설정 파일'],
])
n_set = cards([
    ('바꾸는 절차', '운영자가 설정 화면에서 요청하고 결재자 1명이 승인하면 적용됩니다. 포트는 방화벽 규칙과 함께 바뀌고, 10분 안에 새 포트로 로그인한 사람이 없으면 이전 포트로 되돌립니다. 디렉터리는 기존 데이터를 옮기고 해시를 확인한 뒤 전환합니다.'),
    ('원격지로 보내는 방법', 'rsync나 SFTP 가운데 고르며 둘 다 SSH 위에서 보냅니다. 원격지 주소, 계정, 디렉터리, 주기(기본 15분)를 정하고, 접속에 쓰는 SSH 키는 금고에 보관합니다. 암호화하지 않는 rsync 전용 포트는 쓰지 않습니다.'),
    ('지우지 않습니다', '보낸 뒤에도 원본은 보존 기간까지 두고, 원격지의 파일은 이 시스템이 지우거나 덮어쓰지 않습니다. 서버 안의 기록이 지워지거나 고쳐져도 원격지 사본과 대조해 알 수 있게 하려는 것입니다.'),
    ('실패하면', '3번 다시 시도한 뒤 보안 관리자와 운영자에게 알람 메일을 보내고, 다시 연결되면 밀린 것부터 보냅니다. 원격지의 호스트 키가 달라지면 전송을 멈추고 사람이 확인합니다.'),
], 2)
pg('설정', '포트, 저장 위치, 원격지 보관을 설치한 곳에 맞게 정합니다',
   '회사마다 쓸 수 있는 포트와 디스크 구성이 다릅니다. 사람이 접속하는 포트와 기록을 두는 디렉터리를 관리 콘솔의 설정 화면에서 정하고, 기록의 사본을 이 시스템 밖의 스토리지에도 보냅니다.',
   '<div class="row"><div style="flex:1"><h2>접속 포트</h2>' + t_set1 + '</div><div style="flex:1"><h2>저장 위치</h2>' + t_set2 + '</div></div><p class="note">기본 포트와 디렉터리, 포털 포트까지 바꿀 수 있게 한 것은 가정한 값입니다. 키 노드는 사람이 드나드는 서버와 떨어져 있어 설정 파일로만 바꿉니다.</p><div class="row" style="margin-top:12px"><div style="flex:1"><h2>원격지 보관</h2>' + fig_set + '<p class="note">어떤 데이터를 보낼지는 설정 화면에서 고릅니다. 주기와 다시 시도하는 횟수는 가정한 값입니다.</p></div><div style="flex:1.1">' + n_set + '</div></div>')

# ------------------------------------------------------------------ upgrade
c_up = chain([
    ('새 버전 확인', '게이트 노드 한 대가 릴리스 저장소를 주기적으로 확인합니다. 지금보다 높은 버전만 새 버전으로 봅니다.'),
    ('서명 확인', '서명된 목록을 신뢰 공개키로 확인하고, 받은 파일의 해시와 버전이 목록과 같은지 봅니다. 다르면 설치하지 않습니다.', '', 'key'),
    ('내부로 배포', '받은 릴리스를 모든 서버에 나눠 주고, 서버마다 서명을 다시 확인합니다. 키 노드는 릴리스 저장소로 나가지 않습니다.'),
    ('한 대씩 적용', '정해 둔 시간대에 한 대씩 교체하고 재시작합니다. 상태 점검을 통과해야 다음 서버로 넘어갑니다.', '', 'console'),
    ('실패하면 되돌림', '상태 점검에 실패하면 그 서버를 이전 버전으로 되돌리고, 나머지 적용을 멈춘 뒤 알람 메일을 보냅니다.', '', 'bad'),
], 'gate')
t_up = table([('순서', 7), ('서버', 24), ('적용 조건', 45), ('사람이 할 일', 24)], [
    ['1', '포털', '시간대 안에서 자동', '없음'],
    ['2', '게이트 노드 3대', '자동 · 한 대씩 · 진행 중인 세션이 끝난 뒤 (2시간 넘으면 다음 날로)', '없음'],
    ['3', '복구 저장 서버', '자동', '없음'],
    ['4', '대기 복제본', '결재자 2명 승인 뒤', '승인 · 키 조각 3개 제출'],
    ['5', '키 노드 3대 (리더는 마지막)', '결재자 2명 승인 뒤 · 한 대씩 · 다시 합류한 것을 확인하고 다음 대로', '승인 · 대마다 키 조각 3개 제출'],
])
n_up = cards([
    ('키 노드는 왜 자동이 아닌가', '키 노드는 재시작하면 루트 키가 메모리에서 사라져 봉인됩니다. 키 조각 3개가 다시 모여야 열리므로, 사람이 없는 새벽에 저절로 올리면 장비 접속이 멈춥니다. 그래서 확인과 내려받기까지만 자동이고, 적용은 승인과 보유자 준비가 된 때에 합니다.'),
    ('서명 확인은 끌 수 없습니다', '서버에는 공개키만 있고, 서명이 맞지 않거나 유효 기간(기본 90일)이 지난 릴리스는 설치되지 않습니다. 서명 키는 비밀번호로 보호한 키로 시작하고, 필요하면 보안 토큰 2 ~ 3개를 나눠 갖고 모두가 서명해야 하는 방식으로 강화합니다.'),
    ('프로그램을 바꾸는 권한', '교체는 서비스 계정이 아닌 별도의 설치 도구가 합니다. 서비스가 장악돼도 자기 프로그램 파일을 고칠 수 없습니다. 이전 버전은 2개까지 남기고, 설정과 데이터는 다른 디렉터리에 있어 그대로입니다.'),
    ('인터넷이 없을 때', '릴리스 파일을 감시 폴더에 넣으면 같은 서명 확인을 거쳐 같은 순서로 적용됩니다. 릴리스 저장소는 사내 미러로 둘 수도 있습니다.'),
], 2)
pg('업그레이드', '서명이 맞는 새 버전만, 한 대씩, 실패하면 되돌립니다',
   '새 버전을 주기적으로 확인해 정해 둔 시간대에 올립니다. the DVC의 자동 업그레이드와 같은 흐름이고, 키를 다루는 제품이라 한 대씩 적용, 상태 점검, 자동 되돌림, 키 노드 승인을 더했습니다.',
   c_up + '<div class="row" style="margin-top:14px"><div style="flex:1"><h2>적용 순서</h2>' + t_up + '<p class="note">지금 코드로 있는 것은 비밀번호 키로 서명하기, 서명 수와 유효 기간 확인, 한 대에서의 교체, 자동 되돌림입니다. 주기적 확인, 배포, 시간대, 승인은 아직 없습니다. 설정에서 자동 업그레이드, 자동 적용, 확인 주기(기본 60분), 적용 시간대(기본 02 ~ 04시)를 정합니다. 설정 변경은 결재자 1명의 승인이 필요합니다. 주기, 시간대, 2시간, 순서는 가정한 값입니다.</p></div><div style="flex:1.15">' + n_up + '</div></div>')

# ------------------------------------------------------------------ 14 screens
def grp(z, name, items):
    c, bg, bd = ZC[z]
    li = ''.join(f'<li><b>{a}</b>{" — " + b if b else ""}</li>' for a, b in items)
    return f'<div class="card" style="border-color:{bd}"><h3 style="color:{c}">{name}</h3><ul class="b" style="font-size:11px">{li}</ul></div>'

s14 = '<div class="cards" style="grid-template-columns:1fr 1fr 1fr;align-items:start;gap:12px">'
s14 += '<div style="display:flex;flex-direction:column;gap:12px">' + grp('dev', '설치 · 처음 한 번', [('최초 관리자 등록', '')]) + grp('portal', '포털 · 8443', [('계정 신청', '이메일 인증번호 포함 · 거부됐을 때'), ('계정 활성화', '비밀번호 · OTP 등록'), ('복구 코드', '활성화 직후 한 번'), ('내 보안 설정', '인증 수단 · 접속 IP 변경'), ('OTP 재등록', '')]) + grp('user', '설명용', [('계정 신청 전체 흐름', ''), ('통보 메일', '8종')]) + '</div>'
s14 += '<div style="display:flex;flex-direction:column;gap:12px">' + grp('gate', '장비 접속 · 9443', [('로그인', 'OTP + 이메일 인증번호'), ('접속 대상', '권한 있는 장비 목록'), ('OTP 재인증', ''), ('웹 터미널', 'SSH 세션'), ('웹 콘솔', 'HTTPS 세션'), ('내 요청', '진행 상황 · 결재자 연락처')]) + grp('console', '관리 콘솔 9444 · 시스템', [('상태 · 알림', ''), ('실시간 복구 저장', ''), ('키 감사 로그', ''), ('설정', '포트 · 저장 위치 · 원격지 보관'), ('업그레이드', '서명 확인 · 한 대씩 적용'), ('릴리스 서명', '서명 방식 · 유효 기간')]) + '</div>'
s14 += '<div style="display:flex;flex-direction:column;gap:12px">' + grp('console', '관리 콘솔 9444 · 접속 통제', [('실시간 모니터링', '세션 보기 · 강제 종료 · 경보'), ('접속 승인', '장비 접속 · 명령 결재'), ('세션 기록 · 접속 감사 로그', '검색 · 내보내기'), ('접근 정책 · 명령어 통제', ''), ('계정 · 비밀번호 금고', ''), ('보안 점검', '장비 ACL'), ('로그 점검', '허가되지 않은 접속'), ('사용자 · 역할 · 결재 권한', ''), ('계정 · 권한 결재', '계정 신청 · IP · 역할'), ('결재 확인', '승인 · 거부마다 OTP'), ('접속 분리 · 방화벽', '')]) + grp('key', '관리 콘솔 9444 · 키 관리', [('개요', ''), ('키', '회전 · 버전 · 삭제 예약'), ('봉인 해제 · 백업', ''), ('호출자 · 정책', ''), ('인증서 · CA', ''), ('키 작업 승인', '')]) + '</div>'
s14 += '</div>'
pg('화면 지도', '시안에 들어 있는 화면 38개',
   '시안은 창구별로 줄을 나눠 놓았습니다. 아래 이름으로 찾아보면 이 문서의 각 흐름이 실제 화면에서 어떻게 보이는지 확인할 수 있습니다.',
   s14 + '<p class="note">시안 원본은 저장소의 design/mockup 폴더에 있습니다. 시안은 화면 모양을 보여 주는 그림이며 실제로 동작하는 프로그램이 아닙니다. 만들면서 더하거나 바뀐 화면 14개는 시안의 "확인 대기" 줄에 따로 있고, 이 38개에는 넣지 않았습니다.</p>')

# ------------------------------------------------------------------ 15 status
a15 = '<div class="card" style="border-color:' + ZC['ok'][2] + '"><h3 style="color:' + ZC['ok'][0] + '">요청으로 정해진 것</h3><ul class="b">' + ''.join(f'<li>{t}</li>' for t in [
    '계정 관리 화면과 장비 접속 화면을 포트까지 분리',
    '계정은 회사 이메일, 신청할 때 이메일 인증번호로 확인',
    '로그인은 OTP + 이메일 인증, 신청한 IP만 방화벽에서 허용',
    '계정은 신청과 승인으로 발급, 단계마다 메일 통보',
    '요청하면 접수 메일 발송, 결재자의 이름 · 이메일 · 전화번호 표시',
    '결재 대상은 결재 권한이 있는 사람 전원',
    '서버는 Rocky Linux 9 · 10, 설치 때 최초 관리자 수동 등록',
    '장비 접속(SSH와 웹) 기능을 이 제품에 포함',
    '장비 ACL · 로그 점검과 메일 알람, 주기는 설정에서 변경',
    '계정 · 로그인 · 세션 · 메일 발송은 키 노드가 직접, 비밀번호 해시와 메일 비밀번호는 키로 암호화',
    '잠금 해제는 결재자 1명 승인, 결재마다 확인 화면에서 OTP',
    '세션 기록을 사용자 · 장비 · 기간으로 검색하고 파일로 내보내기',
    '서비스 포트 · 관리 포트와 데이터 저장 디렉터리를 설정 화면에서 지정',
    '로그와 녹화를 원격지 스토리지에 저장 (SSH · rsync)',
    '자동 업그레이드 (the DVC 방식). 서명은 비밀번호 키로 시작, 필요하면 토큰 2 ~ 3개 전원 서명, 유효 기간은 설정',
    '복구용 데이터를 실시간으로 다른 서버에 저장, 서버 3중화']) + '</ul></div>'
b15 = '<div class="card" style="border-color:' + ZC['key'][2] + '"><h3 style="color:' + ZC['key'][0] + '">가정한 값 · 바꿀 수 있음</h3><ul class="b">' + ''.join(f'<li>{t}</li>' for t in [
    '기본 포트 8443 · 9443 · 9444 (설정에서 변경), 내부 포트 8200 · 8201 · 8300',
    '서버 구성: 포털 1, 게이트 노드 3, 키 노드 3, 대기 복제본 1, 복구 저장 1',
    '승인 인원: 계정 2명, IP 변경과 정책 넓히기 1명, 민감 접속 · 삭제 명령 · 루트 키 교체 2명',
    '역할 다섯 가지, 겸직 금지, 결재 권한 최소 3명, 결재는 관리 콘솔에서, 세션 기록은 감사자와 보안 관리자만',
    '접속 IP는 계정당 1개, 방화벽 확인 5초, 5회 틀리면 15분',
    '인증번호 10분, 로그인 5분, 활성화 24시간, 신청 만료 7일',
    '설치: 계정 dvc-kms, 위치 /opt/dvc-kms, 서명된 릴리스만',
    '점검 주기 기본 30분 (로그 점검은 5분 ~ 1시간에서 선택), 시각 오차 2분',
    '주기를 늘리는 변경과 포트 · 저장 위치 · 원격지 설정 변경은 결재자 1명, 기록 내보내기는 OTP 재인증',
    '원격지 전송 15분 · 3번 실패 시 알람, 포털 상태 15분 · 양식 30번, 세션 15분 · 최대 8시간',
    '업그레이드: 확인 60분마다, 적용 02 ~ 04시, 키 노드 결재자 2명, 서명 유효 90일',
    '키 노드 고장 판단 1초 · 알림 30초, 비밀번호 30일, 키 90일, 조각 5개 중 3개, 노드 인증서 24시간, 백업 30개, 복구 저장 30일']) + '</ul></div>'
c15 = '<div class="card" style="border-color:' + ZC['bad'][2] + '"><h3 style="color:' + ZC['bad'][0] + '">아직 정해야 하는 것</h3><ul class="b">' + ''.join(f'<li>{t}</li>' for t in [
    '외부 보안 검토 시점, rpm 패키지에 서명할 키',
    '릴리스 저장소의 위치, 서명 키 보유자, 토큰을 잃었을 때의 복구 절차',
    'SAN 장비 모델과 OneFS 버전 — ACL과 로그인 기록을 읽는 방법, 차단할 명령 목록',
    '메일 발신 주소, 회사 도메인, 보안 담당 연락처',
    '메일 서버가 오래 멈췄을 때의 로그인 방법 (복구 코드를 다 쓴 뒤)',
    '녹화와 로그의 보존 기간, 원격지 스토리지의 종류와 주소',
    '장비 로그를 실시간으로도 받을지 (syslog)',
    '회사 메일 서버가 로그인을 요구하는지 (둘 다 지원)',
    '역할별로 보이는 메뉴, 신청 IP를 받는 관리 대역의 범위',
    '리전 구성: 리전 수, 리전별 중계 노드, 녹화를 국외로 내보낼 수 있는지',
    '감사자가 1명뿐일 때, 퇴사와 부서 이동 때의 권한 회수 절차',
    '사내에 이미 쓰는 HSM이나 인사 시스템과의 연동 여부']) + '</ul></div>'
n15 = chain([
    ('키 노드', '키, 금고, 계정과 권한, 감사 로그, 봉인 해제'),
    ('포털 · 로그인', '계정 신청과 결재, OTP + 이메일 인증, 방화벽 허용'),
    ('SSH 세션', '대신 접속, 금고 주입, 녹화, 접근 정책'),
    ('결재 · 명령 통제', '민감 접속과 삭제 명령의 결재, 모니터링'),
    ('보안 점검 · 로그 점검', '장비 ACL과 로그인 기록 수집, 비교, 알람 메일'),
    ('웹 세션 · 복구 · 리전', '격리 브라우저, 실시간 복구 저장, 리전 확장'),
], 'gate')
pg('지금 상태', '정해진 것, 가정한 것, 정해야 하는 것',
   '이 문서의 내용이 모두 확정은 아닙니다. 요청으로 정해진 것과 설계하면서 임시로 넣은 값, 아직 답이 없는 것을 나눠 적습니다.',
   '<div class="cards" style="grid-template-columns:1fr 1fr 1fr;align-items:stretch;gap:12px">' + a15 + b15 + c15 + '</div><h2 style="margin-top:10px">제안하는 개발 순서</h2>' + n15 + '<p class="note">코드는 1 · 2단계와 6단계의 실시간 복구 저장, 키 노드 여러 대로 도는 부분까지 있습니다. 실제 장비로 시험하려면 3단계까지 필요합니다.</p>')

# ------------------------------------------------------------------ assemble
N = len(PAGES) + 1
html = f'<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>the DVC Gate KMS 전체 프로세스 안내</title><style>{CSS}</style></head><body>'
html += f'<div class="pg cover">{cover}</div>'
for i, (k, t, l, b) in enumerate(PAGES):
    html += f'<div class="pg"><div class="hd"><span>the DVC Gate KMS · 전체 프로세스 안내</span><span>{i+2} / {N}</span></div><div class="kick">{k}</div><h1>{t}</h1><p class="lead">{l}</p>{b}</div>'
html += '</body></html>'
open(os.path.join(D, 'doc.html'), 'w', encoding='utf-8').write(html)
print('pages', N)
