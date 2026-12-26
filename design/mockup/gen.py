import json, os, re
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'project')
os.makedirs(R, exist_ok=True)
CH = {'g':('#DCFCE7','#14532D'),'r':('#FEE2E2','#7F1D1D'),'i':('#E0E7FF','#312E81'),'a':('#FEF3C7','#78350F'),'n':('#F3F4F6','#374151')}
def chip(t,k='g'):
    b,c=CH[k]; return f'<span style="display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 13px; white-space: nowrap; background: {b}; color: {c}">{t}</span>'
def mono(t): return f'<span style="font-family: \'JetBrains Mono\', monospace; font-size: 13px">{t}</span>'
def btn(t,k='b'):
    c={'b':'#1D4ED8','r':'#B91C1C'}[k]
    return f'<button type="button" style="height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid {c}; background: #FFFFFF; color: {c}; font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap">{t}</button>'
def table(cols, rows, minw=900):
    h=''.join(f'<th scope="col" style="width: {w}%; text-align: {a}; padding: 14px 16px; font-size: 13px; font-weight: 500; color: #4B5563; background: #F9FAFB; border-bottom: 1px solid #DFE3EA">{l}</th>' for l,w,a in cols)
    b=''
    for r in rows:
        b+='<tr>'
        for i,c in enumerate(r):
            a=cols[i][2]
            if i==0: b+=f'<th scope="row" style="text-align: left; padding: 14px 16px; font-size: 14px; font-weight: 500; border-bottom: 1px solid #EEF0F4">{c}</th>'
            else:
                pad='; padding-top: 8px; padding-bottom: 8px' if '<button' in c else ''
                b+=f'<td style="padding: 14px 16px; font-size: 14px; line-height: 1.5; border-bottom: 1px solid #EEF0F4; text-align: {a}{pad}">{c}</td>'
        b+='</tr>\n'
    return f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; overflow-x: auto"><table class="t" style="min-width: {minw}px"><thead><tr>{h}</tr></thead><tbody>\n{b}</tbody></table></div>'
def stats(items):
    s=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px"><div style="font-size: 13px; color: #4B5563">{a}</div><div style="font-size: 28px; font-weight: 700; margin-top: 4px">{b}</div><div style="font-size: 13px; color: #4B5563; margin-top: 4px">{c}</div></div>' for a,b,c in items)
    return f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px">{s}</div>'
def sec(title, body, note=''):
    n=f'<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">{note}</p>' if note else ''
    return f'<section style="display: flex; flex-direction: column; gap: 12px"><h2 style="margin: 0; font-size: 18px; font-weight: 700">{title}</h2>{body}{n}</section>'
GROUPS=[('접속 통제',[('Monitor','모니터링'),('AccessApprovals','접속 승인'),('Sessions','세션 기록'),('Policy','접근 정책'),('Vault','금고'),('AclCheck','보안 점검'),('LogCheck','로그 점검'),('Admins','사용자 · 역할'),('Requests','계정 · 권한 결재'),('Network','방화벽')]),
 ('키 관리',[('Main','개요'),('Keys','키'),('Unseal','봉인 · 백업'),('Clients','호출자 · 정책'),('Certs','인증서 · CA'),('Approvals','키 작업 승인')]),
 ('시스템',[('Health','상태 · 알림'),('Recovery','복구'),('Audit','키 감사 로그'),('Settings','설정'),('Upgrade','업그레이드'),('Signing','릴리스 서명')])]
def page(name,title,h1,lead,body,h,script='renderVals() { return {}; }'):
    h+=56
    here=name.removesuffix('Built')  # a board of what was built has the menu of the board it follows
    gi=next((i for i,(g,it) in enumerate(GROUPS) if any(f==here for f,_ in it)),0)
    tabs=''
    for i,(g,it) in enumerate(GROUPS):
        st='background: #1D4ED8; color: #FFFFFF' if i==gi else 'background: #F3F4F6; color: #374151'
        tabs+=f'<a href="{it[0][0]}.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 16px; border-radius: 8px; font-size: 14px; font-weight: 500; {st}">{g}</a>'
    zone=chip('관리 콘솔 · 9444','n')
    links=''
    for f,l in GROUPS[gi][1]:
        cur = f==here
        st='color: #161A22; font-weight: 700; border-bottom: 2px solid #1D4ED8' if cur else 'color: #4B5563; font-weight: 500; border-bottom: 2px solid transparent'
        links+=f'<a href="{f}.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 4px; font-size: 14px; {st}">{l}</a>'
    html=f'''<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>{title}</title>
<script src="./support.js"></script>
</head>
<body>
<x-dc>
<helmet>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Noto+Sans+KR:wght@400;500;700&family=JetBrains+Mono:wght@400;500&display=swap">
<style>
body{{margin:0;font-family:'Noto Sans KR',system-ui,sans-serif;color:#161A22;background:#F4F5F7}}
a{{color:#1D4ED8;text-decoration:none}}a:hover{{color:#1E3A8A}}
.t{{border-collapse:separate;border-spacing:0;overflow:clip;width:100%}}
.t tbody tr:last-child td,.t tbody tr:last-child th{{border-bottom:0}}
</style>
</helmet>
<div>
<header style="background: #FFFFFF; border-bottom: 1px solid #DFE3EA">
<div style="max-width: 1280px; margin: 0 auto; padding: 8px 32px; box-sizing: border-box; display: flex; flex-wrap: wrap; align-items: center; gap: 8px 32px">
<div style="display: flex; align-items: center; gap: 10px; font-size: 16px; font-weight: 700"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1D4ED8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"></circle><path d="M11 12l9-9"></path><path d="M16 7l3 3"></path></svg>the DVC Gate KMS</div>
<nav aria-label="관리 콘솔 영역" style="display: flex; flex-wrap: wrap; gap: 8px">{tabs}</nav>
<span style="margin-left: auto; display: inline-flex; align-items: center; gap: 16px">{zone}<a href="Targets.dc.html" style="display: inline-flex; align-items: center; height: 44px; font-size: 14px; font-weight: 500">장비 접속 화면</a><span style="font-family: 'JetBrains Mono', monospace; font-size: 13px; color: #374151">park.sec</span><a href="Login.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid #9CA3AF; background: #FFFFFF; color: #374151; font-size: 14px; font-weight: 500; white-space: nowrap; box-sizing: border-box">로그아웃</a></span>
</div>
<div style="border-top: 1px solid #EEF0F4"><div style="max-width: 1280px; margin: 0 auto; padding: 0 32px; box-sizing: border-box"><nav aria-label="메뉴" style="display: flex; flex-wrap: wrap; gap: 0 24px">{links}</nav></div></div>
</header>
<main style="max-width: 1280px; margin: 0 auto; padding: 32px; box-sizing: border-box; display: flex; flex-direction: column; gap: 24px">
<div>
<h1 style="margin: 0; font-size: 28px; font-weight: 700">{h1}</h1>
<p style="margin: 8px 0 0; font-size: 15px; line-height: 1.6; color: #4B5563">{lead}</p>
</div>
{body}
</main>
</div>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":1280,"height":{h}}}}}'>
class Component extends DCLogic {{
{script}
}}
</script>
</body>
</html>
'''
    open(os.path.join(R,name+'.dc.html'),'w').write(html)
    return (name,title,h)
def cards(items, minw=240):
    c=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 6px"><div style="font-size: 13px; color: #4B5563">{a}</div><div style="font-size: 18px; font-weight: 700">{b}</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">{c}</div></div>' for a,b,c in items)
    return f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax({minw}px, 1fr)); gap: 16px">{c}</div>'
L='left'; Rr='right'
P=[]
# ---- Main
body=stats([('봉인 상태','2 / 3 해제','kms-kr-03 봉인 해제 대기 중'),('사용 중인 키','6','비활성 1 · 삭제 예정 1 은 제외'),('오늘 요청','142','감싸기 31 · 풀기 108 · 서명 3'),('거부된 요청','4','속도 제한 · 증명 재사용 · 리전 불일치 · 증명 없음')])
body+=sec('클러스터 노드',table([('노드',16,L),('리전',16,L),('역할',16,L),('봉인',14,L),('복제 지연',14,L),('노드 인증서 만료',24,L)],[
 [mono('kms-kr-01'),'한국 (주 리전)','리더',chip('해제됨'),'기준 노드','18시간 뒤 자동 갱신'],
 [mono('kms-kr-02'),'한국 (주 리전)','팔로워',chip('해제됨'),'0 ms','18시간 뒤 자동 갱신'],
 [mono('kms-kr-03'),'한국 (주 리전)','팔로워',chip('봉인됨 · 조각 2/3','i'),'봉인 중','21시간 뒤 자동 갱신'],
 [mono('kms-us-01'),'미주 (대기)','대기 복제본',chip('봉인됨 · 대기','i'),'1.2 초','20시간 뒤 자동 갱신'],
]),'주 리전 3노드는 동기 복제로 같은 키를 씁니다. 한 노드가 봉인돼 있어도 나머지 2노드로 요청을 처리합니다. 대기 복제본은 절체할 때만 봉인을 해제합니다.')
body+=sec('최근 경보',table([('시각',14,L),('종류',16,L),('호출자',16,L),('내용',38,L),('결과',16,L)],[
 [mono('12-24 09:41'),'속도 제한 초과',mono('gate-kr-02'),'1분 동안 풀기 40건 시도 (상한 20건)',chip('차단 · 알림 전송','r')],
 [mono('12-24 09:41'),'증명 재사용',mono('gate-kr-02'),'이미 쓴 세션 승인 증명으로 다시 풀기 요청',chip('거부','r')],
 [mono('12-24 09:10'),'노드 봉인',mono('kms-kr-03'),'노드 재시작으로 봉인됨 · 조각 2/3 제출',chip('해제 대기','i')],
 [mono('12-24 08:17'),'리전 불일치',mono('gate-kr-01'),'유럽 장비의 값을 한국 세션 증명으로 요청',chip('거부','r')],
 [mono('12-24 03:02'),'승인 증명 없음',mono('gate-kr-03'),'세션 승인 증명 없이 풀기 요청',chip('거부','r')],
 [mono('12-23 22:30'),'인증서 폐기',mono('relay-eu-02'),'탈취 의심으로 운영자가 즉시 폐기',chip('폐기됨','a')],
]),'화면의 숫자, 노드 이름, 상한 값은 모두 예시입니다.')
P.append(page('Main','키 관리 개요','키 관리 개요','장비 비밀번호 금고를 감싸는 키를 키 노드에 보관하고, 풀기 요청을 통제하고 기록합니다. 키는 키 노드 밖으로 나가지 않습니다.',body,1240))
# ---- Keys
body=stats([('루트 키','1','키 조각 5개 중 3개로 봉인 해제'),('용도별 키','9','사용 중 7 · 비활성 1 · 삭제 예정 1'),('감싼 데이터 키','1,284','항목마다 데이터 키 1개'),('다음 정기 회전','01-15','vault-cred-eu')])
body+=sec('용도별 키',table([('키 이름',14,L),('용도',19,L),('리전 범위',8,L),('현재 버전',8,L),('마지막 회전',11,L),('다음 회전',11,L),('상태',9,L),('동작',20,Rr)],[
 [mono('vault-cred-kr'),'장비 계정 비밀번호 · SSH 키','한국',mono('v4'),'2026-12-01','2027-03-01',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('vault-cred-us'),'장비 계정 비밀번호 · SSH 키','미주',mono('v4'),'2026-12-01','2027-03-01',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('vault-cred-eu'),'장비 계정 비밀번호 · SSH 키','유럽',mono('v3'),'2026-10-15','2027-01-15',chip('회전 임박','a'),btn('회전')+' '+btn('비활성화','r')],
 [mono('otp-seed'),'사용자 인증 정보 (OTP 시드 · 비밀번호 해시)','전체',mono('v2'),'2026-11-10','2027-02-10',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('mail-cred'),'메일 서버 로그인 비밀번호 (키 노드만 사용)','전체',mono('v1'),'2026-12-01','2027-03-01',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('audit-sign'),'감사 로그 · 녹화 해시 서명','전체',mono('v2'),'2026-11-10','2027-02-10',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('node-ca'),'노드 단기 인증서 발급 (중간 CA)','전체',mono('v1'),'2026-09-01','2027-09-01',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('vault-cred-lab'),'시험 장비 계정','한국',mono('v1'),'2026-08-01','중지됨',chip('비활성','n'),btn('재활성화')+' '+btn('삭제 예약','r')],
],1180),'비활성화하면 그 키로는 감싸기와 풀기가 즉시 멈추고, 재활성화하면 그대로 다시 쓸 수 있습니다. 회전, 재활성화, 삭제 예약은 결재 권한이 있는 다른 사람의 승인 뒤에 실행됩니다. 비활성화는 막는 방향의 긴급 조치라 승인 없이 바로 실행됩니다. 회전 주기 90일은 가정한 값입니다.')
body+=sec('삭제 예정 키',table([('키 이름',16,L),('요청자',14,L),('승인자',14,L),('삭제 예정일',16,L),('남은 기간',14,L),('상태',12,L),('동작',14,Rr)],[
 [mono('vault-cred-test'),mono('park.sec'),mono('jung.ciso'),'2027-01-23','30일',chip('삭제 예정','a'),btn('삭제 취소')],
]),'삭제는 30일 유예 뒤에 실행되고, 그 전에는 언제든 취소할 수 있습니다. 유예 중인 키는 쓸 수 없습니다. 이 키로 감싼 데이터 키가 하나라도 남아 있으면 삭제를 예약할 수 없습니다. 30일은 가정한 값입니다.')
body+=sec('키 버전 · vault-cred-kr',table([('버전',12,L),('생성일',18,L),('상태',20,L),('이 버전으로 감싼 데이터 키',26,L),('동작',24,Rr)],[
 [mono('v4'),'2026-12-01',chip('현재 사용'),'412',btn('회전')],
 [mono('v3'),'2026-09-01',chip('복호화 전용','i'),'96 · 다시 감싸는 중',btn('다시 감싸기')],
 [mono('v2'),'2026-06-01',chip('폐기 예정','a'),'0',btn('폐기','r')],
 [mono('v1'),'2026-03-01',chip('폐기됨','n'),'0','<br>'],
]),'회전하면 새 데이터 키는 새 버전으로 감쌉니다. 이전 버전은 남은 데이터 키를 모두 다시 감쌀 때까지 복호화 전용으로 남으므로, 금고 데이터 자체는 다시 암호화하지 않습니다.')
P.append(page('Keys','키 관리','키 관리','루트 키가 용도별 키를 감싸고, 용도별 키가 항목별 데이터 키를 감쌉니다. 게이트 노드는 감싸기와 풀기를 요청만 합니다.',body,1598))
# ---- Unseal
card=f'''<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 24px; display: flex; flex-direction: column; gap: 16px">
<div style="display: flex; flex-wrap: wrap; align-items: center; gap: 12px"><div style="font-size: 16px; font-weight: 700">{mono('kms-kr-03')} 재시작됨</div><sc-if value="{{{{ sealed }}}}" hint-placeholder-val="{{{{ true }}}}">{chip('봉인됨','i')}</sc-if><sc-if value="{{{{ opened }}}}" hint-placeholder-val="{{{{ false }}}}">{chip('해제됨')}</sc-if></div>
<div style="font-size: 14px; color: #4B5563">제출된 키 조각 <span style="font-size: 20px; font-weight: 700; color: #161A22">{{{{ count }}}}</span> / 3</div>
<div role="img" aria-label="봉인 해제 진행" style="height: 10px; border-radius: 999px; background: #E5E7EB; overflow: hidden"><div style="height: 10px; border-radius: 999px; background: #1D4ED8; width: {{{{ barWidth }}}}"></div></div>
<sc-if value="{{{{ sealed }}}}" hint-placeholder-val="{{{{ true }}}}">
<div style="display: flex; flex-wrap: wrap; align-items: flex-end; gap: 16px">
<div style="display: flex; flex-direction: column; gap: 6px; flex: 2 1 280px"><label for="share" style="font-size: 13px; font-weight: 500">내 키 조각</label><input id="share" type="password" autocomplete="off" placeholder="조각을 붙여 넣으세요" style="height: 44px; padding: 0 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%"></div>
<div style="display: flex; flex-direction: column; gap: 6px; flex: 1 1 140px"><label for="otp" style="font-size: 13px; font-weight: 500">OTP 6자리</label><input id="otp" type="text" inputmode="numeric" placeholder="000000" style="height: 44px; padding: 0 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%"></div>
<button type="button" onClick="{{{{ submit }}}}" style="height: 44px; padding: 0 20px; border-radius: 8px; border: 1px solid #1D4ED8; background: #1D4ED8; color: #FFFFFF; font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap">조각 제출</button>
</div>
</sc-if>
<sc-if value="{{{{ opened }}}}" hint-placeholder-val="{{{{ false }}}}">
<div style="padding: 14px 16px; border-radius: 8px; background: #DCFCE7; color: #14532D; font-size: 14px; line-height: 1.6">조각 3개가 모여 봉인이 해제됐습니다. 이 노드는 클러스터에 다시 합류했고, 제출된 조각은 메모리에서 지웠습니다.</div>
</sc-if>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">조각은 화면, 로그, 감사 기록 어디에도 남지 않습니다. 감사 로그에는 누가 언제 제출했는지만 기록됩니다.</p>
</div>'''
mine=f'<sc-if value="{{{{ sealed }}}}" hint-placeholder-val="{{{{ true }}}}">{chip("대기","n")}</sc-if><sc-if value="{{{{ opened }}}}" hint-placeholder-val="{{{{ false }}}}">{chip("제출함")}</sc-if>'
body=card
body+=sec('키 조각 보유자',table([('보유자',20,L),('역할',28,L),('상태',20,L),('제출 시각',32,L)],[
 [mono('jung.ciso'),'감사자',chip('제출함'),mono('12-24 09:12')],
 [mono('park.sec'),'보안 관리자 · 키 관리자',chip('제출함'),mono('12-24 09:14')],
 [mono('kim.storage')+' (나)','장비 사용자 · 운영자',mine,'{{ myTime }}'],
 [mono('lee.san'),'운영자 · 부서 이동',chip('제출 불가 · 계정 잠김','a'),'재분배 대기'],
 ['오프라인 봉인 금고','비상용 조각 · 봉투 보관',chip('보관 중','i'),'개봉 시 즉시 알림'],
]),'한 사람이 조각을 2개 이상 갖지 않습니다. 계정이 잠긴 보유자는 조각을 낼 수 없으므로, 보유자가 바뀌면 바로 재분배해 3개를 모을 여유를 지킵니다. 조각 5개와 필요한 3개는 가정한 값입니다.')
bk=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 6px"><div style="font-size: 13px; color: #4B5563">{a}</div><div style="font-size: 18px; font-weight: 700">{b}</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">{c}</div></div>' for a,b,c in [
 ('마지막 암호화 스냅샷','12-24 02:00','매일 1회 · 루트 키로 감싼 상태로만 저장'),
 ('보관 위치','오프라인 · 불변 저장소','삭제 잠금 적용 · 복구 저장 서버와 다른 곳에 보관'),
 ('마지막 복구 훈련','[복구 훈련 일자]','스냅샷과 조각 3개로 새 노드에서 복구 확인')])
body+=sec('백업 · 복구',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px">{bk}</div>','키를 잃으면 금고의 모든 장비 계정을 복구할 수 없습니다. 스냅샷과 키 조각은 서로 다른 곳에 보관합니다.')
body+=sec('루트 키 교체 · 키 조각 재분배',cards([
 ('마지막 루트 키 교체','[교체 일자]','교체하면 용도별 키만 새 루트 키로 다시 감쌉니다'),
 ('조각 재분배 필요','1건','lee.san 부서 이동 · 요청됨, 승인 대기 중'),
 ('실행 조건','결재자 2명 승인 + 현재 조각 3개','새 조각은 보유자 본인 화면에 한 번만 표시')])
 +'<div style="display: flex; flex-wrap: wrap; gap: 12px">'+btn('조각 재분배 요청')+btn('루트 키 교체 요청')+'</div>'
 +table([('일자',16,L),('작업',20,L),('사유',34,L),('승인자',30,L)],[
 ['2026-09-01','조각 재분배','보유자 1명 퇴사',mono('jung.ciso')+' · '+mono('park.sec')],
 ['2026-03-01','루트 키 최초 생성','설치',mono('jung.ciso')+' · '+mono('park.sec')],
]),'재분배하면 이전 조각은 모두 쓸 수 없게 됩니다. 보유자가 바뀌면 바로 재분배합니다.')
script='''state = { done: false };
renderVals() {
const d = this.state.done;
return { sealed: !d, opened: d, count: d ? 3 : 2, barWidth: d ? '100%' : '66%', myTime: d ? '방금' : '아직 없음', submit: () => this.setState({ done: true }) };
}'''
P.append(page('Unseal','봉인 해제와 백업','봉인 해제 · 백업','노드가 재시작되면 루트 키가 메모리에서 사라져 봉인됩니다. 키 조각 5개 중 3개가 제출돼야 다시 열립니다.',body,1580,script))
# ---- Clients
body=stats([('등록된 호출자','7','게이트 노드 3 · 포털 1 · 기타 3'),('유효한 인증서','6','수명 24시간 · 자동 갱신'),('폐기된 인증서','1','relay-eu-02 · 탈취 의심'),('풀기를 요청할 수 있는 호출자','3','게이트 노드만')])
body+=sec('호출자',table([('호출자',13,L),('종류',13,L),('리전',8,L),('쓸 수 있는 키',15,L),('허용 작업',19,L),('인증서 만료',12,L),('상태',10,L),('동작',10,Rr)],[
 [mono('gate-kr-01'),'게이트 노드','한국',mono('vault-cred-*'),'감싸기 · 풀기 · 계정 확인','18시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('gate-kr-02'),'게이트 노드','한국',mono('vault-cred-*'),'감싸기 · 풀기 · 계정 확인','18시간 뒤',chip('일시 차단','r'),btn('폐기','r')],
 [mono('gate-kr-03'),'게이트 노드','한국',mono('vault-cred-*'),'감싸기 · 풀기 · 계정 확인','21시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('portal-kr-01'),'포털','한국','없음','계정 신청 · 계정 확인','19시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('audit-writer'),'감사 기록기','한국',mono('audit-sign'),'서명','20시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('relay-us-01'),'리전 중계 노드','미주',mono('node-ca'),'인증서 갱신','9시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('relay-eu-02'),'리전 중계 노드','유럽',mono('node-ca'),'인증서 갱신','만료 전 폐기',chip('폐기됨','a'),btn('재발급')],
],1080),'비밀번호, OTP, 인증번호는 키 노드가 직접 확인합니다. 포털과 게이트 노드는 사용자가 입력한 값을 넘기고 맞는지 여부만 돌려받으며, 비밀번호 해시와 OTP 시드는 키 노드 밖으로 나가지 않습니다. 리전 중계 노드는 풀기를 요청할 수 없고 자기 인증서 갱신만 합니다. 장비 값은 게이트 노드가 세션마다 하나씩 내려줍니다. 리전 중계 노드는 여러 리전을 쓸 때의 예시이며, 둘지는 아직 정하지 않았습니다.')
pol=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">{a}</div><div style="font-size: 14px; line-height: 1.6; color: #374151">{b}</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">{c}</div></div>' for a,b,c in [
 ('승인 묶기','풀기 요청에는 승인된 세션의 서명된 증명이 있어야 합니다.','게이트 노드가 장악돼도 승인 없이 금고 전체를 훑을 수 없습니다.'),
 ('속도 제한','호출자 한 곳당 1분에 풀기 20건까지 허용합니다.','넘으면 그 호출자를 일시 차단하고 키 관리자와 보안 관리자에게 알립니다. 20건은 가정한 값입니다.'),
 ('리전 · 장비 범위','암호문에 리전과 장비 ID를 함께 묶어 암호화합니다.','다른 장비나 다른 리전의 암호문으로 바꿔 요청하면 복호화가 실패합니다.'),
 ('증명의 유효 시간 · 일회성','승인 증명은 발급 뒤 60초 안에 한 번만 쓸 수 있습니다.','쓴 증명의 번호를 3노드가 공유해 다른 노드에서도 다시 쓸 수 없습니다. 60초는 가정한 값입니다.')])
body+=sec('풀기 요청이 통과해야 하는 조건',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px">{pol}</div>')
P.append(page('Clients','호출자와 정책','호출자 · 정책','키 노드에 요청할 수 있는 호출자와 각 호출자가 쓸 수 있는 키를 정합니다. 모든 호출자는 단기 인증서로 서로 인증합니다.',body,1170))
# ---- Audit
body=stats([('오늘 요청','142','감싸기 31 · 풀기 108 · 서명 3'),('허용','138','풀기는 모두 세션 승인과 연결됨'),('거부','4','경보 4건 발생'),('해시 체인 검증','정상','마지막 검증 12-24 09:45')])
ok=chip('허용'); no=lambda t: chip(t,'r')
body+=sec('요청 기록',table([('번호',8,L),('시각',12,L),('호출자',11,L),('작업',8,L),('키',14,L),('리전 · 장비',19,L),('세션 승인',12,L),('결과',16,L)],[
 [mono('#48213'),mono('09:44:02'),mono('gate-kr-01'),'풀기',mono('vault-cred-kr v4'),'한국 · isilon-prod-01',mono('S-20931'),ok],
 [mono('#48212'),mono('09:41:37'),mono('gate-kr-02'),'풀기',mono('vault-cred-kr v4'),'한국 · san-array-01','<br>',no('거부 · 속도 제한')],
 [mono('#48211'),mono('09:41:02'),mono('gate-kr-02'),'풀기',mono('vault-cred-kr v4'),'한국 · san-array-01',mono('S-20928'),no('거부 · 증명 재사용')],
 [mono('#48196'),mono('09:40:55'),mono('gate-kr-01'),'감싸기',mono('vault-cred-kr v4'),'한국 · san-sw-core-a',mono('S-20930'),ok],
 [mono('#48170'),mono('09:12:10'),mono('audit-writer'),'서명',mono('audit-sign v2'),'전체 · 감사 로그 묶음',' 해당 없음',ok],
 [mono('#48102'),mono('08:17:21'),mono('gate-kr-01'),'풀기',mono('vault-cred-eu v3'),'유럽 · isilon-fra-02',mono('S-20911'),no('거부 · 리전 불일치')],
 [mono('#48044'),mono('03:02:48'),mono('gate-kr-03'),'풀기',mono('vault-cred-kr v4'),'한국 · isilon-dr-01','<br>',no('거부 · 증명 없음')],
 [mono('#48043'),mono('02:00:11'),mono('gate-kr-01'),'감싸기',mono('vault-cred-kr v4'),'한국 · isilon-dr-01',mono('정기 변경'),ok],
],1100),'기록에는 키 값이나 평문이 들어가지 않습니다. 각 기록은 앞 기록의 해시를 포함해, 중간을 지우거나 고치면 검증에서 드러납니다.')
sm0=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 6px"><div style="font-size: 13px; color: #4B5563">{a}</div><div style="font-size: 18px; font-weight: 700">{b}</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">{c}</div></div>' for a,b,c in [
 ('외부 SIEM 전송','전송 중 · 밀린 기록 0건','기록과 동시에 전송 · 끊기면 쌓아 두었다가 재전송'),
 ('대량 복호화 탐지','켜짐','호출자별 평소 건수와 비교해 급증하면 알림'),
 ('기록 보존','[보존 기간]','삭제 잠금 저장소 · 어떤 역할도 지울 수 없음')])
body+=sec('전송 · 탐지',cards([
 ('외부 SIEM 전송','전송 중 · 밀린 기록 0건','기록과 동시에 전송 · 끊기면 쌓아 두었다가 재전송'),
 ('기록 실패 시 동작','요청 거부','감사 기록을 쓰지 못하면 풀기 요청을 처리하지 않습니다'),
 ('대량 복호화 탐지','켜짐','호출자별 평소 건수와 비교해 급증하면 알림'),
 ('기록 보존','[보존 기간]','삭제 잠금 저장소 · 어떤 역할도 지울 수 없음')],220))
body+=sec('설정 변경 이력',table([('시각',13,L),('변경한 사람',12,L),('대상',17,L),('변경 내용',34,L),('승인자',12,L),('승인 번호',12,L)],[
 [mono('12-24 09:50'),mono('park.sec'),'호출자 gate-kr-02','일시 차단 → 차단 유지 (조사 중)','승인 불필요','긴급 조치'],
 [mono('12-24 08:30'),mono('park.sec'),'키 vault-cred-test','사용 중 → 삭제 예정 (01-23)',mono('jung.ciso'),mono('A-0411')],
 [mono('12-23 22:30'),mono('kim.storage'),'인증서 relay-eu-02','유효 → 폐기','승인 불필요','긴급 조치'],
 [mono('12-22 14:05'),mono('park.sec'),'정책 · 속도 제한','분당 10건 → 20건',mono('jung.ciso'),mono('A-0401')],
 [mono('12-20 10:12'),mono('choi.new')+' (신청)','계정 choi.new','계정 신청 승인 · 운영자 역할',mono('jung.ciso')+' · '+mono('park.sec'),mono('R-0027')],
]),'정책, 키 상태, 호출자, 계정과 역할, 알림 규칙을 바꾼 기록입니다. 막는 방향의 긴급 조치는 승인 없이 실행되지만 기록은 남습니다. 요청 기록과 같은 해시 체인에 들어가 지우거나 고칠 수 없습니다.')
P.append(page('Audit','키 감사 로그','키 감사 로그','감싸기, 풀기, 서명, 봉인 해제, 키 회전 등 키 노드가 받은 모든 요청을 기록하고 외부 SIEM으로 보냅니다. 장비 접속 기록은 접속 통제의 <a href="Sessions.dc.html">세션 기록</a> 화면에 있습니다.',body,1580))

# ---- Certs
body=stats([('루트 CA','오프라인','봉인 금고 보관 · 평소 연결 안 함'),('중간 CA','1','노드 인증서 발급용 · 키 노드 안에 보관'),('유효한 노드 인증서','9','수명 24시간 · 자동 갱신'),('폐기 목록 마지막 배포','09:45','5분마다 · 폐기 시 즉시')])
body+=sec('CA 계층',table([('이름',18,L),('종류',14,L),('보관 위치',26,L),('유효 기간',16,L),('서명하는 대상',14,L),('상태',12,L)],[
 [mono('dvc-root-ca'),'루트 CA','오프라인 · 봉인 금고','2036-09-01 까지','중간 CA',chip('오프라인','i')],
 [mono('dvc-node-ca'),'중간 CA','키 노드 내부 · node-ca 키','2027-09-01 까지','노드 인증서',chip('정상')],
]),'루트 CA는 중간 CA를 새로 만들 때만 꺼냅니다. 키 노드가 장악돼도 루트 CA로 중간 CA를 폐기하고 다시 만들 수 있습니다.')
body+=sec('폐기된 인증서',table([('일련번호',14,L),('대상 노드',14,L),('폐기 시각',14,L),('사유',22,L),('폐기한 사람',14,L),('배포',10,L),('동작',12,Rr)],[
 [mono('5F:2A:91'),mono('relay-eu-02'),mono('12-23 22:30'),'탈취 의심',mono('kim.storage'),chip('9 / 9 노드'),chip('재발급 승인 대기','n')],
 [mono('5E:77:0C'),mono('gate-kr-02'),mono('12-18 11:02'),'노드 교체',mono('kim.storage'),chip('9 / 9 노드'),'<br>'],
]),'폐기는 승인 없이 즉시 실행되고, 재발급에는 요청자 외 결재자 1명의 승인이 필요합니다.')
body+=sec('폐기 목록 배포',cards([
 ('배포 주기','5분 + 폐기 시 즉시','모든 키 노드, 게이트 노드, 리전 중계 노드로 보냄'),
 ('목록을 못 받은 노드','0','15분 넘게 최신 목록이 없으면 그 노드는 새 연결을 받지 않음'),
 ('인증서 수명','24시간','목록이 닿지 않아도 하루 안에 저절로 만료')]),'5분, 15분, 24시간은 가정한 값입니다.')
P.append(page('Certs','인증서와 CA','인증서 · CA','노드 사이의 상호 인증에 쓰는 인증서를 발급하고 폐기합니다. 폐기한 인증서는 폐기 목록으로 모든 노드에 알립니다.',body,1110))
# ---- Approvals
act='<sc-if value="{{ pending }}" hint-placeholder-val="{{ true }}"><span style="display: inline-flex; gap: 8px"><button type="button" onClick="{{ approve }}" style="height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid #1D4ED8; background: #1D4ED8; color: #FFFFFF; font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap">승인</button>'+btn('거부','r')+'</span></sc-if><sc-if value="{{ approved }}" hint-placeholder-val="{{ false }}">'+chip('승인됨 · 실행 중')+'</sc-if>'
two=lambda: '<span style="display: inline-flex; gap: 8px">'+btn('승인')+btn('거부','r')+'</span>'
body=stats([('승인 대기','{{ waiting }}','24시간 안에 처리하지 않으면 만료'),('최근 7일 승인','3','모두 OTP 재인증 거침'),('최근 7일 거부','1','키 재활성화 요청'),('내가 올린 요청','1','본인은 승인할 수 없음')])
body+=sec('승인 대기',table([('요청',14,L),('대상',16,L),('요청자',11,L),('사유',23,L),('요청 시각',11,L),('만료',9,L),('동작',16,Rr)],[
 ['키 회전',mono('vault-cred-eu'),mono('park.sec'),'정기 회전 (01-15 예정)',mono('12-24 09:30'),'23시간',act],
 ['조각 재분배','루트 키 조각 5개',mono('park.sec'),'lee.san 부서 이동 · 결재자 2명 필요',mono('12-24 09:05'),'23시간',two()],
 ['키 삭제 예약',mono('vault-cred-lab'),mono('park.sec'),'시험 장비 철거',mono('12-24 08:40'),'22시간',two()],
 ['인증서 재발급',mono('relay-eu-02'),mono('kim.storage'),'폐기 뒤 노드 재설치 완료','<span style="white-space: nowrap">'+mono('12-23 23:10')+'</span>','13시간',chip('내 요청','n')],
],1080),'요청자 본인은 자기 요청을 승인할 수 없습니다. 승인할 때 OTP를 다시 확인합니다. 루트 키 교체와 조각 재분배는 결재자 2명, 그 밖의 키 작업은 요청자 외 1명의 승인이 필요합니다. 인증서 폐기와 키 비활성화처럼 막는 방향의 긴급 조치는 승인 없이 바로 실행됩니다. 장비 접속과 명령은 <a href="AccessApprovals.dc.html">접속 승인</a>, 계정과 권한은 <a href="Requests.dc.html">계정 · 권한 결재</a> 화면에서 따로 처리합니다.')
body+=sec('최근 처리',table([('요청',16,L),('대상',22,L),('요청자',14,L),('처리한 사람',14,L),('결과',14,L),('처리 시각',20,L)],[
 ['키 삭제 예약',mono('vault-cred-test'),mono('park.sec'),mono('jung.ciso'),chip('승인'),mono('12-24 08:30')],
 ['키 재활성화',mono('vault-cred-lab'),mono('park.sec'),mono('jung.ciso'),chip('거부','r'),mono('12-24 08:02')],
 ['정책 변경','속도 제한 10건 → 20건',mono('park.sec'),mono('jung.ciso'),chip('승인'),mono('12-22 14:05')],
 ['인증서 재발급',mono('gate-kr-02'),mono('kim.storage'),mono('park.sec'),chip('승인'),mono('12-18 11:20')],
]))
script2="""state = { ok: false };
renderVals() {
const d = this.state.ok;
return { pending: !d, approved: d, waiting: d ? '3' : '4', approve: () => this.setState({ ok: true }) };
}"""
P.append(page('Approvals','키 작업 승인','키 작업 승인','키 회전, 삭제 예약, 조각 재분배, 정책 완화처럼 되돌리기 어렵거나 통제를 푸는 작업은 결재 권한이 있는 다른 사람의 승인이 있어야 실행됩니다.',body,1110,script2))
# ---- Admins
rc=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">{a}</div><div style="font-size: 14px; line-height: 1.6; color: #374151">{b}</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">{c}</div></div>' for a,b,c in [
 ('장비 사용자','허가된 장비에 SSH와 웹으로 접속하고, 승인이 필요한 접속과 명령을 요청합니다.','정책, 금고, 키는 볼 수 없습니다.'),
 ('보안 관리자','접근 정책, 명령어 통제, 금고, 장비 ACL 기준, 사용자 계정을 관리합니다.','키와 감사 설정은 바꿀 수 없습니다.'),
 ('키 관리자','키 생성, 회전, 비활성화, 삭제 예약, 호출자 정책 변경을 요청합니다.','감사 로그의 보존 설정과 전송 설정은 바꿀 수 없습니다.'),
 ('감사자','세션 녹화, 요청 기록, 설정 변경 이력을 보고 해시 체인을 검증합니다.','정책, 금고, 키는 바꿀 수 없습니다.'),
 ('운영자','노드 상태, 백업, 봉인 해제, 인증서 폐기와 재발급 요청을 맡습니다.','키와 정책은 바꿀 수 없습니다.'),
 ('결재 권한','역할과 따로 주는 권한입니다. 계정 신청, 접속 IP 변경, 장비 접속과 명령, 키 작업 요청을 승인합니다.','요청은 결재 권한 보유자 전원에게 가고, 자기 요청은 승인할 수 없습니다. 결재는 관리 콘솔에서 합니다.')])
body=f'<section style="display: flex; flex-direction: column; gap: 12px"><h2 style="margin: 0; font-size: 18px; font-weight: 700">역할과 결재 권한</h2><div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px">{rc}</div><p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">한 계정이 역할을 여러 개 가질 수 있지만 감사자는 다른 역할과 겸할 수 없고, 키 관리자와 운영자도 겸할 수 없습니다. 역할을 더하거나 바꾸는 일, 결재 권한을 주거나 빼는 일은 결재자 2명의 승인이 필요합니다. 결재자 본인이 요청할 때도 다른 2명이 남도록 결재 권한 보유자는 3명 이상이어야 하고, 부재를 생각하면 4명 이상을 권장합니다. 이 규칙과 인원은 가정한 값입니다.</p></section>'
body+=sec('사용자',table([('계정',11,L),('역할',16,L),('결재 권한',8,L),('인증 수단',15,L),('복구 코드',8,L),('마지막 로그인',11,L),('키 조각',8,L),('상태',9,L),('동작',14,Rr)],[
 [mono('jung.ciso'),'감사자',chip('있음'),'보안키 · OTP 앱','6개',mono('12-24 09:10'),'보유',chip('정상'),btn('역할 변경')],
 [mono('park.sec'),'보안 관리자 · 키 관리자',chip('있음'),'보안키 2개 · OTP 앱','6개',mono('12-24 09:13'),'보유',chip('정상'),btn('역할 변경')],
 [mono('kim.storage'),'장비 사용자 · 운영자',chip('있음'),'OTP 앱 · 보안키 1개','6개',mono('12-24 09:02'),'보유',chip('정상'),btn('역할 변경')],
 [mono('oh.san'),'장비 사용자','없음','OTP 앱','2개',mono('12-24 09:10'),'없음',chip('정상'),btn('MFA 초기화')],
 [mono('lee.san'),'운영자','없음','OTP 앱','6개',mono('12-19 17:20'),'회수 예정',chip('잠김 · 부서 이동','a'),btn('잠금 해제')],
 [mono('choi.new'),'운영자','없음','미등록','미발급','없음','없음',chip('활성화 대기','n'),btn('활성화 코드 재발송')],
 [mono('admin'),'비상 계정','없음','로컬 터미널 전용','없음','없음','없음',chip('봉인됨','i'),'<br>'],
],1140),'계정은 회사 이메일이며 화면에는 @ 앞부분만 표시합니다. 결재자의 이름, 이메일, 전화번호는 계정 정보에 등록된 값을 접수 메일과 접수 화면에 보여 줍니다. 계정과 권한은 게이트 노드가 아닌 키 노드 쪽에 저장해, 게이트 노드가 장악돼도 계정과 권한을 바꿀 수 없게 합니다. 계정 잠금은 막는 방향의 조치라 보안 관리자가 바로 실행하고, 잠그면 방화벽의 허용 IP도 함께 빠집니다. 잠금 해제는 여는 방향의 조치라 결재자 1명이 OTP로 본인 확인을 하고 승인해야 합니다. admin은 서버실 로컬 터미널에서만 쓰는 비상 계정입니다.')
body+=sec('MFA 정책',cards([
 ('MFA 필수','모든 계정 · 예외 없음','등록하지 않은 계정은 어떤 장비에도 접속할 수 없습니다'),
 ('로그인','OTP + 이메일 인증번호','둘 다 맞아야 로그인 · 보안키(FIDO2)는 OTP 대신 사용 가능'),
 ('재인증','민감한 작업마다','승인 필요 장비 접속, 권한 변경, 녹화 내려받기, 결재'),
 ('코드 재사용','차단','한 번 쓴 코드는 거부'),
 ('실패 잠금','5회 실패 시 15분','비밀번호는 틀린 그 PC만, OTP는 계정 전체 · 보안 관리자와 본인에게 알림'),
 ('MFA 초기화','결재자 2명 승인','OTP 기기를 잃었을 때 · 복구 코드는 이메일 인증번호만 대신함')],340))
P.append(page('Admins','사용자와 역할','사용자 · 역할 · 결재 권한','장비에 접속하는 사람과 시스템을 관리하는 사람을 한 목록에서 관리합니다. 무엇을 할 수 있는지는 역할로, 누가 승인하는지는 결재 권한으로 정합니다.',body,1580))
# ---- Health
okc=chip('정상'); 
body=stats([('클러스터','주의','리더 kms-kr-01 · 3노드 중 2노드 동작'),('마지막 리더 변경','12-20 03:14','kms-kr-02 → kms-kr-01'),('마지막 백업','성공','12-24 02:00'),('열린 알림','3','kms-kr-03 봉인됨 · kms-kr-02 코어 덤프 차단 꺼짐 · gate-kr-02 풀기 차단')])
body+=sec('키 노드 점검',table([('노드',14,L),('응답',12,L),('봉인',14,L),('스왑 잠금',14,L),('코어 덤프 차단',16,L),('디스크 여유',14,L),('노드 인증서',16,L)],[
 [mono('kms-kr-01'),'2 ms',chip('해제됨'),okc,okc,'71%','18시간 남음'],
 [mono('kms-kr-02'),'2 ms',chip('해제됨'),okc,chip('꺼짐','r'),'70%','18시간 남음'],
 [mono('kms-kr-03'),'3 ms',chip('봉인됨 · 조각 2/3','i'),okc,okc,'73%','21시간 남음'],
 [mono('kms-us-01'),'148 ms',chip('봉인됨 · 대기','i'),okc,okc,'82%','20시간 남음'],
]),'스왑 잠금과 코어 덤프 차단은 루트 키가 디스크에 남지 않게 하는 설정입니다. 둘 중 하나라도 꺼진 노드는 다음 재시작부터 봉인 해제를 받지 않습니다.')
body+=sec('게이트 노드 · 포털 · 복구 저장 서버',table([('서버',18,L),('하는 일',24,L),('응답',12,L),('상태',26,L),('방화벽 동기화',20,L)],[
 [mono('gate-kr-01'),'장비 접속 · 관리 콘솔','4 ms',okc,'적용됨'],
 [mono('gate-kr-02'),'장비 접속 · 관리 콘솔','4 ms',chip('풀기 일시 차단 · 조사 중','r'),'적용됨'],
 [mono('gate-kr-03'),'장비 접속 · 관리 콘솔','5 ms',okc,'적용됨'],
 [mono('kms-portal-01'),'포털','6 ms',okc,'해당 없음'],
 [mono('kms-rec-01'),'복구 저장','9 ms',chip('전송 지연 0.4초'),'해당 없음'],
]),'gate-kr-02는 속도 제한을 넘어 풀기 요청이 막혀 있습니다. 이 노드로 들어온 사용자는 새 세션을 열 수 없으므로 나머지 두 노드로 보냅니다. 서버 이름은 예시입니다.')
body+=sec('알림 규칙',table([('조건',26,L),('기준',22,L),('보낼 곳',28,L),('최근 발생',12,L),('상태',12,L)],[
 ['노드가 봉인됨','즉시','보안 관리자 · 운영자 · SIEM',mono('12-24 09:10'),chip('켜짐')],
 ['리더가 바뀜','즉시','운영자 · SIEM',mono('12-20 03:14'),chip('켜짐')],
 ['노드 인증서 갱신 실패','만료 6시간 전','운영자','없음',chip('켜짐')],
 ['백업 실패','1회','운영자 · 보안 관리자','없음',chip('켜짐')],
 ['감사 기록 실패','즉시','보안 관리자 · 감사자','없음',chip('켜짐')],
 ['대기 복제본 지연','30초 초과','운영자','없음',chip('켜짐')],
 ['메모리 보호 설정 꺼짐','즉시','보안 관리자 · 운영자',mono('12-24 07:20'),chip('켜짐')],
 ['통보 메일 발송 실패','3회 재시도 뒤','운영자',mono('12-23 16:40'),chip('켜짐')],
 ['복구 전송 지연','30초 초과','운영자 · 보안 관리자','없음',chip('켜짐')],
 ['방화벽 적용 실패','노드 1대라도','운영자','없음',chip('켜짐')],
 ['방화벽 차단 접속 급증','10분에 20회','보안 관리자 · SIEM',mono('12-24 08:02'),chip('켜짐')],
 ['장비 ACL 지정 외 항목','발견 즉시','보안 관리자 · 감사자 · 메일',mono('12-24 09:30'),chip('켜짐')],
 ['허가되지 않은 장비 접속','발견 즉시','보안 관리자 · 감사자 · 메일',mono('12-24 09:30'),chip('켜짐')],
 ['원격지 로그 전송 실패','3번 다시 시도한 뒤','보안 관리자 · 운영자 · 메일','없음',chip('켜짐')],
 ['새 버전 발견','발견 즉시','운영자 · 보안 관리자 · 메일',mono('12-24 03:10'),chip('켜짐')],
 ['업그레이드 실패 · 되돌림 · 서명 불일치','즉시','보안 관리자 · 운영자 · 감사자 · 메일','없음',chip('켜짐')],
 ['릴리스 서명 방식 · 신뢰 키 변경','즉시','보안 관리자 · 감사자 · 메일','없음',chip('켜짐')],
]),'지표는 외부 수집기가 가져갈 수 있는 형식으로도 내보냅니다. 기준 값은 가정한 값입니다.')
steps=''.join(f'<li style="font-size: 14px; line-height: 1.7; color: #374151">{t}</li>' for t in ['주 리전 3노드가 모두 멈췄는지 확인합니다.','운영자가 승격을 요청하고 결재자 1명이 승인합니다.','대기 리전에서 키 조각 3개로 봉인을 해제합니다.','게이트 노드가 바라보는 키 노드 주소를 대기 리전으로 바꿉니다.'])
body+=sec('대기 복제본 승격',f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 24px; display: flex; flex-wrap: wrap; gap: 24px; align-items: flex-start"><div style="flex: 1 1 260px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 13px; color: #4B5563">현재 주 리전</div><div style="font-size: 18px; font-weight: 700">한국 · 2노드 동작</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">대기 복제본 {mono("kms-us-01")} · 지연 1.2 초<br>마지막 절체 훈련 [훈련 일자]</div><div>{btn("승격 요청","r")}</div></div><ol style="flex: 2 1 420px; margin: 0; padding-left: 20px">{steps}</ol></div>','주 리전이 살아 있는데 승격하면 두 리전이 따로 동작해 키 버전이 갈라집니다. 그래서 주 리전 정지 확인을 첫 단계로 둡니다.')
P.append(page('Health','상태와 알림','상태 · 알림','키 노드가 멈추면 장비 접속이 모두 멈춥니다. 서버 상태를 점검하고, 문제가 생기면 바로 알립니다.',body,2541))
# ---- Login
html=open(os.path.join(R,'Main.dc.html')).read()
head=html[:html.index('<div>\n<header')]
tail="""</x-dc>
<script type="text/x-dc" data-dc-script data-props='{"$preview":{"width":1280,"height":830}}'>
class Component extends DCLogic {
renderVals() { return {}; }
}
</script>
</body>
</html>
"""
inp='height: 44px; padding: 0 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%'

# ======== account request flow
def bare(name,title,inner,h,script='renderVals() { return {}; }',maxw=480,zone='포털 · 8443',note='',second=''):
    # note: a caption under the card, about the board and not part of the screen
    # second: another state of the same screen, drawn beside the first
    if second:
        return bare2(name,title,inner,second,h,maxw,zone,note)
    col='; flex-direction: column; gap: 16px' if note else ''
    cap=f'\n<p style="margin: 0; width: 100%; max-width: {maxw}px; box-sizing: border-box; padding: 0 4px; font-size: 13px; line-height: 1.6; color: #4B5563">{note}</p>' if note else ''
    doc=head.replace('<title>키 관리 개요</title>',f'<title>{title}</title>')+f"""<div style="min-height: {h}px; box-sizing: border-box; padding: 48px 24px; display: flex; align-items: center; justify-content: center{col}">
<main style="width: 100%; max-width: {maxw}px; background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 32px; box-sizing: border-box; display: flex; flex-direction: column; gap: 20px">
<div style="display: flex; align-items: center; gap: 10px; font-size: 16px; font-weight: 700"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1D4ED8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"></circle><path d="M11 12l9-9"></path><path d="M16 7l3 3"></path></svg>the DVC Gate KMS<span style="margin-left: auto">{chip(zone,'n')}</span></div>
{inner}
</main>{cap}
</div>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":1280,"height":{h}}}}}'>
class Component extends DCLogic {{
{script}
}}
</script>
</body>
</html>
"""
    open(os.path.join(R,name+'.dc.html'),'w').write(doc)
    P.append((name,title,h))
def fld(i,l,typ='text',ph='',hint=''):
    h2=f'<span style="font-size: 12px; color: #4B5563">{hint}</span>' if hint else ''
    return f'<div style="display: flex; flex-direction: column; gap: 6px"><label for="{i}" style="font-size: 13px; font-weight: 500">{l}</label><input id="{i}" type="{typ}" placeholder="{ph}" style="{inp}">{h2}</div>'
APPR=[('정○○','감사자','jung.ciso'),('박○○','보안 관리자 · 키 관리자','park.sec'),('김○○','장비 사용자 · 운영자','kim.storage')]
def apprlist(skip='',need='이 중 2명이 승인해야 합니다'):
    r=''.join(f'<div style="display: flex; flex-direction: column; gap: 2px; padding: 10px 0; border-top: 1px solid #DFE3EA; font-size: 14px; line-height: 1.5"><span style="font-weight: 500">{n} · {ro}</span><span>{e}@[회사 도메인] · [전화번호]</span></div>' for n,ro,e in APPR if e!=skip)
    return f'<div style="padding: 12px 16px 2px; border-radius: 8px; background: #F4F5F7"><div style="font-size: 13px; color: #4B5563; padding-bottom: 8px">결재자 · {need}</div>{r}</div>'
def zpage(name,title,h1,lead,body,h):
    doc=head.replace('<title>키 관리 개요</title>',f'<title>{title}</title>')+f"""<div style="max-width: 1280px; margin: 0 auto; padding: 32px; box-sizing: border-box; display: flex; flex-direction: column; gap: 24px">
<div>
<div style="display: flex; align-items: center; justify-content: space-between; gap: 16px"><a href="Targets.dc.html" style="display: inline-flex; align-items: center; height: 44px; font-size: 14px; font-weight: 500">← 접속 대상</a>{chip('장비 접속 · 9443','n')}</div>
<h1 style="margin: 4px 0 0; font-size: 28px; font-weight: 700">{h1}</h1>
<p style="margin: 8px 0 0; font-size: 15px; line-height: 1.6; color: #4B5563">{lead}</p>
</div>
{body}
</div>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":1280,"height":{h}}}}}'>
class Component extends DCLogic {{
renderVals() {{ return {{}}; }}
}}
</script>
</body>
</html>
"""
    open(os.path.join(R,name+'.dc.html'),'w').write(doc)
    P.append((name,title,h))
pbtn='height: 44px; padding: 0 20px; border-radius: 8px; border: 1px solid #1D4ED8; background: #1D4ED8; color: #FFFFFF; font: inherit; font-size: 15px; font-weight: 500'
T=True
def sif(v,ph,x): return f'<sc-if value="{{{{ {v} }}}}" hint-placeholder-val="{{{{ {ph} }}}}">{x}</sc-if>'

def bare2(name,title,a,b,h,maxw,zone,note):
    brand=f'<div style="display: flex; align-items: center; gap: 10px; font-size: 16px; font-weight: 700"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1D4ED8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"></circle><path d="M11 12l9-9"></path><path d="M16 7l3 3"></path></svg>the DVC Gate KMS<span style="margin-left: auto">{chip(zone,'n')}</span></div>'
    card=f'width: 100%; max-width: {maxw}px; background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 32px; box-sizing: border-box; display: flex; flex-direction: column; gap: 20px'
    cap=f'<p style="margin: 0; width: 100%; max-width: {2*maxw+32}px; box-sizing: border-box; padding: 0 4px; font-size: 13px; line-height: 1.6; color: #4B5563">{note}</p>' if note else ''
    doc=head.replace('<title>키 관리 개요</title>',f'<title>{title}</title>')+f"""<div style="min-height: {h}px; box-sizing: border-box; padding: 48px 24px; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 16px">
<div style="display: flex; flex-wrap: wrap; justify-content: center; align-items: flex-start; gap: 32px; width: 100%">
<main style="{card}">
{brand}
{a}
</main>
<section aria-label="다른 상태" style="{card}">
{brand}
{b}
</section>
</div>
{cap}
</div>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":1280,"height":{h}}}}}'>
class Component extends DCLogic {{
renderVals() {{ return {{}}; }}
}}
</script>
</body>
</html>
"""
    open(os.path.join(R,name+'.dc.html'),'w').write(doc)
    P.append((name,title,h))

# ---- Login (console)
lg1=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">로그인</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">계정은 회사 이메일입니다. 비밀번호가 맞으면 그 주소로 인증번호를 보냅니다.</p></div>
{fld('id','계정 (회사 이메일)','email','name@[회사 도메인]')}
{fld('pw','비밀번호','password')}
<button type="button" onClick="{{{{ next }}}}" style="{pbtn}">다음 · 인증번호 받기</button>
<div style="display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #EEF0F4; padding-top: 12px"><span style="font-size: 14px; color: #4B5563">처음인가요?</span><span style="display: inline-flex; gap: 16px"><a href="Activate.dc.html" style="display: inline-flex; align-items: center; height: 44px; font-size: 14px; font-weight: 500">계정 활성화</a><a href="Signup.dc.html" style="display: inline-flex; align-items: center; height: 44px; font-size: 14px; font-weight: 500">계정 신청</a></span></div>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">계정 신청과 활성화는 포털(8443)에서 합니다. 이 화면은 방화벽에 허용된 IP에서만 열립니다. 관리 콘솔(9444)도 같은 방식으로 로그인합니다. 모든 접속과 작업은 녹화되고 기록됩니다.</p>"""
lg2=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">2단계 인증</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">OTP와 이메일 인증번호를 모두 입력해야 로그인됩니다.</p></div>
{fld('otp','OTP 6자리','text','000000','인증 앱에 표시된 번호 · 보안 키(FIDO2)를 등록했다면 OTP 대신 쓸 수 있습니다')}
{fld('ec','이메일 인증번호 6자리','text','000000','계정 주소로 보냈습니다 · 5분 동안 유효')}
<a href="Targets.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 15px; font-weight: 500">로그인</a>
<div style="display: flex; flex-wrap: wrap; gap: 8px"><button type="button" style="flex: 1 1 160px; height: 44px; border-radius: 8px; border: 1px solid #1D4ED8; background: #FFFFFF; color: #1D4ED8; font: inherit; font-size: 14px; font-weight: 500">인증번호 다시 받기</button><button type="button" onClick="{{{{ recover }}}}" style="flex: 1 1 160px; height: 44px; border-radius: 8px; border: 1px solid #9CA3AF; background: #FFFFFF; color: #374151; font: inherit; font-size: 14px; font-weight: 500">복구 코드로 로그인</button></div>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">둘 중 어느 쪽이 틀렸는지는 알려 주지 않습니다. 5번 틀리면 계정이 15분 동안 잠기고 보안 관리자에게 알립니다. 복구 코드는 메일을 받을 수 없을 때 이메일 인증번호를 대신합니다. 5분, 5번, 15분은 가정한 값입니다.</p>"""
lg3=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">2단계 인증</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">메일을 받을 수 없을 때는 복구 코드가 이메일 인증번호를 대신합니다. OTP는 그대로 필요합니다.</p></div>
{fld('otp2','OTP 6자리','text','000000','인증 앱에 표시된 번호')}
{fld('rc','복구 코드','text','XXXXX-XXXXX','계정을 활성화할 때 받은 코드 가운데 하나 · 한 번 쓴 코드는 다시 쓸 수 없습니다')}
<a href="Targets.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 15px; font-weight: 500">로그인</a>
<div style="display: flex; flex-wrap: wrap; gap: 8px"><button type="button" onClick="{{{{ next }}}}" style="flex: 1 1 160px; height: 44px; border-radius: 8px; border: 1px solid #9CA3AF; background: #FFFFFF; color: #374151; font: inherit; font-size: 14px; font-weight: 500">이메일 인증번호로 로그인</button></div>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">둘 중 어느 쪽이 틀렸는지는 알려 주지 않습니다. 5번 틀리면 계정이 15분 동안 잠기고 보안 관리자에게 알립니다. 복구 코드를 쓰면 남은 개수가 하나 줄어듭니다.</p>"""
bare('Login','로그인 · OTP와 이메일 인증',sif('a','true',lg1)+sif('b','false',lg2)+sif('c','false',lg3),900,"""state = { step: 0 };
renderVals() {
const s = this.state.step;
return { a: s === 0, b: s === 1, c: s === 2, next: () => this.setState({ step: 1 }), recover: () => this.setState({ step: 2 }) };
}""",420,'장비 접속 · 9443')
# ---- Process
body=sec('정상 흐름',table([('단계',12,L),('신청자',22,L),('시스템',26,L),('결재자',20,L),('보내는 메일',20,L)],[
 ['1. 신청','포털에서 신청서를 씁니다. 계정은 회사 이메일이고, 접속할 PC의 IP를 함께 적습니다.','메일 주소, IP 형식, 신청 횟수를 검사합니다.','<br>','이메일 인증번호 → 신청자'],
 ['2. 이메일 인증','메일로 받은 6자리 인증번호를 입력합니다.','인증번호는 10분 동안 유효하고 5번 틀리면 폐기합니다. 인증 전에는 접수하지 않습니다.','<br>','<br>'],
 ['3. 접수','접수 번호와 결재자 이름, 이메일, 전화번호를 화면과 메일로 받습니다.','신청을 "승인 대기"로 저장하고 감사 로그에 남깁니다.','승인 대기 목록에 표시됩니다.','접수 완료 + 결재자 연락처 → 신청자<br>결재 요청 → 결재 권한 보유자 전원'],
 ['4. 첫 번째 승인','<br>','승인할 때 OTP를 다시 확인합니다.','결재 권한이 있는 사람 한 명이 신청 내용을 확인하고 승인합니다.','<br>'],
 ['5. 두 번째 승인','<br>','계정을 "활성화 대기"로 만들어 일회용 활성화 코드를 발급합니다.','첫 번째와 다른 결재자가 승인합니다.','승인 통보 + 활성화 코드 → 신청자'],
 ['6. 활성화','포털의 계정 활성화 화면에 코드를 넣고 비밀번호와 OTP를 등록합니다.','활성화가 끝나면 신청한 IP를 모든 노드의 방화벽에 허용합니다. 코드는 한 번만, 24시간 안에 쓸 수 있습니다.','<br>','활성화 완료 알림 → 신청자 · 승인한 결재자'],
 ['7. 첫 로그인','역할에 맞는 화면(장비 접속 또는 관리 콘솔)에서 이메일과 비밀번호를 넣은 뒤 OTP와 이메일 인증번호를 함께 입력합니다.','계정 상태를 "정상"으로 바꿉니다.','사용자 목록에서 확인합니다.','<br>'],
],1080),'신청부터 첫 로그인까지의 모든 단계가 감사 로그에 남습니다. 10분, 5번, 24시간은 가정한 값입니다.')
body+=sec('예외 처리',table([('상황',20,L),('처리',44,L),('보내는 메일',36,L)],[
 ['설치 직후 · 결재자가 아직 없음','설치 화면에서 최초 관리자를 손으로 등록합니다. 설치를 마치면 그 화면은 닫히고, 그 뒤의 계정은 신청과 결재로만 만듭니다.','활성화 코드 → 최초 관리자'],
 ['거부','결재자 한 명이 거부하면 바로 끝납니다. 거부 사유를 반드시 적어야 합니다.','거부 통보 + 사유 → 신청자'],
 ['7일 동안 미처리','신청이 만료됩니다. 신청자는 다시 신청할 수 있습니다.','만료 알림 → 신청자 · 결재자'],
 ['이메일 인증을 안 함','승인 대기 목록에 올리지 않고 24시간 뒤 지웁니다. 결재자에게는 건수만 보입니다.','<br>'],
 ['메일 발송 실패','3번 다시 보내고, 계속 실패하면 운영자에게 알립니다. 보안 관리자가 직접 재발송할 수 있습니다.','<br>'],
 ['활성화 코드 만료','계정은 "활성화 대기"로 남고, 보안 관리자가 코드를 다시 보냅니다. 30일 동안 활성화하지 않으면 계정을 지웁니다.','새 활성화 코드 → 신청자'],
 ['이미 계정이 있는 메일로 신청','화면에는 다른 신청과 똑같이 코드 입력 단계를 보여 주고, 실제로는 접수하지 않습니다. 메일 한 주소에 계정은 하나입니다.','이미 계정이 있다는 안내 → 그 메일 주소'],
 ['신청 IP가 다른 계정과 겹치거나 관리 대역 밖','접수는 하되 승인 화면에 경고를 띄워 결재자가 판단하게 합니다.','<br>'],
 ['접속 IP 변경','포털에서 변경을 신청하고 결재자 1명이 승인하면 이전 IP를 빼고 새 IP를 넣습니다.','접수 완료 + 결재자 연락처 → 신청자<br>변경 결과 → 신청자'],
 ['역할 추가 · 결재 권한 변경','보안 관리자가 요청하고 결재자 2명이 승인합니다. 새 계정 신청과 같은 기준입니다.','변경 결과 → 본인'],
 ['부서 이동 · 퇴사','보안 관리자가 계정을 바로 잠급니다. 잠그면 방화벽의 허용 IP가 빠지고, 키 조각 보유자였다면 조각 재분배를 요청합니다. 역할 회수까지의 세부 절차는 아직 정하지 않았습니다.','<br>'],
 ['방화벽 적용 실패','노드별로 다시 시도하고, 한 노드라도 실패하면 운영자에게 알립니다.','<br>'],
 ['같은 주소로 반복 신청','한 메일 주소당 하루 3번까지만 받습니다.','<br>'],
]),'7일, 30일, 하루 3번은 가정한 값입니다.')
body+=sec('메일에 넣지 않는 것',cards([
 ('비밀번호','넣지 않음','비밀번호는 신청자가 활성화 화면에서 직접 정합니다'),
 ('링크와 승인 버튼','없음','피싱 메일과 구별되도록 링크 없이 코드만 보내고, 승인은 관리 콘솔에서만 합니다'),
 ('내부 주소 · 키 정보','넣지 않음','메일이 밖으로 새도 접속 경로와 키 이름이 드러나지 않습니다')]))
P.append(page('Process','계정 신청 전체 흐름','계정 신청 전체 흐름','계정은 포털에서 본인이 신청하고 결재 권한이 있는 사람 2명이 승인해야 만들어집니다. 신청, 승인, 거부, 활성화 때마다 신청자에게 메일로 알립니다.',body,2160))
# ---- Signup
roleopt='<select id="role" style="'+inp+'; background: #FFFFFF"><option>장비 사용자 · 허가된 장비에 접속</option><option>운영자 · 노드 상태, 백업, 봉인 해제</option><option>보안 관리자 · 접근 정책과 금고</option><option>키 관리자 · 키와 호출자 정책</option><option>감사자 · 기록 열람과 검증</option></select>'
form=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">계정 신청</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">신청하면 결재 권한이 있는 사람 2명이 승인합니다. 진행 상황은 메일로 알려 드립니다.</p></div>
{fld('nm','이름')}
{fld('em','회사 이메일','email','name@[회사 도메인]','회사 메일 주소만 받습니다. 이 주소가 로그인 계정이 되고, 인증번호와 결과도 이 주소로 보냅니다.')}
{fld('dept','소속 부서')}
{fld('tel','전화번호','tel','','연락용입니다. 나중에 결재 권한을 받으면 접수 메일에 결재자 연락처로 표시됩니다.')}
{fld('ip','접속 IP','text','10.20.2.31','장비 접속 화면이나 관리 콘솔에 들어올 PC의 고정 IP 1개. 승인과 활성화가 끝나면 이 주소만 방화벽에서 허용됩니다.')}
<div style="display: flex; flex-direction: column; gap: 6px"><label for="role" style="font-size: 13px; font-weight: 500">신청 역할</label>{roleopt}<span style="font-size: 12px; color: #4B5563">역할은 하나만 신청할 수 있습니다. 결재자는 신청한 역할 그대로 승인하거나 거부합니다. 역할을 더하려면 계정이 만들어진 뒤 따로 요청합니다.</span></div>
<div style="display: flex; flex-direction: column; gap: 6px"><label for="why" style="font-size: 13px; font-weight: 500">신청 사유</label><textarea id="why" rows="3" placeholder="담당 업무와 필요한 이유를 적어 주세요" style="padding: 10px 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%; resize: vertical"></textarea></div>
<button type="button" onClick="{{{{ toCode }}}}" style="{pbtn}">인증번호 받기</button>
<a href="Login.dc.html" style="display: inline-flex; align-items: center; justify-content: center; height: 44px; font-size: 14px; font-weight: 500">로그인으로 돌아가기</a>"""
code=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">이메일 인증</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">입력한 주소로 6자리 인증번호를 보냈습니다. 10분 안에 입력해 주세요. 인증이 끝나야 신청이 접수됩니다.</p></div>
{fld('vc','인증번호 6자리','text','000000')}
<button type="button" onClick="{{{{ toDone }}}}" style="{pbtn}">신청 접수</button>
<button type="button" style="height: 44px; border-radius: 8px; border: 1px solid #1D4ED8; background: #FFFFFF; color: #1D4ED8; font: inherit; font-size: 14px; font-weight: 500">인증번호 다시 받기</button>"""
done=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">신청이 접수됐습니다</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">접수 완료 메일을 보냈습니다. 아래 결재자 중 2명이 승인하면 활성화 코드가 담긴 메일이 갑니다.</p></div>
{apprlist()}
<div style="padding: 16px; border-radius: 8px; background: #F4F5F7; display: flex; flex-direction: column; gap: 8px; font-size: 14px"><div style="display: flex; justify-content: space-between"><span style="color: #4B5563">접수 번호</span>{mono('R-0031')}</div><div style="display: flex; justify-content: space-between"><span style="color: #4B5563">상태</span>{chip('승인 대기 · 0 / 2','n')}</div><div style="display: flex; justify-content: space-between"><span style="color: #4B5563">신청 IP</span>{mono('10.20.2.31')}</div><div style="display: flex; justify-content: space-between"><span style="color: #4B5563">만료</span><span>7일 뒤 (12-31)</span></div></div>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">승인이나 거부 결과도 같은 주소로 알려 드립니다. 메일이 오지 않으면 스팸함을 확인하고, 그래도 없으면 [보안 담당 연락처]로 문의해 주세요.</p>
<a href="Login.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; border: 1px solid #1D4ED8; color: #1D4ED8; font-size: 15px; font-weight: 500">로그인 화면으로</a>"""
bare('Signup','계정 신청',sif('s0','true',form)+sif('s1','false',code)+sif('s2','false',done),1240,"""state = { step: 0 };
renderVals() {
const s = this.state.step;
return { s0: s === 0, s1: s === 1, s2: s === 2, toCode: () => this.setState({ step: 1 }), toDone: () => this.setState({ step: 2 }) };
}""")
# ---- Decide: an approval or a rejection is confirmed with an OTP
def drows(rows): return '<div style="display: flex; flex-direction: column; gap: 8px; padding: 16px; border-radius: 8px; background: #F4F5F7">'+''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; font-size: 14px; line-height: 1.6"><span style="color: #4B5563; white-space: nowrap">{a}</span><span style="text-align: right">{b}</span></div>' for a,b in rows)+'</div>'
dsum=[('접수 번호',mono('R-0031')),('신청자','한○○ · 스토리지운영팀'),('계정 (이메일)','han.dr@[회사 도메인]'),('신청 역할','운영자'),('신청 IP',mono('10.20.2.31')),('승인 현황','1 / 2 · jung.ciso'),('결재하는 사람',mono('park.sec'))]
back='<a href="Requests.dc.html" style="display: inline-flex; align-items: center; justify-content: center; height: 44px; font-size: 14px; font-weight: 500">결재 목록으로 돌아가기</a>'
dA=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">승인 확인</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">아래 신청을 승인합니다. 결재할 때마다 OTP로 본인을 다시 확인합니다.</p></div>
{drows(dsum)}
{fld('d-otp','OTP 6자리','text','000000','인증 앱에 표시된 번호 · 한 번 쓴 번호는 다시 쓸 수 없습니다')}
<a href="Requests.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 15px; font-weight: 500">승인</a>
{back}"""
dB=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">거부 확인</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">아래 신청을 거부합니다. 사유는 신청자에게 메일로 갑니다. 한 명이 거부하면 신청은 끝납니다.</p></div>
{drows(dsum)}
<div style="display: flex; flex-direction: column; gap: 6px"><label for="d-why" style="font-size: 13px; font-weight: 500">거부 사유 (신청자에게 전달됨)</label><textarea id="d-why" rows="3" style="padding: 10px 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%; resize: vertical">담당 업무 확인이 필요합니다. 부서장 확인 뒤 다시 신청해 주세요.</textarea></div>
{fld('d-otp2','OTP 6자리','text','000000','인증 앱에 표시된 번호 · 한 번 쓴 번호는 다시 쓸 수 없습니다')}
<a href="Requests.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #B91C1C; color: #FFFFFF; font-size: 15px; font-weight: 500">거부</a>
{back}"""
bare('Decide','결재 확인 · OTP',dA,980,maxw=480,zone='관리 콘솔 · 9444',second=dB,note='설명: 결재 화면에서 승인을 누르면 왼쪽, 거부를 누르면 오른쪽 화면이 열립니다. 무엇을 결재하는지 다시 보여 주고 그 아래에서 OTP를 받습니다. OTP가 틀리면 같은 화면에 안내가 뜨고, 다른 결재자가 먼저 처리한 신청이면 그렇게 알리고 목록으로 돌아갑니다.')
# ---- Signup, refused: what a portal page looks like when something typed was not accepted
def fldv(i,l,typ,val,hint='',bad=False):
    h2=f'<span style="font-size: 12px; color: #4B5563">{hint}</span>' if hint else ''
    b='; border-color: #B91C1C' if bad else ''
    return f'<div style="display: flex; flex-direction: column; gap: 6px"><label for="{i}" style="font-size: 13px; font-weight: 500">{l}</label><input id="{i}" type="{typ}" value="{val}" style="{inp}{b}">{h2}</div>'
alert='<div role="alert" style="padding: 12px 16px; border-radius: 8px; background: #FEE2E2; color: #7F1D1D; font-size: 13px; line-height: 1.6">회사 메일 주소만 받습니다.</div>'
refused=f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">계정 신청</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">신청하면 결재 권한이 있는 사람 2명이 승인합니다. 진행 상황은 메일로 알려 드립니다.</p></div>
{alert}
{fldv('nm','이름','text','한○○')}
{fldv('em','회사 이메일','email','han.user@gmail.com','회사 메일 주소만 받습니다. 이 주소가 로그인 계정이 되고, 인증번호와 결과도 이 주소로 보냅니다.',True)}
{fldv('dept','소속 부서','text','스토리지운영팀')}
{fldv('tel','전화번호','tel','[전화번호]','연락용입니다. 나중에 결재 권한을 받으면 접수 메일에 결재자 연락처로 표시됩니다.')}
{fldv('ip','접속 IP','text','10.20.2.31','장비 접속 화면이나 관리 콘솔에 들어올 PC의 고정 IP 1개. 승인과 활성화가 끝나면 이 주소만 방화벽에서 허용됩니다.')}
<div style="display: flex; flex-direction: column; gap: 6px"><label for="role" style="font-size: 13px; font-weight: 500">신청 역할</label>{roleopt}<span style="font-size: 12px; color: #4B5563">역할은 하나만 신청할 수 있습니다. 결재자는 신청한 역할 그대로 승인하거나 거부합니다. 역할을 더하려면 계정이 만들어진 뒤 따로 요청합니다.</span></div>
<div style="display: flex; flex-direction: column; gap: 6px"><label for="why" style="font-size: 13px; font-weight: 500">신청 사유</label><textarea id="why" rows="3" style="padding: 10px 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%; resize: vertical">스토리지 장비 점검</textarea></div>
<button type="button" style="{pbtn}">인증번호 받기</button>
<a href="Login.dc.html" style="display: inline-flex; align-items: center; justify-content: center; height: 44px; font-size: 14px; font-weight: 500">로그인으로 돌아가기</a>"""
bare('SignupRefused','계정 신청 · 거부됐을 때',refused,1380,note='설명: 포털의 다른 화면도 같습니다. 입력이 거부되면 제목 아래에 이유를 한 줄로 알리고, 해당 칸의 테두리를 붉게 하고, 입력한 내용은 그대로 둡니다. 비밀번호와 코드는 다시 채워 주지 않습니다. 코드가 틀렸을 때는 틀렸다는 것만 알립니다.')
# ---- Requests (admin)
def abtn(t,k='b',fill=False):
    c={'b':'#1D4ED8','r':'#B91C1C'}[k]
    bg,fg=(c,'#FFFFFF') if fill else ('#FFFFFF',c)
    return f'<a href="Decide.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid {c}; background: {bg}; color: {fg}; font-size: 14px; font-weight: 500; white-space: nowrap; box-sizing: border-box">{t}</a>'
def rlink(t): return f'<a href="#detail" style="font-family: \'JetBrains Mono\', monospace; font-size: 13px">{t}</a>'
act=sif('pending','true','<span style="display: inline-flex; gap: 8px">'+abtn('승인',fill=True)+abtn('거부','r')+'</span>')+sif('approved','false',chip('승인 완료 · 통보 메일 발송'))
prog=sif('pending','true',chip('1 / 2 · jung.ciso','a'))+sif('approved','false',chip('2 / 2'))
body=stats([('계정 신청 대기','{{ waiting }}','이메일 인증을 마친 신청만'),('이메일 인증 대기','1','목록에 올리지 않음 · 24시간 뒤 삭제'),('활성화 대기','{{ activating }}','승인됐지만 MFA 미등록'),('메일 발송 실패','1','R-0030 · 재시도 중')])
body+=sec('계정 신청 대기',table([('접수 번호',9,L),('계정',10,L),('신청 역할',8,L),('소속',11,L),('신청 IP',11,L),('이메일',9,L),('접수 시각',10,L),('승인',13,L),('동작',19,Rr)],[
 [rlink('R-0031'),mono('han.dr'),'운영자','스토리지운영팀',mono('10.20.2.31'),chip('인증됨'),mono('12-24 09:20'),prog,act],
 [rlink('R-0032'),mono('yoon.audit'),'감사자','정보보호팀',mono('10.20.1.21'),chip('인증됨'),mono('12-24 10:02'),chip('0 / 2','n'),'<span style="display: inline-flex; gap: 8px">'+abtn('승인')+abtn('거부','r')+'</span>'],
],1120),'신청은 결재 권한이 있는 사람 전원에게 가고, 그중 서로 다른 2명이 승인해야 합니다. 지금 결재 권한 보유자는 3명입니다. 결재자는 신청한 역할 그대로 승인하거나 거부합니다. 거부할 때는 사유를 적어야 하며, 그 사유가 신청자에게 메일로 갑니다. 접수 번호를 누르면 아래 신청 상세가 그 건으로 바뀝니다. 승인이나 거부를 누르면 확인 화면으로 넘어가 OTP를 입력합니다.')
det=''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; font-size: 14px; line-height: 1.6"><span style="color: #4B5563; white-space: nowrap">{a}</span><span style="text-align: right">{b}</span></div>' for a,b in [('신청자','한○○ · 스토리지운영팀'),('계정 (이메일)','han.dr@[회사 도메인]'),('전화번호','[전화번호]'),('신청 IP',mono('10.20.2.31')),('신청 역할','운영자'),('신청 사유','DR 센터 노드 운영 담당 배정'),('접수','12-24 09:20 · 만료 12-31')])
chk=''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; font-size: 14px; line-height: 1.6"><span>{a}</span>{b}</div>' for a,b in [('이메일 인증',chip('인증됨')),('회사 메일 주소',chip('일치')),('같은 메일의 기존 계정',chip('없음')),('신청 IP가 관리 대역 안',chip('일치')),('같은 IP를 쓰는 다른 계정',chip('없음')),('인사 정보 대조',chip('[연동 여부 미정]','n')),('1차 승인',chip('jung.ciso · 09:48'))])
body+=sec('<span id="detail">신청 상세 · R-0031</span>',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px"><div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">신청 내용</div>{det}</div><div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">확인 항목</div>{chk}</div><div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 10px"><div style="font-size: 16px; font-weight: 700">거부할 때</div><label for="rej" style="font-size: 13px; font-weight: 500">거부 사유 (신청자에게 전달됨)</label><textarea id="rej" rows="3" style="padding: 10px 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%"></textarea><div>{abtn("사유를 적고 거부","r")}</div></div></div>')
ab2=lambda: '<span style="display: inline-flex; gap: 8px">'+btn('승인')+btn('거부','r')+'</span>'
body+=sec('그 밖의 계정 · 권한 결재',table([('번호',8,L),('종류',12,L),('요청자',10,L),('내용 · 사유',33,L),('필요 인원',9,L),('승인 현황',12,L),('동작',16,Rr)],[
 [mono('C-0012'),'접속 IP 변경',mono('oh.san'),mono('10.20.1.22')+' → '+mono('10.20.1.44')+' · 자리 이동','1명',chip('0 / 1','n'),ab2()],
 [mono('C-0011'),'역할 추가',mono('park.sec'),'oh.san 에게 운영자 역할 추가 · 야간 점검 교대','2명',chip('1 / 2 · jung.ciso','a'),ab2()],
 [mono('C-0010'),'ACL 예외 등록',mono('park.sec'),'san-array-01 · 벤더 주소 '+mono('10.30.9.5')+' 를 01-10까지 유지','2명',chip('0 / 2','n'),ab2()],
],1120),'접속 IP 변경, 접근 정책을 넓히는 변경, 점검 주기를 늘리는 변경, 포트 · 저장 위치 · 원격지 보관 · 업그레이드 설정 · 서명 유효 기간 변경은 결재자 1명, 키 노드 업그레이드와 릴리스 서명 방식 변경은 결재자 2명, 역할 추가와 결재 권한 변경, MFA 초기화, ACL 예외 등록, 비상 계정 공개는 결재자 2명이 승인합니다. 장비 접속과 명령은 <a href="AccessApprovals.dc.html">접속 승인</a>, 키 작업은 <a href="Approvals.dc.html">키 작업 승인</a> 화면에서 처리합니다. 인원은 가정한 값입니다.')
body+=sec('최근 처리',table([('접수 번호',9,L),('계정',11,L),('역할',10,L),('결과',11,L),('처리한 사람',17,L),('처리 시각',12,L),('통보 메일',14,L),('동작',16,Rr)],[
 [mono('R-0030'),mono('nam.ops'),'운영자',chip('거부','r'),mono('park.sec'),mono('12-23 16:38'),chip('발송 실패','r'),btn('메일 재발송')],
 [mono('R-0029'),mono('moon.ext'),'키 관리자',chip('거부','r'),mono('jung.ciso'),mono('12-22 11:05'),chip('발송됨'),'<br>'],
 [mono('R-0027'),mono('choi.new'),'운영자',chip('승인'),mono('jung.ciso')+' · '+mono('park.sec'),mono('12-20 10:12'),chip('발송됨'),btn('활성화 코드 재발송')],
 [mono('R-0025'),mono('kang.dev'),'운영자',chip('만료','n'),'7일 미처리',mono('12-19 00:00'),chip('발송됨'),'<br>'],
],1120),'승인된 계정은 신청자가 활성화 코드로 비밀번호와 MFA를 등록하기 전까지 "활성화 대기"로 남아 로그인할 수 없고, 그때까지 신청 IP도 방화벽에 허용하지 않습니다. 계정은 회사 이메일이며 화면에는 @ 앞부분만 표시합니다.')
script3="""state = { ok: false };
renderVals() {
const d = this.state.ok;
return { pending: !d, approved: d, waiting: d ? '1' : '2', activating: d ? '2' : '1', approve: () => this.setState({ ok: true }) };
}"""
P.append(page('Requests','계정 · 권한 결재','계정 · 권한 결재','신청자가 포털에서 올린 계정 신청과, 계정과 권한에 대한 그 밖의 요청을 확인하고 승인하거나 거부합니다. 결과는 요청자에게 메일로 알립니다.',body,1770,script3))
# ---- Mails
def mail(tag,to,subj,lines,extra=''):
    b=''.join(f'<p style="margin: 0; font-size: 14px; line-height: 1.7; color: #374151">{l}</p>' for l in lines)
    return f'<article style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; display: flex; flex-direction: column"><div style="padding: 16px 20px; border-bottom: 1px solid #EEF0F4; display: flex; flex-direction: column; gap: 6px"><div>{chip(tag,"i")}</div><div style="font-size: 13px; color: #4B5563">받는 사람 · {to}</div><div style="font-size: 16px; font-weight: 700; line-height: 1.5">{subj}</div></div><div style="padding: 20px; display: flex; flex-direction: column; gap: 10px">{b}{extra}</div></article>'
lk='<div><span style="display: inline-flex; align-items: center; height: 44px; padding: 0 18px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 14px; font-weight: 500">계정 활성화하기</span></div>'
mails=mail('1 · 접수 완료','신청자','[the DVC Gate KMS] 계정 신청이 접수됐습니다 (R-0031)',['한○○ 님의 계정 신청을 접수했습니다.','계정: han.dr@[회사 도메인] · 신청 역할: 운영자 · 접수: 12-24 09:20','아래 결재자 중 2명이 승인하면 결과를 이 주소로 알려 드립니다. 7일 안에 처리되지 않으면 신청은 만료됩니다.','본인이 신청하지 않았다면 [보안 담당 연락처]로 바로 알려 주세요.'],apprlist())
mails+=mail('2 · 결재 요청','결재 권한 보유자 전원','[the DVC Gate KMS] 새 계정 신청이 승인을 기다립니다 (R-0031)',['신청자: 한○○ · 스토리지운영팀','신청 역할: 운영자','신청 사유: DR 센터 노드 운영 담당 배정','관리 콘솔에 로그인해 "계정 · 권한 결재" 화면에서 처리해 주세요. 이 메일에서는 승인할 수 없습니다.'])
mails+=mail('3 · 승인 통보','신청자','[the DVC Gate KMS] 계정 신청이 승인됐습니다 (R-0031)',['han.dr 계정이 승인됐습니다.','부여된 역할: 운영자 · 승인: jung.ciso, kim.storage · 12-24 10:31','포털의 "계정 활성화" 화면에서 아래 코드를 입력하세요. 비밀번호를 정하고 OTP를 등록하면, 신청한 PC에서 로그인할 수 있습니다.'],'<div style="padding: 12px 16px; border-radius: 8px; background: #F4F5F7; font-size: 14px">활성화 코드 · '+mono('[일회용 활성화 코드]')+'</div><p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">코드는 한 번만, 24시간 안에 쓸 수 있습니다. 메일에는 링크와 비밀번호를 넣지 않습니다.</p>')
mails+=mail('4 · 거부 통보','신청자','[the DVC Gate KMS] 계정 신청이 승인되지 않았습니다 (R-0029)',['moon.ext 계정 신청이 승인되지 않았습니다.','사유: 외부 협력사 인력에게는 키 관리자 역할을 줄 수 없습니다.','처리: jung.ciso · 12-22 11:05','역할을 바꿔 다시 신청할 수 있습니다. 문의는 [보안 담당 연락처]로 해 주세요.'])
mails+=mail('5 · 로그인 인증번호','로그인하는 계정','[the DVC Gate KMS] 로그인 인증번호',['로그인에 쓸 인증번호입니다.'],'<div style="padding: 12px 16px; border-radius: 8px; background: #F4F5F7; font-size: 14px">인증번호 · '+mono('[6자리]')+' · 5분 동안 유효</div><p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">본인이 로그인하지 않았다면 비밀번호가 노출된 것입니다. 바로 [보안 담당 연락처]로 알려 주세요.</p>')
mails+=mail('6 · 접속 · 명령 요청 접수','요청자','[the DVC Gate KMS] 요청이 접수됐습니다 (#218)',['김○○ 님의 요청을 접수했습니다.','대상: isilon-prod-01 · 요청: 스냅샷 일괄 삭제 명령 실행 · 접수: 12-24 09:15','아래 결재자가 승인하면 실행할 수 있습니다. 24시간 안에 처리되지 않으면 요청은 취소됩니다.'],apprlist('kim.storage','요청자 본인을 뺀 2명이 모두 승인해야 합니다'))
mails+=mail('7 · 접속 · 명령 결재 요청','결재 권한 보유자 전원 (요청자 제외)','[the DVC Gate KMS] 새 요청이 결재를 기다립니다 (#218)',['요청자: 김○○ · 장비 사용자 · 운영자','대상: isilon-prod-01 · 요청: 스냅샷 일괄 삭제 명령 실행 · 사유 미입력','관리 콘솔에 로그인해 "접속 승인" 화면에서 처리해 주세요. 이 메일에서는 승인할 수 없습니다.'])
m0=mail('0 · 신청 인증번호','신청자','[the DVC Gate KMS] 계정 신청 인증번호',['계정 신청을 계속하려면 포털에 아래 인증번호를 입력하세요.'],'<div style="padding: 12px 16px; border-radius: 8px; background: #F4F5F7; font-size: 14px">인증번호 · '+mono('[6자리]')+' · 10분 동안 유효</div><p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">본인이 신청하지 않았다면 이 메일은 무시하세요. 인증하지 않으면 신청은 접수되지 않습니다.</p>')
body=f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px">{m0}{mails}</div>'
body+=sec('발송 방식',cards([
 ('보내는 주소','[발신 주소]','키 노드가 회사 메일 서버로 직접 발송 · 관리망에서 발송 가능 확인됨'),
 ('실패하면','3번 재시도 뒤 알림','운영자에게 알리고, 계정 · 권한 결재 화면에서 재발송 가능'),
 ('발송 기록','감사 로그에 남김','누구에게 어떤 종류를 언제 보냈는지 · 본문은 남기지 않음')]),'이 밖에 만료 알림, 활성화 완료 알림, 새 활성화 코드, 접속 IP 변경 결과 메일이 있습니다. 메일에는 IP와 내부 주소를 싣지 않습니다. 접수 완료 메일에는 요청에 따라 결재자의 이름, 이메일, 전화번호를 싣고, 장비 접속 요청과 접속 IP 변경 요청에도 같은 형식을 씁니다.')
P.append(page('Mails','통보 메일','통보 메일','계정 신청의 단계, 로그인, 장비 접속과 명령 요청 때 보내는 메일입니다. 신청자는 메일만 보고도 지금 어느 단계인지와 누가 결재하는지 알 수 있습니다.',body,2148))
# ---- Activate
qr='<div role="img" aria-label="OTP 등록용 QR 코드 자리" style="width: 148px; height: 148px; border: 1px dashed #9CA3AF; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 13px; color: #4B5563; background: #F9FAFB">QR 코드</div>'
bare('Activate','계정 활성화',f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">계정 활성화</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">승인 통보 메일로 받은 코드를 넣고, 비밀번호를 정한 뒤 OTP를 등록합니다. 끝나면 신청한 IP에서 역할에 맞는 화면(장비 접속 9443, 관리 콘솔 9444)이 열립니다.</p></div>
<div style="display: flex; flex-direction: column; gap: 6px"><label for="ac" style="font-size: 13px; font-weight: 500">활성화 코드</label><div style="display: flex; gap: 8px"><input id="ac" type="text" placeholder="승인 통보 메일의 코드" style="{inp}; flex: 1 1 auto; width: auto; min-width: 0">{btn('코드 확인')}</div><span style="font-size: 12px; color: #4B5563">코드가 확인되면 아래 칸이 열리고 QR 코드가 나타납니다.</span></div>
{fld('np','새 비밀번호','password','','12자 이상 · 영문, 숫자, 기호 포함')}
{fld('np2','새 비밀번호 확인','password')}
<div style="display: flex; flex-wrap: wrap; gap: 16px; align-items: center">{qr}<div style="flex: 1 1 200px; font-size: 13px; line-height: 1.7; color: #4B5563">인증 앱으로 QR 코드를 읽은 뒤, 앱에 표시된 6자리를 아래에 입력하세요. 보안 키(FIDO2)는 로그인한 뒤 내 설정에서 추가할 수 있습니다.</div></div>
{fld('oc','OTP 6자리','text','000000')}
<a href="RecoveryCodes.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 15px; font-weight: 500">활성화하기</a>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">코드는 한 번 쓰면 무효가 되고 5번 틀리면 폐기됩니다. 24시간이 지났거나 폐기됐다면 보안 관리자에게 새 코드를 요청하세요. 활성화가 끝나면 메일을 받을 수 없을 때 쓰는 복구 코드 6개를 한 번만 보여 줍니다.</p>""",1030)
# ---- Recovery codes (shown once, right after activation)
rc=''.join(f'<div style="padding: 10px 12px; border-radius: 8px; background: #F4F5F7; text-align: center">{mono(c)}</div>' for c in ['7K2MQ-X9D4T','HB3W8-NZCV6','P9DL2-GKTM4','W5QFR-J7N3B','C8VYZ-T2K9L','N4XG6-PWBR7'])
bare('RecoveryCodes','복구 코드',f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">계정이 활성화됐습니다</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">아래 복구 코드 6개를 지금 적어서 안전한 곳에 보관하세요. 이 화면을 닫으면 다시 볼 수 없습니다.</p></div>
<div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px">{rc}</div>
<div style="padding: 12px 16px; border-radius: 8px; background: #FEF3C7; color: #78350F; font-size: 13px; line-height: 1.6">복구 코드는 메일을 받을 수 없을 때 로그인의 이메일 인증번호를 대신합니다. 하나에 한 번만 쓸 수 있고, OTP는 그대로 필요합니다. 메일이나 메신저로 보내지 말고, PC에 파일로 저장하지 마세요.</div>
<label style="display: flex; align-items: center; gap: 10px; min-height: 44px; font-size: 14px"><input type="checkbox" style="width: 20px; height: 20px"> 복구 코드를 적어 두었습니다</label>
<a href="Login.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 15px; font-weight: 500">확인하고 로그인 화면으로</a>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">로그인은 신청한 IP의 PC에서 역할에 맞는 화면(장비 접속 9443, 관리 콘솔 9444)으로 합니다. 복구 코드를 다 썼거나 잃어버렸다면 보안 관리자에게 알려 주세요.</p>""",787)

# ---- Network
body=stats([('허용된 접속 IP','4','계정마다 1개 · 그 밖은 모두 차단'),('적용 대기','3','승인 대기 2 · 활성화 대기 1'),('방화벽 동기화','3 / 3 노드','마지막 적용 12-24 09:13'),('차단된 접속 시도','7','오늘 · 포트 9443과 9444')])
body+=sec('접속 창구 분리',table([('창구',12,L),('포트',8,L),('닿을 수 있는 곳',20,L),('하는 일',36,L),('인증',24,L)],[
 ['포털',mono('8443'),'사내망 전체','계정 신청, 이메일 인증, 계정 활성화, 내 보안 설정, 접속 IP 변경 신청. 장비와 키 정보는 보이지 않습니다.','신청은 이메일 인증번호 · 내 설정은 로그인'],
 ['장비 접속',mono('9443'),'장비 사용자 역할이 있는 계정의 IP만','접속 대상 목록, SSH와 웹 세션, 접속과 명령 요청, 내 요청의 진행 상황','이메일 + 비밀번호, 그리고 OTP + 이메일 인증번호'],
 ['관리 콘솔',mono('9444'),'관리 역할이나 결재 권한이 있는 계정의 IP만','결재, 모니터링, 세션 기록, 접근 정책, 금고, 보안 점검, 로그 점검, 사용자, 키, 서버 상태, 감사 로그','장비 접속과 같은 로그인 · 역할에 따라 보이는 메뉴가 다름'],
 ['키 API',mono('8200'),'포털과 게이트 노드만','금고 비밀번호를 감싸고 푸는 요청, 계정 신청과 로그인 확인 요청','노드 인증서 (상호 인증)'],
 ['클러스터',mono('8201'),'키 노드끼리만','복제와 리더 선출','노드 인증서'],
 ['복구 전송',mono('8300'),'키 노드 → 복구 저장 서버','복구용 데이터 실시간 전송','노드 인증서'],
 ['메일 발송',mono('587'),'키 노드 → 회사 메일 서버 한 곳','인증번호, 활성화 코드, 통보 메일 발송. 코드가 다른 서버를 거치지 않도록 키 노드가 직접 보냅니다.','TLS · 메일 서버 인증서 확인'],
 ['릴리스 받기',mono('443'),'게이트 노드 → 릴리스 저장소 한 곳','새 버전 확인과 내려받기. 나가는 방향만 열고, 키 노드는 릴리스 저장소로 나가지 않습니다.','TLS + 릴리스 서명'],
 ['장비 쪽 연결','장비별','게이트 노드 → 장비 관리 주소','SSH와 HTTPS로 장비에 대신 접속합니다. 장비는 게이트 노드에서 오는 접속만 받도록 설정하고, 보안 점검과 로그 점검으로 확인합니다.','금고의 장비 계정'],
 ['설치 화면','로컬','서버 자신에서만','최초 관리자 등록. 설치를 마치면 닫히고 다시 열 수 없습니다.','설치 토큰'],
 ['서버 직접 접속','없음','서버실 로컬 터미널만','방화벽이나 계정이 모두 잠겼을 때의 비상 복구','키 조각 3개 · 보관자들이 함께'],
],1080),'포털, 게이트 노드(장비 접속과 관리 콘솔), 키 노드는 서로 다른 서버에서 돌립니다. 사내망 전체에 열린 포털이나 사용자가 드나드는 게이트 노드가 뚫려도 키 노드에는 닿지 않게 하기 위해서입니다. 포트 번호는 기본값이며, 포털 · 장비 접속 · 관리 콘솔의 포트는 <a href="Settings.dc.html">설정</a> 화면에서 바꿀 수 있습니다. 기본 포트 번호와 서버 구성은 가정한 값입니다.')
body+=sec('접속 허용 목록 · 포트 9443과 9444',table([('계정',13,L),('허용 IP',13,L),('열리는 창구',20,L),('상태',17,L),('적용 노드',10,L),('바뀐 시각',13,L),('동작',14,Rr)],[
 [mono('jung.ciso'),mono('10.20.1.11'),'관리 콘솔',chip('적용됨'),'3 / 3',mono('03-01 10:00'),btn('제거','r')],
 [mono('park.sec'),mono('10.20.1.30'),'관리 콘솔',chip('적용됨'),'3 / 3',mono('03-01 10:00'),btn('제거','r')],
 [mono('kim.storage'),mono('10.20.1.15'),'장비 접속 · 관리 콘솔',chip('적용됨'),'3 / 3',mono('09-01 14:20'),btn('제거','r')],
 [mono('oh.san'),mono('10.20.1.22'),'장비 접속',chip('적용됨'),'3 / 3',mono('11-03 09:40'),btn('제거','r')],
 [mono('lee.san'),mono('10.20.3.40'),'관리 콘솔',chip('제거됨 · 부서 이동','n'),'0 / 3',mono('12-19 17:30'),'<br>'],
 [mono('choi.new'),mono('10.20.1.18'),'관리 콘솔',chip('활성화 대기','n'),'0 / 3',mono('12-20 10:12'),'<br>'],
 [mono('han.dr'),mono('10.20.2.31'),'관리 콘솔',chip('승인 대기','a'),'0 / 3',mono('12-24 09:20'),'<br>'],
 [mono('yoon.audit'),mono('10.20.1.21'),'관리 콘솔',chip('승인 대기','a'),'0 / 3',mono('12-24 10:02'),'<br>'],
],1000),'목록에 없는 주소는 두 포트에 연결조차 되지 않습니다. 장비 접속은 장비 사용자 역할이 있는 계정의 IP에만, 관리 콘솔은 관리 역할이나 결재 권한이 있는 계정의 IP에만 엽니다. 신청한 IP는 승인과 활성화가 모두 끝나야 허용되고, 계정을 잠그거나 지우면 바로 빠집니다. IP는 예시입니다.')
body+=sec('방화벽 규칙',cards([
 ('기본 정책','모두 차단','각 게이트 노드의 로컬 방화벽(nftables)에서 9443과 9444는 허용 목록의 주소만 통과'),
 ('IP 형식','고정 IP 1개','대역은 받지 않음 · 계정당 1개는 가정한 값'),
 ('변경','포털 신청 → 결재','결재자 1명이 승인하면 이전 IP를 빼고 새 IP를 넣음'),
 ('규칙 관리','시스템이 생성','서버에서 손으로 고친 규칙은 다음 동기화 때 되돌리고 알림'),
 ('접근 정책과의 관계','두 번 확인','방화벽을 지난 뒤에도 접근 정책의 허용 IP와 시간대를 장비마다 다시 확인')],220))
body+=sec('주의할 점',cards([
 ('IP는 본인 확인이 아님','로그인 인증은 그대로','같은 주소를 다른 사람이 쓸 수 있으므로 방화벽은 문을 하나 더하는 것일 뿐입니다'),
 ('유동 IP · 공용 주소','신청 불가','주소가 바뀌는 PC나 여러 사람이 함께 나가는 주소는 허용하지 않습니다'),
 ('모두 잠겼을 때','로컬 터미널에서 복구','허용 목록이 잘못돼 아무도 못 들어오면 키 조각 보관자 3명이 키 노드 서버에서 되돌립니다')]))
P.append(page('Network','접속 분리와 방화벽','접속 분리 · 방화벽','계정을 다루는 포털, 장비에 접속하는 화면, 관리 콘솔을 서로 다른 포트와 서버로 나누고, 장비 접속 화면과 관리 콘솔은 승인된 IP에서만 열립니다.',body,2247))
# ---- Recovery
body=stats([('복구 저장 서버','연결됨','kms-rec-01 · [다른 전산실 위치]'),('전송 지연','0.4초','변경이 생기는 즉시 전송'),('마지막 전체 스냅샷','12-24 02:00','하루 1회 · 이후는 변경 기록'),('마지막 복구 훈련','[훈련 일자]','분기 1회 권장')])
body+=sec('실시간으로 보내는 데이터',table([('데이터',20,L),('내용',38,L),('전송',22,L),('상태',20,L)],[
 ['키 저장소','루트 키로 감싼 용도별 키와 모든 버전','완료 확인 뒤 처리 (동기)',chip('정상')],
 ['정책 · 호출자','호출자 목록, 쓸 수 있는 키, 속도 제한, 승인 묶기 설정','즉시',chip('정상')],
 ['계정 · 역할 · 방화벽','사용자 계정, 역할, 결재 권한, 비밀번호 해시, 허용 IP 목록, 신청과 결재 기록','즉시',chip('정상')],
 ['금고 · 접근 정책','암호화된 장비 계정 비밀번호, 접근 정책, 명령어 통제 규칙, 장비 ACL 기준','즉시',chip('정상')],
 ['세션 녹화','SSH 기록과 웹 세션 영상 · 용량이 커서 따로 보냄','세션이 끝난 뒤 · [저장 위치 미정]',chip('정상')],
 ['CA · 폐기 목록','감싼 상태의 중간 CA 키, 발급 기록, 인증서 폐기 목록','즉시',chip('정상')],
 ['감사 로그','해시 체인으로 묶인 모든 요청 기록과 설정 변경 이력','즉시',chip('정상')],
 ['설치 정보','노드 설정, 버전, 설치에 필요한 파일 목록','바뀔 때',chip('정상')],
],1000),'키를 만들거나 회전하는 작업은 복구 저장 서버가 받았다고 확인해야 완료됩니다. 새 키 버전이 저장되기 전에 서버가 죽으면 그 키로 감싼 데이터를 영영 풀 수 없기 때문입니다. 나머지는 요청을 먼저 처리하고 바로 뒤따라 보냅니다.')
body+=sec('보내지 않는 것 · 안전 장치',cards([
 ('루트 키 · 키 조각','보내지 않음','복구 저장 서버는 암호문만 갖고 있어 혼자서는 아무것도 풀 수 없습니다'),
 ('지우기 · 고치기','불가','추가만 되는 저장소라 키 노드가 장악돼도 지난 기록을 지울 수 없습니다 · [보존 기간]'),
 ('연결이 끊기면','쌓아 두고 다시 전송','풀기 요청은 계속 처리하고 30초가 넘으면 알림 · 키 생성과 회전은 멈춤'),
 ('전송 구간','노드 인증서 · 포트 8300','키 노드에서 저장 서버 쪽으로만 연결하고 반대 방향은 막습니다')]),'30초는 가정한 값입니다.')
body+=sec('서버가 죽었을 때',table([('상황',18,L),('복구 방법',44,L),('복구 저장 서버',14,L),('잃는 데이터',24,L)],[
 ['키 노드 1대 고장','새 서버에 설치해 클러스터에 넣으면 남은 노드에서 자동으로 복제됩니다.','쓰지 않음','없음'],
 ['주 리전 3대 모두 고장','대기 복제본(kms-us-01)을 승격합니다. 상태 화면의 승격 절차를 따릅니다.','쓰지 않음','키는 없음 · 그 밖은 복제 지연만큼'],
 ['키 노드 전부 손실','새 서버에 설치한 뒤 복구 저장 서버에서 복원합니다. 아래 절차를 따릅니다.','사용','키는 없음 · 그 밖은 전송 지연만큼'],
 ['복구 저장 서버 고장','키 노드는 계속 동작합니다. 새 저장 서버를 세우고 전체 스냅샷부터 다시 보냅니다.','다시 구축','없음'],
 ['게이트 노드 1대 고장','남은 두 대로 계속 접속합니다. 그 노드에서 진행 중이던 세션은 끊기고, 새로 설치하면 정책과 방화벽 허용 목록을 키 노드에서 다시 받습니다.','쓰지 않음','진행 중이던 세션'],
 ['포털 서버 고장','계정 신청, 활성화, IP 변경 신청만 멈춥니다. 장비 접속과 관리 콘솔은 계속 동작합니다.','쓰지 않음','이메일 인증 전의 신청'],
],1000))
steps=''.join(f'<li style="font-size: 14px; line-height: 1.7; color: #374151">{t}</li>' for t in ['새 서버에 키 노드를 설치합니다. 설치 정보와 노드 설정은 복구 저장 서버에서 내려받습니다.','최신 전체 스냅샷과 그 뒤의 변경 기록을 받아 해시 체인을 검증합니다.','키 조각 보유자 3명이 조각을 제출해 봉인을 해제합니다. 조각이 없으면 복원한 데이터는 열리지 않습니다.','노드 인증서를 다시 발급하고, 방화벽 허용 목록과 호출자 정책을 다시 적용합니다.','게이트 노드가 새 키 노드로 풀기 요청을 보낼 수 있는지 확인한 뒤 서비스를 엽니다.'])
body+=sec('복구 저장 서버에서 복원하는 절차',f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 12px"><ol style="margin: 0; padding-left: 20px; display: flex; flex-direction: column; gap: 4px">{steps}</ol><div>{btn("복구 훈련 요청")}</div></div>','훈련으로 확인하지 않은 백업은 믿을 수 없습니다. [복구 목표 시간]은 훈련 결과로 정합니다. 대기 복제본은 바로 승격할 수 있는 키 노드이고, 복구 저장 서버는 저장만 하는 서버입니다.')
P.append(page('Recovery','실시간 복구 저장','실시간 복구 저장','서버가 죽어도 새 서버에 설치해 되살릴 수 있도록, 복원에 필요한 데이터를 변경 즉시 다른 서버에 저장합니다.',body,2010))
# ---- AclCheck
body=stats([('점검 대상 장비','5','스토리지 2 · SAN 어레이 1 · FC 스위치 2'),('마지막 점검','12-24 09:30','30분마다 · 다음 10:00'),('지정 외 항목','3','장비 2대'),('알람 메일','2건 발송','12-24 02:00 · 09:30')])
body+=sec('지정한 기준',table([('장비 그룹',16,L),('관리 접속을 허용하는 출발지',30,L),('허용하는 방식',22,L),('근거',32,L)],[
 ['Isilon 운영 · DR','게이트 노드 3대 (gate-kr-01 ~ 03)','SSH, HTTPS 8080','접근 정책 "운영 스토리지 점검", "DR 장비 접근"'],
 ['SAN 어레이','게이트 노드 3대','SSH','접근 정책 "SAN 변경 작업"'],
 ['FC 스위치','게이트 노드 3대','SSH','접근 정책 "SAN 변경 작업"'],
 ['공통 예외','[모니터링 서버 주소]','SNMP 읽기 전용','예외 등록 · 결재자 2명 승인'],
],1000),'사용자 PC의 주소는 장비 ACL에 넣지 않습니다. 사용자는 게이트 노드를 거쳐서만 장비에 닿아야 하므로, 장비에는 게이트 노드와 등록한 예외만 남아야 합니다. 기준은 접근 정책과 예외 목록에서 자동으로 만들어집니다.')
body+=sec('점검 결과',table([('장비',16,L),('종류',14,L),('수집 방식',20,L),('수집 시각',14,L),('결과',18,L),('지정 외',8,L),('동작',10,Rr)],[
 [mono('isilon-prod-01'),'Isilon (OneFS)','읽기 전용 계정 · SSH',mono('12-24 09:30'),chip('기준과 일치'),'0','<br>'],
 [mono('isilon-dr-01'),'Isilon (OneFS)','읽기 전용 계정 · SSH',mono('12-24 09:30'),chip('기준과 일치'),'0','<br>'],
 [mono('san-array-01'),'SAN 스토리지','읽기 전용 계정 · SSH',mono('12-24 09:30'),chip('지정 외 항목','r'),'1',btn('보기')],
 [mono('san-sw-core-a'),'FC 스위치','읽기 전용 계정 · SSH',mono('12-24 09:30'),chip('지정 외 항목','r'),'2',btn('보기')],
 [mono('san-sw-core-b'),'FC 스위치','읽기 전용 계정 · SSH',mono('12-24 09:30'),chip('수집 실패 · 로그인 불가','a'),'알 수 없음',btn('재시도')],
],1000),'수집에 실패한 장비는 "일치"로 치지 않고 따로 알립니다. san-sw-core-b는 금고의 비밀번호 변경 실패와 같은 원인으로 보입니다.')
body+=sec('지정 외 항목',table([('장비',13,L),('장비에서 발견된 설정',25,L),('지정한 기준',17,L),('종류',11,L),('처음 발견',10,L),('알람 메일',8,L),('동작',16,Rr)],[
 [mono('san-sw-core-a'),'관리 접속 허용 주소에 '+mono('10.20.3.0/24')+' 추가됨','게이트 노드 3대만','허용 IP 추가',mono('12-24 09:30'),chip('발송됨'),'<span style="display: inline-flex; gap: 8px">'+btn('조사')+btn('예외 등록')+'</span>'],
 [mono('san-sw-core-a'),'telnet 접속이 켜져 있음','SSH만','접근 방식 추가',mono('12-24 09:30'),chip('발송됨'),'<span style="display: inline-flex; gap: 8px">'+btn('조사')+btn('예외 등록')+'</span>'],
 [mono('san-array-01'),'허용 호스트에 벤더 주소 '+mono('10.30.9.5')+' 가 남아 있음','작업이 끝나면 삭제','만료된 허용',mono('12-24 02:00'),chip('발송됨'),'<span style="display: inline-flex; gap: 8px">'+btn('조사')+btn('예외 등록')+'</span>'],
],1120),'san-sw-core-a의 추가된 대역은 모니터링 화면의 우회 접속 경보(출발지 10.20.3.77)와 같은 대역이고, 그 접속은 <a href="LogCheck.dc.html">로그 점검</a>에서 볼 수 있습니다. 이 시스템은 장비 설정을 스스로 고치지 않고 알리기만 합니다. 고치는 일은 승인된 세션에서 사람이 하고, 다음 점검에서 사라졌는지 확인합니다. 예외 등록은 결재자 2명의 승인이 필요하고 <a href="Requests.dc.html">계정 · 권한 결재</a> 화면에서 처리합니다.')
am=mail('보안 점검 알람','보안 관리자 · 감사자','[the DVC Gate KMS] 장비 ACL에서 지정하지 않은 설정이 발견됐습니다',['점검 시각: 12-24 09:30','san-sw-core-a · 지정 외 항목 2건 (허용 IP 추가 1, 접근 방식 추가 1)','san-array-01 · 지정 외 항목 1건 (만료된 허용 1)','관리 콘솔의 "보안 점검" 화면에서 내용을 확인하고 조사하거나 예외로 등록해 주세요.'],'<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">발견된 IP와 설정 값은 메일에 싣지 않고 콘솔에서만 보여 줍니다.</p>')
body+=sec('알람 메일',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px">{am}'+cards([
 ('보내는 때','처음 발견한 즉시','해결되거나 예외로 등록될 때까지 하루 1번 다시 보냄'),
 ('받는 사람','보안 관리자 · 감사자','받는 사람은 알림 규칙에서 바꿀 수 있고 SIEM에도 함께 보냄'),
 ('수집 실패','따로 알림','점검을 못 한 장비도 메일로 알려 빈틈을 숨기지 않음')],200)+'</div>')
body+=sec('점검 방식',cards([
 ('주기','30분마다 + 지금 점검','세션이 끝난 직후에도 그 장비를 한 번 더 점검 · 30분은 가정한 값'),
 ('수집 계정','금고의 읽기 전용 계정','설정을 바꿀 수 없는 계정으로 목록만 읽음'),
 ('비교하는 것','허용 IP · 관리 서비스 · 로컬 계정','로컬 계정은 금고의 미관리 계정 탐지와 같은 수집 결과를 사용'),
 ('장비별 명령','[장비와 OS 버전별 확정 필요]','Isilon, SAN 어레이, FC 스위치마다 ACL을 읽는 명령이 다름')],220))
P.append(page('AclCheck','보안 점검 · 장비 ACL','보안 점검 · 장비 ACL','스토리지와 SAN 스위치의 접근 허용 설정을 주기적으로 읽어 와, 여기서 지정한 IP와 접근 정책 밖의 설정이 있으면 메일로 알립니다.',body,2100))
# ======== screens taken over from the gateway mockup
GW=os.path.join(os.path.dirname(os.path.abspath(__file__)),'gw')
def gsrc(f,edits=()):
    t=open(os.path.join(GW,f+'.dc.html'),encoding='utf-8').read()
    for a,b in [('Storage Gate','the DVC Gate KMS'),('href="Main.dc.html"','href="Targets.dc.html"'),('href="Audit.dc.html"','href="Sessions.dc.html"'),('href="Approvals.dc.html"','href="MyRequests.dc.html"'),('href="MfaAdmin.dc.html"','href="Admins.dc.html"'),('lee.san','oh.san'),
                ('게이트웨이 서버','게이트 노드'),('게이트웨이','게이트 노드'),('2인 승인','결재자 2명 승인'),('보안 담당자','보안 관리자')]:
        t=t.replace(a,b)
    for a,b in edits:
        n=1
        if isinstance(a,tuple): a,n=a
        assert t.count(a)==n,(f,a[:50],t.count(a)); t=t.replace(a,b)
    return t
def gput(src,name,title,edits=(),h=None,add=''):
    t=gsrc(src,edits)
    h0=int(re.search(r'"height":(\d+)',t).group(1))
    if add:
        i=t.rindex('</div>\n</x-dc>'); t=t[:i]+add+'\n'+t[i:]
    if h: t=t.replace(f'"height":{h0}',f'"height":{h}')
    open(os.path.join(R,name+'.dc.html'),'w').write(t); P.append((name,title,h or h0))
def gpage(src,name,title,h,edits=(),add=''):
    t=gsrc(src,edits)
    a=t.index('</helmet>\n')+len('</helmet>\n'); b=t.rindex('</div>\n</x-dc>')
    inner=t[a:b]
    h1=re.search(r'<h1[^>]*>(.*?)</h1>',inner).group(1); lead=re.search(r'<p[^>]*>(.*?)</p>',inner).group(1)
    i=inner.index('</p>\n</div>\n')+len('</p>\n</div>\n')
    P.append(page(name,title,h1,lead,inner[i:]+add,h))
navl='<a href="{}" style="display: block; padding: 12px; border-radius: 8px; color: #D1D5DB; font-size: 15px">{}</a>\n'
gput('Main','Targets','접속 대상 목록',[
 (navl.format('Sessions.dc.html','세션 기록'),''),
 (navl.format('Sessions.dc.html','감사 로그'),''),
 (navl.format('MyRequests.dc.html','승인 요청'),navl.format('MyRequests.dc.html','내 요청')),
 ('<div style="font-size: 28px; font-weight: 700; margin-top: 4px">1</div>\n<div style="font-size: 13px; color: #4B5563; margin-top: 4px">san-sw-core-a · 2차 승인자 확인 중</div>','<div style="font-size: 28px; font-weight: 700; margin-top: 4px">2</div>\n<div style="font-size: 13px; color: #4B5563; margin-top: 4px">san-sw-core-a 접속 1 / 2 · 명령 1건 0 / 2</div>'),
 (navl.format('Monitor.dc.html','실시간 모니터링'),navl.format('Monitor.dc.html','관리 콘솔 · 9444')),
 (navl.format('Policy.dc.html','접근 정책 · 명령어 통제'),''),
 (navl.format('Vault.dc.html','계정 · 비밀번호 금고'),''),
 (navl.format('Admins.dc.html','사용자 · MFA 관리'),''),
 ('">내 보안 설정</a>','">내 보안 설정 · 포털</a>'),
 ('<div>운영자 · MFA 인증됨</div>','<div>장비 사용자 · OTP와 이메일 인증됨</div>'),
 ('padding: 0 12px 20px">the DVC Gate KMS</div>','padding: 0 12px 4px">the DVC Gate KMS</div>\n<div style="font-size: 13px; color: #D1D5DB; padding: 0 12px 16px">장비 접속 · 포트 9443</div>')])
gput('StepUp','StepUp','접속 전 OTP 재인증')
gput('Terminal','Terminal','웹 터미널 세션 (SSH)')
gput('WebSession','WebSession','웹 콘솔 세션 (HTTPS)')
ab='<span style="display: inline-flex; gap: 8px">'+btn('승인')+btn('반려','r')+'</span>'
# requester view, device access
body=sec('내가 올린 요청',table([('번호',8,L),('대상',15,L),('요청 내용 · 사유',31,L),('접수 메일',10,L),('승인 현황',15,L),('요청 · 만료',21,L)],[
 [mono('#217'),mono('san-sw-core-a'),'SSH 접속 2시간 · 조닝 변경 CHG-1191',chip('발송됨'),chip('1 / 2 · park.sec','a'),'09:12 요청 · 24시간 뒤 자동 취소'],
 [mono('#218'),mono('isilon-prod-01'),'스냅샷 일괄 삭제 명령 실행 · 사유 미입력',chip('발송됨'),chip('0 / 2','n'),'09:15 요청 · 24시간 뒤 자동 취소'],
],1000)+table([('결재자',12,L),('역할',24,L),('이메일',28,L),('전화번호',16,L),('#217',10,L),('#218',10,L)],[
 ['정○○','감사자',mono('jung.ciso@[회사 도메인]'),'[전화번호]',chip('대기','n'),chip('대기','n')],
 ['박○○','보안 관리자 · 키 관리자',mono('park.sec@[회사 도메인]'),'[전화번호]',chip('승인'),chip('대기','n')],
],1000),'요청하면 접수 완료 메일이 오고, 그 메일과 이 화면에 결재자의 이름, 이메일, 전화번호가 나옵니다. 결재 권한 보유자 3명 중 요청자 본인은 빠지므로, 지금은 남은 2명이 모두 승인해야 합니다. 결재자는 관리 콘솔의 접속 승인 화면에서 처리합니다. 사유를 적지 않은 요청은 반려될 수 있습니다.')
body+=sec('지난 요청',table([('번호',8,L),('대상',16,L),('요청 내용 · 사유',36,L),('결재자',22,L),('결과',18,L)],[
 [mono('#215'),mono('isilon-dr-01'),'SSH 접속 · 사유 미입력',mono('park.sec'),chip('반려','r')],
 [mono('#214'),mono('isilon-prod-01'),'녹화 파일 내려받기 · 감사 대응',mono('park.sec')+' · '+mono('jung.ciso'),chip('승인 · 완료')],
],1000),'승인된 접근은 정해진 시간이 지나면 자동으로 회수됩니다.')
zpage('MyRequests','내 요청 · 접속과 명령','내 요청','승인이 필요한 장비 접속과 명령을 요청한 뒤 진행 상황을 봅니다. 누가 결재하는지와 그 연락처를 함께 보여 줍니다.',body,900)
# approver view, console
body=stats([('결재 대기','3','내가 결재할 것 1 · 내가 올린 것 2'),('필요한 승인','결재자 2명','접속과 명령 모두 · 가정한 값'),('만료','24시간','결재되지 않으면 자동 취소'),('결재 권한 보유자','3명','요청자 본인은 제외')])
body+=sec('내가 결재할 요청',table([('번호',8,L),('요청자',12,L),('대상',16,L),('요청 내용 · 사유',30,L),('승인 현황',14,L),('동작',20,Rr)],[
 [mono('#219'),mono('oh.san'),mono('isilon-prod-01')+' WebUI','스냅샷 삭제 요청 · 용량 점검 CHG-1188',chip('0 / 2','n'),ab],
],1000),'요청은 결재 권한이 있는 사람 전원에게 가고, 요청자 본인은 자기 요청을 승인할 수 없습니다. 그래서 내가 올린 #217과 #218은 이 목록에 나오지 않습니다. 승인할 때 OTP로 다시 인증하고, 한 명이라도 반려하면 요청은 끝납니다.')
body+=sec('처리된 요청',table([('번호',8,L),('요청자',12,L),('대상',16,L),('요청 내용 · 사유',30,L),('결재자',18,L),('결과',16,L)],[
 [mono('#220'),mono('oh.san'),mono('san-array-01'),'SSH 접속 1시간 · LUN 확인 CHG-1193',mono('park.sec')+' · '+mono('jung.ciso'),chip('승인 · 사용 중')],
 [mono('#216'),mono('oh.san'),mono('san-array-01'),'SSH 접속 1시간 · LUN 증설 CHG-1190',mono('park.sec')+' · '+mono('jung.ciso'),chip('승인 · 만료됨','n')],
 [mono('#215'),mono('kim.storage'),mono('isilon-dr-01'),'SSH 접속 · 사유 미입력',mono('park.sec'),chip('반려','r')],
 [mono('#214'),mono('kim.storage'),mono('isilon-prod-01'),'녹화 파일 내려받기 · 감사 대응',mono('park.sec')+' · '+mono('jung.ciso'),chip('승인 · 완료')],
],1000),'승인된 접근은 정해진 시간이 지나면 자동으로 회수됩니다. 요청자는 장비 접속 화면의 내 요청에서 진행 상황과 결재자 연락처를 봅니다.')
P.append(page('AccessApprovals','접속 · 명령 결재','접속 승인','민감한 장비 접속과 파괴적인 명령은 결재 권한이 있는 사람 2명의 승인을 받아야 실행됩니다. 결재자는 감사자처럼 장비 접속 화면에 들어오지 않는 사람도 있으므로, 결재는 관리 콘솔에서 합니다.',body,960))
# session log, console: search and export
st=gsrc('Audit')
banner=re.search(r'<div style="display: flex; align-items: center; gap: 10px; padding: 12px 16px; background: #DCFCE7[^\n]*</div>',st).group(0)
def lab(i,l,x,hint=''):
    h2=f'<span style="font-size: 12px; color: #4B5563">{hint}</span>' if hint else ''
    return f'<div style="display: flex; flex-direction: column; gap: 6px; min-width: 0"><label for="{i}" style="font-size: 13px; font-weight: 500">{l}</label>{x}{h2}</div>'
def sel(i,opts,cur=0):
    o=''.join(f'<option{" selected" if k==cur else ""}>{v}</option>' for k,v in enumerate(opts))
    return f'<select id="{i}" style="{inp}; background: #FFFFFF">{o}</select>'
def tin(i,typ='text',ph='',val=''):
    v=f' value="{val}"' if val else ''
    return f'<input id="{i}" type="{typ}" placeholder="{ph}"{v} style="{inp}; background: #FFFFFF">'
pb='height: 44px; padding: 0 20px; border-radius: 8px; border: 1px solid #1D4ED8; background: #1D4ED8; color: #FFFFFF; font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap'
def sech(title,count='',right=''):
    c=f'<span style="font-size: 13px; color: #4B5563">{count}</span>' if count else ''
    return f'<div style="display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap"><div style="display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap"><h2 style="margin: 0; font-size: 18px; font-weight: 700">{title}</h2>{c}</div>{right}</div>'
def secx(head,body,note=''):
    n=f'<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">{note}</p>' if note else ''
    return f'<section style="display: flex; flex-direction: column; gap: 12px">{head}{body}{n}</section>'
card='background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px'
DEV=['모든 장비','isilon-prod-01','isilon-prod-01 WebUI','isilon-dr-01','san-array-01','san-sw-core-a','san-sw-core-b']
flt=f'<div role="search" aria-label="기록 검색" style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: 1fr 1.1fr 0.8fr 1fr 1fr 1.4fr; gap: 16px; align-items: start">'
flt+=lab('q-user','사용자',tin('q-user',ph='계정 이름'))+lab('q-dev','장비',sel('q-dev',DEV))+lab('q-how','방식',sel('q-how',['전체','SSH','HTTPS']))
flt+=lab('q-from','시작일',tin('q-from','date',val='2026-12-18'))+lab('q-to','종료일',tin('q-to','date',val='2026-12-24'))+lab('q-text','검색어',tin('q-text',ph='사유, 변경 번호, 내용'))
flt+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">검색</button>'+btn('조건 지우기')+'<span style="font-size: 13px; color: #4B5563">조건은 아래 두 목록에 함께 적용됩니다. 기본은 최근 7일이고, 보존 기간 [보존 기간] 안의 기록만 찾을 수 있습니다.</span></div></div>'
more='<div style="display: flex; justify-content: center">'+btn('더 보기')+'</div>'
ing=chip('녹화 중','r')
body=banner+secx(sech('검색 조건'),flt)
body+=secx(sech('세션 기록','조건에 맞는 세션 32건 · 최근 6건 표시',btn('내보내기 (CSV)')),table([('시작',10,L),('종료',8,L),('사용자',10,L),('접속 IP',10,L),('장비',17,L),('방식',7,L),('길이',8,L),('사유 · 승인',22,L),('녹화',8,Rr)],[
 [mono('12-24 09:11'),'진행 중','oh.san',mono('10.20.1.22'),'san-array-01','SSH','—','LUN 확인 CHG-1193 · 승인 park.sec · jung.ciso',ing],
 [mono('12-24 09:02'),'진행 중','kim.storage',mono('10.20.1.15'),'isilon-prod-01','SSH','—','정기 점검 CHG-1182',ing],
 [mono('12-24 08:54'),'진행 중','oh.san',mono('10.20.1.22'),'isilon-prod-01 WebUI','HTTPS','—','용량 점검 CHG-1188',ing],
 [mono('12-23 18:42'),mono('19:13'),'kim.storage',mono('10.20.1.15'),'isilon-prod-01','SSH',mono('00:31:10'),'CHG-1179',btn('재생')],
 [mono('12-23 14:05'),mono('14:13'),'oh.san',mono('10.20.1.22'),'san-array-01','SSH',mono('00:08:54'),'LUN 증설 CHG-1190 · 승인 park.sec · jung.ciso',btn('재생')],
 [mono('12-22 16:17'),mono('16:31'),'oh.san',mono('10.20.1.22'),'san-sw-core-a','SSH',mono('00:14:02'),'조닝 변경 · 승인 park.sec · jung.ciso',btn('재생')],
],1100)+more,'내보내기는 지금 조건에 맞는 기록 전체를 CSV 파일로 만듭니다. 녹화는 들어가지 않습니다. 내보낼 때 OTP로 다시 인증하고, 누가 어떤 조건으로 몇 건을 내보냈는지 접속 감사 로그에 남습니다. 녹화 파일을 내려받으려면 결재자 2명의 승인이 필요합니다. 게이트 노드를 거치지 않은 접속은 세션이 없어 이 목록에 나오지 않으며, <a href="LogCheck.dc.html">로그 점검</a>에서 따로 찾습니다.')
body+=secx(sech('접속 감사 로그','조건에 맞는 기록 412건 · 최근 7건 표시',btn('내보내기 (CSV)')),table([('시각',13,L),('행위자',11,L),('IP',11,L),('이벤트',12,L),('내용',43,L),('결과',10,Rr)],[
 [mono('12-24 09:30:12'),'시스템','—','로그 점검','san-sw-core-a · 게이트 노드를 거치지 않은 SSH 로그인 · 알람 메일 발송',chip('경보','r')],
 [mono('12-24 09:15:31'),'kim.storage',mono('10.20.1.15'),'명령 차단','isilon-prod-01 · 스냅샷 일괄 삭제 → 승인 요청 #218',chip('차단','a')],
 [mono('12-24 09:02:44'),'kim.storage',mono('10.20.1.15'),'세션 시작','isilon-prod-01 · SSH · 호스트 키 일치',chip('정상')],
 [mono('12-24 09:02:10'),'kim.storage',mono('10.20.1.15'),'MFA 성공','OTP + 이메일 인증번호',chip('정상')],
 [mono('12-24 03:41:07'),'admin',mono('10.99.4.200'),'로그인 실패','포털 · 비상 계정은 원격 로그인 불가 · 5회 시도 · 알림 발송',chip('실패','r')],
 [mono('12-23 18:10:02'),'park.sec',mono('10.20.1.30'),'권한 변경','oh.san 에게 san-array-01 접근 부여 (만료 12-30) · 승인 jung.ciso',chip('정상')],
 [mono('12-23 17:02:40'),'jung.ciso',mono('10.20.1.11'),'기록 내보내기','세션 기록 · 12-01 ~ 12-23 · 사용자 oh.san · 41건 · CSV',chip('정상')],
],1100)+more,'감사 로그는 추가만 가능하며, 어떤 역할도 수정·삭제할 수 없습니다. 검색과 내보내기는 이 화면을 볼 수 있는 감사자와 보안 관리자만 할 수 있습니다. 녹화와 기록을 두는 디렉터리와 원격지 보관은 <a href="Settings.dc.html">설정</a> 화면에서 정합니다.')
P.append(page('Sessions','세션 기록 · 접속 감사 로그','세션 기록 · 접속 감사 로그','장비에 접속한 모든 세션의 녹화와 접속 기록입니다. 사용자, 장비, 기간으로 찾아보고 파일로 내보낼 수 있습니다. 감사자와 보안 관리자가 관리 콘솔에서 보고, 장비 사용자는 다른 사람의 기록을 볼 수 없습니다.',body,1785))
# ---- LogCheck: device login logs against gate sessions
body=stats([('점검 대상 장비','5','스토리지 2 · SAN 어레이 1 · FC 스위치 2'),('마지막 점검','12-24 09:30','30분마다 · 다음 10:00'),('허가되지 않은 접속','2','새 항목 1 · 조사 중 1'),('알람 메일','2건 발송','12-19 17:00 · 12-24 09:30')])
body+=sec('대조 기준',table([('확인하는 것',14,L),('장비 로그에서 읽는 값',22,L),('게이트 노드 기록과 비교',36,L),('어긋나면',28,L)],[
 ['출발지','로그인한 쪽의 주소','게이트 노드 3대 (gate-kr-01 ~ 03) 중 하나인지','게이트 노드를 거치지 않은 접속'],
 ['세션','로그인 · 로그아웃 시각','같은 시각에 그 장비로 연 게이트 세션이 있는지 (오차 2분 이내)','짝이 되는 세션이 없는 접속'],
 ['계정','로그인한 장비 계정','금고가 그 세션에 꺼내 준 계정인지','금고에 없는 계정 · 꺼내 주지 않은 계정'],
 ['방식','SSH · HTTPS · 콘솔 등','접근 정책이 허용한 방식인지','허용하지 않은 방식 (telnet, 직렬 콘솔 등)'],
],1000),'네 가지가 모두 맞아야 "세션과 일치"입니다. 하나라도 어긋나면 허가되지 않은 접속으로 보고 알립니다. 등록한 예외(모니터링 서버의 읽기 전용 수집)와 이 시스템이 점검하려고 한 로그인은 빼고 셉니다. 반대로 게이트 세션은 있는데 장비 로그에 흔적이 없거나, 로그가 줄거나 비는 구간이 있어도 알립니다. 2분은 가정한 값입니다.')
bad1=chip('1건','r')
body+=secx(sech('점검 결과','로그인 기록은 최근 7일',btn('지금 점검')),table([('장비',14,L),('종류',13,L),('수집 방식',17,L),('마지막 수집',12,L),('로그인 기록',12,L),('세션과 일치',11,L),('허가되지 않은 접속',13,L),('동작',8,Rr)],[
 [mono('isilon-prod-01'),'Isilon (OneFS)','읽기 전용 계정 · SSH',mono('12-24 09:30'),'21','21','0','<br>'],
 [mono('isilon-dr-01'),'Isilon (OneFS)','읽기 전용 계정 · SSH',mono('12-24 09:30'),'3','3','0','<br>'],
 [mono('san-array-01'),'SAN 스토리지','읽기 전용 계정 · SSH',mono('12-24 09:30'),'6','5',bad1,btn('보기')],
 [mono('san-sw-core-a'),'FC 스위치','읽기 전용 계정 · SSH',mono('12-24 09:30'),'4','3',bad1,btn('보기')],
 [mono('san-sw-core-b'),'FC 스위치','읽기 전용 계정 · SSH',mono('12-24 09:30'),chip('수집 실패 · 로그인 불가','a'),'알 수 없음','알 수 없음',btn('재시도')],
],1000),'세션과 일치한 32건은 <a href="Sessions.dc.html">세션 기록</a> 화면의 최근 7일 세션 32건과 같은 건수입니다. 수집에 실패한 장비는 "이상 없음"으로 치지 않고 따로 알립니다. san-sw-core-b는 보안 점검의 수집 실패와 같은 원인입니다.')
body+=sec('허가되지 않은 접속',table([('장비',12,L),('장비 로그의 로그인',14,L),('출발지',9,L),('계정',8,L),('어긋난 점',24,L),('발견',10,L),('알람 메일',8,L),('상태 · 동작',15,Rr)],[
 [mono('san-sw-core-a'),mono('12-24 09:21')+' · SSH',mono('10.20.3.77'),mono('admin'),'출발지가 게이트 노드가 아님 · 짝이 되는 세션 없음',mono('12-24 09:30'),chip('발송됨'),'<span style="display: inline-flex; gap: 8px">'+btn('조사')+btn('닫기')+'</span>'],
 [mono('san-array-01'),mono('12-19 16:40')+' · SSH',mono('10.30.9.5'),mono('support2'),'금고에 없는 계정 · 출발지가 게이트 노드가 아님',mono('12-19 17:00'),chip('발송됨'),chip('조사 중 · park.sec','a')],
],1120),'san-sw-core-a의 출발지는 <a href="AclCheck.dc.html">보안 점검</a>에서 발견된 추가 대역(10.20.3.0/24) 안의 주소이고, 모니터링 화면의 우회 접속 경보와 같은 건입니다. san-array-01의 support2는 금고의 미관리 계정 탐지에도 올라 있습니다. 이 시스템은 장비의 계정이나 설정을 스스로 바꾸지 않고 알리기만 합니다. 닫을 때는 사유를 적어야 하고, 닫은 사람과 사유가 감사 로그에 남으며 감사자에게 메일로 갑니다.')
cfg=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: 1fr 1fr 1.4fr; gap: 16px; align-items: start">'
cfg+=lab('c-int','로그를 가져오는 주기',sel('c-int',['5분마다','10분마다','15분마다','30분마다 (기본)','1시간마다'],3),'지금 30분마다 · 다음 점검 10:00')
cfg+=lab('c-skew','시각 오차 허용',sel('c-skew',['1분','2분 (기본)','5분'],1),'장비와 게이트 노드의 시계 차이')
cfg+='<div style="display: flex; flex-direction: column; gap: 6px"><span style="font-size: 13px; font-weight: 500">세션이 끝난 직후</span><label style="display: flex; align-items: center; gap: 10px; min-height: 44px; font-size: 14px"><input type="checkbox" checked style="width: 20px; height: 20px"> 그 장비를 바로 한 번 더 점검</label></div>'
cfg+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">설정 저장</button><span style="font-size: 13px; color: #4B5563">마지막 변경 없음 · 기본값 사용 중</span></div></div>'
body+=sec('점검 설정',cfg,'주기는 보안 관리자가 바꿉니다. 주기를 줄이는 변경은 바로 적용됩니다. 주기를 늘리거나 세션 종료 직후 점검을 끄는 변경은 탐지를 늦추므로 결재자 1명의 승인을 받은 뒤 적용되고, <a href="Requests.dc.html">계정 · 권한 결재</a> 화면에서 처리합니다. 누가 언제 바꿨는지는 감사 로그에 남습니다. 고를 수 있는 범위(5분 ~ 1시간)와 기본값 30분은 가정한 값입니다.')
am=mail('로그 점검 알람','보안 관리자 · 감사자','[the DVC Gate KMS] 허가되지 않은 장비 접속이 발견됐습니다',['점검 시각: 12-24 09:30','san-sw-core-a · 허가되지 않은 접속 1건 (게이트 노드를 거치지 않은 SSH 로그인)','관리 콘솔의 "로그 점검" 화면에서 내용을 확인하고 조사해 주세요.','확인을 마치면 사유를 적어 닫을 수 있고, 그 내용은 감사자에게 전달됩니다.'],'<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">출발지 주소와 계정 이름은 메일에 싣지 않고 콘솔에서만 보여 줍니다.</p>')
body+=sec('알람 메일',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px">{am}'+cards([
 ('보내는 때','처음 발견한 즉시','닫을 때까지 하루 1번 다시 보냄'),
 ('받는 사람','보안 관리자 · 감사자','받는 사람은 알림 규칙에서 바꿀 수 있고 SIEM에도 함께 보냄'),
 ('수집 실패','따로 알림','로그를 못 가져온 장비도 메일로 알려 빈틈을 숨기지 않음')],200)+'</div>')
body+=sec('점검 방식과 한계',cards([
 ('수집 계정','금고의 읽기 전용 계정','보안 점검과 같은 계정으로 읽기만 하고, 로그를 지울 수 없음'),
 ('읽는 로그','[장비와 OS 버전별 확정 필요]','Isilon, SAN 어레이, FC 스위치마다 로그인 기록을 읽는 방법이 다름'),
 ('시계','시각 동기화 필요','장비와 게이트 노드의 시계가 어긋나면 정상 접속도 어긋나 보여서 오차를 허용함'),
 ('한계','로그를 지운 접속','관리자 권한으로 들어와 로그를 지우면 놓칠 수 있음 · 실시간 전송(syslog)을 더할지는 아직 정하지 않음')],220))
P.append(page('LogCheck','장비 로그 점검 · 허가되지 않은 접속','로그 점검 · 허가되지 않은 접속','장비에 남은 로그인 기록을 주기적으로 가져와 게이트 노드의 세션 기록과 대조합니다. 짝이 맞지 않는 로그인은 허가되지 않은 접속으로 보고 메일로 알립니다.',body,2365))
# ---- Settings: ports, storage directories, remote archive
def ro(v):
    return f'<div style="display: flex; align-items: center; height: 44px; padding: 0 12px; border: 1px solid #DFE3EA; border-radius: 8px; background: #F3F4F6; font-family: ui-monospace, Menlo, monospace; font-size: 13px; color: #374151">{v}</div>'
def chk(l,on=True):
    c=' checked' if on else ''
    return f'<label style="display: flex; align-items: center; gap: 10px; min-height: 44px; font-size: 14px"><input type="checkbox"{c} style="width: 20px; height: 20px"> {l}</label>'
body=stats([('서비스 포트','9443','장비 접속 · 기본값 사용 중'),('관리 포트','9444','관리 콘솔 · 기본값 사용 중'),('세션 녹화 저장 공간','412 GB','2 TB 중 21% 사용'),('원격지 보관','정상','마지막 전송 12-24 09:25 · 밀린 것 없음')])
cfg=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; align-items: start">'
cfg+=lab('p-svc','서비스 포트 · 장비 접속',tin('p-svc','number',val='9443'),'장비 사용자가 접속하는 포트 · 기본 9443')
cfg+=lab('p-adm','관리 포트 · 관리 콘솔',tin('p-adm','number',val='9444'),'결재와 관리를 하는 포트 · 기본 9444')
cfg+=lab('p-por','포털 포트',tin('p-por','number',val='8443'),'계정 신청과 내 설정 · 기본 8443')
cfg+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">포트 변경 요청</button><span style="font-size: 13px; color: #4B5563">1024 ~ 65535 사이에서 서로 다른 번호 · 아래 내부 포트와 겹칠 수 없음</span></div></div>'
body+=sec('접속 포트',cfg+table([('내부 포트',20,L),('번호',12,L),('쓰는 곳',36,L),('바꾸는 방법',32,L)],[
 ['키 API',mono('8200'),'게이트 노드 → 키 노드','키 노드의 설정 파일 (listen) · 화면에서는 보기만'],
 ['클러스터',mono('8201'),'키 노드끼리','키 노드의 설정 파일 · 화면에서는 보기만'],
 ['복구 전송',mono('8300'),'키 노드 → 복구 저장 서버','키 노드의 설정 파일 · 화면에서는 보기만'],
],1000),'포트는 운영자가 요청하고 결재자 1명이 승인한 뒤, 정한 시각에 게이트 노드 3대와 포털에서 방화벽 규칙과 함께 바뀝니다. 진행 중인 세션은 끝날 때까지 이어지고 새 접속부터 새 포트를 씁니다. 바꾼 뒤 10분 안에 새 포트로 로그인한 사람이 없으면 이전 포트로 되돌려, 잘못된 번호 때문에 아무도 못 들어오는 일을 막습니다. 바뀐 포트는 사용자에게 메일로 알립니다. 포털 포트까지 바꿀 수 있게 한 것과 10분은 가정한 값입니다.')
body+=sec('저장 위치',table([('데이터',20,L),('저장하는 서버',15,L),('디렉터리',31,L),('사용량',13,L),('보존',12,L),('바꾸는 곳',9,Rr)],[
 ['세션 녹화','게이트 노드 3대',tin('d-rec',val='/data/dvc-gate/recordings'),'412 GB / 2 TB','[보존 기간]',chip('이 화면','i')],
 ['세션 기록 · 접속 감사 로그','게이트 노드 3대',tin('d-aud',val='/data/dvc-gate/audit'),'3.1 GB / 200 GB','[보존 기간]',chip('이 화면','i')],
 ['내보내기 파일 (CSV)','게이트 노드 3대',tin('d-exp',val='/data/dvc-gate/export'),'12 MB','24시간 뒤 삭제',chip('이 화면','i')],
 ['키 감사 로그','키 노드 3대',ro('/var/log/dvc-kms'),'0.4 GB / 50 GB','[보존 기간]',chip('설정 파일','n')],
 ['키 저장 파일','키 노드 3대',ro('/var/lib/dvc-kms'),'0.1 GB / 50 GB','삭제 안 함',chip('설정 파일','n')],
],1100)+f'<div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">저장 위치 변경 요청</button><span style="font-size: 13px; color: #4B5563">절대 경로만 · 서로 다른 디렉터리 · 서비스 계정만 읽고 쓸 수 있어야 함</span></div>','디렉터리를 바꾸면 결재자 1명 승인 뒤, 기존 데이터를 새 위치로 옮기고 해시가 같은지 확인한 다음에 전환합니다. 옮기는 동안에도 녹화와 기록은 끊기지 않습니다. 새 위치의 여유 공간이 모자라거나 권한이 맞지 않으면 바꾸지 않고 알려 줍니다. 키 노드의 두 디렉터리는 키 노드의 설정 파일(audit_dir, data_dir)에서 정하고 여기서는 보기만 합니다. 어느 서버에 저장하는지와 24시간은 가정한 값입니다.')
arc=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; align-items: start">'
arc+=lab('r-how','전송 방식',sel('r-how',['rsync (SSH 위에서)','SFTP (SSH)','사용 안 함'],0),'둘 다 SSH로 암호화해서 보냄')
arc+=lab('r-host','원격지 주소',tin('r-host',val='archive-nas.[회사 도메인]'),'스토리지나 백업 서버의 주소')
arc+=lab('r-port','원격지 포트',tin('r-port','number',val='22'),'SSH 포트 · 기본 22')
arc+=lab('r-user','원격 계정',tin('r-user',val='dvc-archive'),'추가만 할 수 있는 계정을 권장')
arc+=lab('r-dir','원격 디렉터리',tin('r-dir',val='/archive/dvc-gate'),'이 아래에 서버 이름과 날짜별로 저장')
arc+=lab('r-auth','인증',sel('r-auth',['SSH 키 · 금고에 보관 (권장)','비밀번호 · 금고에 보관'],0),'키와 비밀번호는 화면에 보이지 않음')
arc+=lab('r-int','전송 주기',sel('r-int',['파일이 닫힐 때마다','5분마다','15분마다 (기본)','1시간마다','하루 1번 · 02:00'],2),'지금 15분마다 · 다음 전송 09:40')
arc+=lab('r-bw','전송 속도 제한',sel('r-bw',['제한 없음','50 Mbps (기본)','10 Mbps'],1),'업무 시간의 회선 사용을 줄임')
arc+=lab('r-fp','원격지 호스트 키',ro('SHA256:[지문] · 12-01 등록'),'처음 연결할 때 사람이 확인해 등록')
arc+='</div><div style="display: flex; flex-direction: column; gap: 6px"><span style="font-size: 13px; font-weight: 500">보낼 데이터</span><div style="display: flex; gap: 24px; flex-wrap: wrap">'+chk('세션 녹화')+chk('세션 기록 · 접속 감사 로그')+chk('키 감사 로그')+'</div></div>'
arc+=f'<div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">원격지 설정 변경 요청</button>'+btn('연결 시험')+'<span style="font-size: 13px; color: #4B5563">연결 시험은 작은 파일을 보내고 다시 읽어 확인합니다.</span></div></div>'
body+=sec('원격지 보관',arc+table([('데이터',24,L),('보내는 서버',15,L),('마지막 전송',14,L),('밀린 양',11,L),('원격지 대조',16,L),('상태',20,Rr)],[
 ['세션 녹화','게이트 노드 3대',mono('12-24 09:25'),'없음','해시 일치',chip('정상')],
 ['세션 기록 · 접속 감사 로그','게이트 노드 3대',mono('12-24 09:25'),'없음','해시 일치',chip('정상')],
 ['키 감사 로그','키 노드 3대',mono('12-24 09:25'),'없음','해시 일치',chip('정상')],
],1000)+cards([
 ('원본','보존 기간까지 그대로 둠','원격지로 보낸 뒤에도 원본은 지우지 않고, 보낸 파일의 해시를 원격지에서 다시 받아 대조'),
 ('원격지 파일','이 시스템이 지우지 않음','rsync의 삭제 옵션을 쓰지 않음 · 원격 계정은 덮어쓰거나 지울 수 없게 설정하기를 권장'),
 ('전송 실패','3번 다시 시도한 뒤 알람 메일','보안 관리자와 운영자에게 알림 · 다시 연결되면 밀린 것부터 보냄'),
 ('호스트 키가 달라지면','전송을 멈추고 알림','원격지가 바뀌었거나 누가 가로채는 것일 수 있어 사람이 확인한 뒤 다시 등록')],220),
 '로그와 녹화를 이 시스템 밖에도 두면, 서버가 고장 나거나 누군가 서버 안의 기록을 지워도 원격지의 사본과 대조할 수 있습니다. rsync는 SSH 위에서만 쓰고, 암호화하지 않는 rsync 전용 포트(873)는 지원하지 않습니다. 원격지 주소나 계정을 바꾸거나 원격지 보관을 끄는 변경은 결재자 1명의 승인이 필요합니다. 주기, 속도 제한, 다시 시도하는 횟수는 가정한 값입니다.')
P.append(page('Settings','설정 · 포트 · 저장 위치 · 원격지 보관','설정','접속 포트, 데이터를 두는 디렉터리, 로그와 녹화의 원격지 보관을 정합니다. 운영자가 요청하고 결재 권한이 있는 사람이 승인하면 적용됩니다.',body,2470))
# ---- Upgrade: signed releases, checked automatically, applied one server at a time
def kv(rows):
    return '<dl style="margin: 0; display: grid; grid-template-columns: max-content 1fr; gap: 10px 20px; font-size: 14px">'+''.join(f'<dt style="color: #4B5563">{k}</dt><dd style="margin: 0">{v}</dd>' for k,v in rows)+'</dl>'
def cardt(title,inner):
    return f'<div style="{card}; display: flex; flex-direction: column; gap: 14px"><h3 style="margin: 0; font-size: 15px">{title}</h3>{inner}</div>'
body=stats([('현재 버전','v1.4.2','서버 9대 모두 같은 버전'),('새 버전','v1.5.0','12-24 03:10 발견 · 서명 확인됨'),('자동 업그레이드','켜짐','자동 확인 + 자동 적용 · 키 노드는 승인 뒤'),('다음 적용 시간대','12-25 02:00','매일 02:00 ~ 04:00')])
st='<div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; align-items: stretch">'
st+=cardt('자동 업그레이드 동작',kv([('상태',chip('자동 확인 + 자동 적용')),('다음 자동 확인',mono('12-24 10:10')),('마지막 자동 확인',mono('12-24 09:10')+' · 새 버전 v1.5.0'),('받아 오는 서버',mono('gate-kr-01'))]))
st+=cardt('최근 확인 결과',kv([('새 버전',mono('v1.5.0')),('업그레이드 가능',chip('예')),('내용','보안 수정 2건 · 기능 3건'),('크기 · 해시','48 MB · SHA-256 일치')]))
st+=cardt('릴리스 서명',kv([('정책',chip('필수 · 끌 수 없음','i')),('서명 방식','비밀번호 키 · 서명 1개 필요'),('유효 기간','90일 · '+mono('2027-03-24')+'까지'),('마지막 검증',mono('12-24 03:10')+' · '+chip('일치'))])+'<a href="Signing.dc.html" style="font-size: 14px; font-weight: 500">서명 방식과 유효 기간 설정 →</a>')
st+='</div>'
body+=sec('현재 상태',st+f'<div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">업그레이드 적용 요청</button>'+btn('새 버전 확인')+btn('이전 버전으로 되돌리기 요청','r')+'<span style="font-size: 13px; color: #4B5563">지금은 적용 시간대가 아닙니다. 요청하면 다음 시간대에 시작합니다.</span></div>','서명이 맞지 않는 릴리스는 내려받지 않고, 받은 파일도 설치하지 않습니다. 서명 확인은 어떤 권한으로도 끌 수 없습니다. 같거나 낮은 버전은 새 버전으로 보지 않습니다. 버전과 날짜는 예시입니다.')
body+=sec('적용 순서와 진행',table([('순서',6,L),('서버',15,L),('하는 일',17,L),('지금 버전',11,L),('적용 조건',29,L),('상태',22,Rr)],[
 ['1',mono('kms-portal-01'),'포털',mono('v1.4.2'),'시간대 안에서 자동',chip('대기','n')],
 ['2',mono('gate-kr-01 ~ 03'),'장비 접속 · 관리 콘솔',mono('v1.4.2'),'자동 · 한 대씩 · 진행 중인 세션이 끝난 뒤',chip('대기','n')],
 ['3',mono('kms-rec-01'),'복구 저장',mono('v1.4.2'),'자동',chip('대기','n')],
 ['4',mono('kms-us-01'),'대기 복제본',mono('v1.4.2'),'결재자 2명 승인 · 조각 3개로 봉인 해제',chip('승인 대기 0 / 2','a')],
 ['5',mono('kms-kr-02 · 03 → 01'),'키 노드 (리더는 마지막)',mono('v1.4.2'),'결재자 2명 승인 · 한 대씩 · 대마다 봉인 해제',chip('승인 대기 0 / 2','a')],
],1100)+cards([
 ('한 대씩','앞 서버가 정상이어야 다음으로','교체하고 재시작한 뒤 상태 점검을 통과해야 다음 서버로 넘어갑니다'),
 ('세션 보호','진행 중인 세션은 끊지 않음','그 게이트 노드는 새 접속만 다른 노드로 넘기고, 2시간 안에 끝나지 않으면 다음 시간대로 미루고 알립니다'),
 ('실패하면','자동으로 이전 버전으로','상태 점검에 실패하면 그 서버를 되돌리고 나머지 서버의 적용을 멈춘 뒤 알람 메일을 보냅니다'),
 ('키 노드','재시작하면 봉인됨','키 조각 3개를 다시 제출해야 열립니다. 그래서 사람이 승인하고 보유자가 준비된 때에만 진행합니다')],220),
 '키 노드는 3대 중 2대가 살아 있어야 장비 접속이 이어지므로, 한 대를 올리고 봉인을 해제해 다시 합류한 것을 확인한 뒤에 다음 대로 넘어갑니다. 업그레이드 전에 암호화 스냅샷을 새로 만듭니다. 2시간과 서버별 순서는 가정한 값입니다.')
cfg=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: flex; flex-direction: column; gap: 4px">'
cfg+=chk('자동 업그레이드 사용')
cfg+=chk('새 버전 발견 시 <b>자동 적용 + 재시작</b> (끄면 확인만 하고 수동 적용) · 포털, 게이트 노드, 복구 저장 서버에 적용')
cfg+=chk('게이트 노드가 받은 릴리스를 <b>모든 서버에 자동 배포</b> (서버마다 서명을 다시 확인)')
cfg+='</div><div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; align-items: start">'
cfg+=lab('u-url','릴리스 저장소 주소',tin('u-url',val='https://releases.[회사 도메인]/dvc-gate-kms'),'사내 미러나 배포처의 주소 · HTTPS만')
cfg+=lab('u-int','확인 주기 (분, 0 = 끔)',tin('u-int','number',val='60'),'1분 ~ 7일 · 기본 60분')
cfg+=lab('u-dir','수동 업그레이드 · 감시 폴더',tin('u-dir',val='/data/dvc-gate/upgrade'),'인터넷 없이 파일을 넣어 올릴 때')
cfg+=lab('u-from','적용 시간대 · 시작',tin('u-from','time',val='02:00'),'이 시간대에만 교체와 재시작')
cfg+=lab('u-to','적용 시간대 · 끝',tin('u-to','time',val='04:00'),'끝나면 남은 서버는 다음 날로')
cfg+=lab('u-day','적용 요일',sel('u-day',['매일','평일만','토 · 일만'],0),'업무에 지장이 적은 때')
cfg+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">설정 변경 요청</button><span style="font-size: 13px; color: #4B5563">설정을 바꾸려면 결재자 1명의 승인이 필요합니다.</span></div></div>'
body+=sec('업그레이드 설정',cfg,'새 버전 확인과 내려받기는 게이트 노드 한 대가 하고, 받은 릴리스를 내부로 나눠 줍니다. 키 노드는 릴리스 저장소로 나가지 않고 게이트 노드에서 받은 파일의 서명을 스스로 다시 확인합니다. 감시 폴더에 넣은 파일도 같은 서명 확인을 거칩니다. 확인 주기와 시간대는 가정한 값입니다.')
body+=sec('업그레이드 이력',table([('일시',15,L),('버전',16,L),('대상',20,L),('시작한 사람 · 승인자',27,L),('결과',22,Rr)],[
 [mono('12-24 03:10'),mono('v1.5.0'),'—','자동 확인',chip('새 버전 발견 · 적용 대기','a')],
 [mono('12-10 02:00'),mono('v1.4.1 → v1.4.2'),'서버 9대','자동 · 키 노드 승인 jung.ciso · park.sec',chip('완료')],
 [mono('11-27 02:00'),mono('v1.4.0 → v1.4.1'),'서버 9대','park.sec 요청 · 승인 jung.ciso · park.sec',chip('완료')],
 [mono('11-26 02:00'),mono('v1.4.0 → v1.4.1'),'gate-kr-02','자동',chip('실패 · 자동으로 되돌림','r')],
 [mono('11-12 09:02'),mono('v1.3.9'),'—','자동 확인',chip('서명 불일치 · 설치 안 함','r')],
],1100),'사람이 시작한 것과 자동으로 시작한 것 모두 감사 로그에 남고, 실패와 되돌림은 보안 관리자와 감사자에게 메일로 갑니다. 이력은 예시입니다.')
ml=mail('알람 · 업그레이드','운영자 · 보안 관리자','[the DVC Gate KMS] 새 버전 v1.5.0이 있습니다',['릴리스 저장소에서 새 버전을 확인했고 서명이 맞습니다.','포털, 게이트 노드, 복구 저장 서버는 다음 적용 시간대(12-25 02:00)에 자동으로 올라갑니다.','키 노드 4대는 결재자 2명의 승인과 키 조각 보유자 3명이 필요합니다. 관리 콘솔의 "업그레이드" 화면에서 일정을 정해 요청해 주세요.'])
body+=sec('알람 메일',f'<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; align-items: start">{ml}'+cardt('서버 안에서 일어나는 일','<ol style="margin: 0; padding-left: 20px; font-size: 14px; line-height: 1.9; color: #374151"><li>서명된 목록에서 버전, 크기, 해시를 읽고 신뢰 공개키로 서명을 확인합니다.</li><li>파일을 받아 해시와 안에 적힌 버전이 목록과 같은지 확인합니다.</li><li>서비스 계정이 아닌 별도의 설치 도구가 프로그램을 교체하고, 이전 버전은 2개까지 남깁니다.</li><li>재시작한 뒤 상태 점검을 통과하면 끝내고, 실패하면 이전 버전으로 되돌립니다.</li></ol>')+'</div>','설정과 데이터(키 저장 파일, 감사 로그, 녹화)는 프로그램과 다른 디렉터리에 있어 교체해도 그대로입니다. 서비스 계정은 자기 프로그램 파일을 고칠 수 없습니다.')
P.append(page('Upgrade','시스템 자동 업그레이드','시스템 자동 업그레이드','새 버전을 주기적으로 확인하고, 서명이 맞는 릴리스만 정해 둔 시간대에 한 대씩 올립니다. 문제가 생기면 이전 버전으로 되돌립니다.',body,2710))
# ---- Signing: how releases are signed, and what a server accepts
def opt(i,title,sub,rows,on=False,tag=''):
    bd='2px solid #1D4ED8' if on else '1px solid #DFE3EA'
    bg='#EFF6FF' if on else '#FFFFFF'
    c=' checked' if on else ''
    return (f'<label for="{i}" style="background: {bg}; border: {bd}; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 12px">'
            f'<span style="display: flex; align-items: center; gap: 10px; min-height: 28px"><input type="radio" name="sg-method" id="{i}"{c} style="width: 20px; height: 20px"><b style="font-size: 16px">{title}</b>{tag}</span>'
            f'<span style="font-size: 14px; color: #374151">{sub}</span>{kv(rows)}</label>')
def term(lines):
    return '<pre style="margin: 0; background: #0B1220; color: #D1D5DB; border-radius: 12px; padding: 20px; font-family: \'JetBrains Mono\', monospace; font-size: 13px; line-height: 1.8; white-space: pre-wrap; overflow-x: auto">'+'\n'.join(lines)+'</pre>'
def cm(x): return f'<span style="color: #93C5FD">$ {x}</span>'
def dim(x): return f'<span style="color: #6B7280">{x}</span>'
body=stats([('서명 방식','비밀번호 키','처음 설치할 때의 방식'),('필요한 서명','1개','키 1개 중 1개'),('서명 유효 기간','90일','지나면 그 릴리스는 설치하지 않음'),('신뢰 공개키','1개','폐기 1개 · 전환 중인 키 없음')])
ops='<div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; align-items: stretch">'
ops+=opt('sg-pw','비밀번호로 보호한 키','서명 키를 비밀번호로 암호화한 파일로 두고, 서명할 때마다 비밀번호를 입력합니다.',[('키','1개'),('필요한 서명','1개'),('보유자','1명'),('준비물','없음')],True,chip('지금','i'))
ops+=opt('sg-t2','보안 토큰 2개','서명 키를 토큰 안에서 만들어 2명이 하나씩 갖습니다. 키는 토큰 밖으로 나오지 않습니다.',[('키','2개'),('필요한 서명','2개 모두'),('보유자','2명'),('준비물','토큰 2개')])
ops+=opt('sg-t3','보안 토큰 3개','3명이 하나씩 갖고, 세 사람이 모두 서명해야 설치됩니다.',[('키','3개'),('필요한 서명','3개 모두'),('보유자','3명'),('준비물','토큰 3개')])
ops+='</div>'
ops+=f'<div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">서명 방식 변경 요청</button><span style="font-size: 13px; color: #4B5563">결재자 2명의 승인이 필요합니다. 승인 뒤에는 아래 "강화하는 절차"대로 진행합니다.</span></div>'
body+=sec('서명 방식',ops,'토큰 방식은 가진 토큰 수만큼 서명이 모두 있어야 합니다. 그래서 토큰 하나를 잃거나 보유자 한 명이 없으면 새 릴리스를 낼 수 없습니다. 이 화면에서는 강화하는 방향으로만 바꿀 수 있고, 약한 방식으로 되돌리는 변경은 받지 않습니다.')
vf=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; align-items: start">'
vf+=lab('sg-days','서명 유효 기간 (일)',tin('sg-days','number',val='90'),'7 ~ 365일 · 기본 90일')
vf+=lab('sg-warn','만료 전 알림 (일)',tin('sg-warn','number',val='14'),'설치하지 않은 릴리스가 곧 만료되면 메일')
vf+=lab('sg-cur','지금 릴리스 v1.5.0',ro('2027-03-24까지 유효 · 90일 남음'),'서명한 날 2026-12-24')
vf+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">유효 기간 변경 요청</button>'+btn('서명 도구 설정 파일 내려받기')+'<span style="font-size: 13px; color: #4B5563">결재자 1명의 승인이 필요합니다.</span></div></div>'
body+=sec('유효 기간',vf,'서명 도구는 서명할 때 만료일을 릴리스에 적고, 서버는 만료된 릴리스와 이 기간보다 길게 서명된 릴리스를 설치하지 않습니다. 이미 설치되어 돌고 있는 버전은 만료와 상관없이 계속 동작합니다. 설정 파일에는 방식, 필요한 서명 수, 유효 기간만 들어 있고 비밀 값은 없습니다. 90일과 14일은 가정한 값입니다.')
body+=sec('신뢰 공개키',table([('지문',26,L),('종류',14,L),('보유자',14,L),('등록',12,L),('마지막 서명',16,L),('상태',18,Rr)],[
 [mono('SHA256:[지문 1]'),'비밀번호 키','park.sec',mono('12-01'),mono('12-24')+' · v1.5.0',chip('신뢰')],
 [mono('SHA256:[지문 0]'),'비밀번호 키','시험용',mono('11-01'),mono('11-12')+' · v1.3.9',chip('폐기 · 11-12','r')],
],1100),'서버는 여기 있는 공개키로 서명된 릴리스만 받습니다. 폐기한 키는 다시 신뢰로 돌릴 수 없고, 그 키로 서명된 릴리스는 설치되지 않습니다. 키와 보유자는 예시입니다.')
body+=sec('강화하는 절차 · 비밀번호 키에서 토큰으로',cards([
 ('1. 요청과 승인','결재자 2명','보안 관리자가 방식 변경을 요청하고 결재자 2명이 승인합니다'),
 ('2. 토큰 준비','토큰에서 키 생성','보유자마다 자기 토큰 안에서 키를 만들고, 공개키 지문을 이 화면에 등록합니다'),
 ('3. 신뢰 키 변경 배포','지금 키로 서명','"새 키를 믿고 서명 N개를 요구한다"는 변경을 지금의 키로 서명해 모든 서버에 보냅니다'),
 ('4. 옛 키 폐기','모든 서버가 받은 뒤','서버 9대가 모두 받은 것을 확인하면 비밀번호 키를 폐기합니다. 그 뒤로는 토큰 서명이 모두 있어야 합니다')],220),
 '서버는 지금 믿는 키의 서명이 있는 변경만 받아들입니다. 그래서 관리 콘솔이나 릴리스 저장소가 뚫려도 서명 키 없이는 신뢰 키를 바꿀 수 없습니다. 토큰을 잃었을 때는 서버마다 2명이 입회해 신뢰 키 파일을 직접 바꿔야 합니다. 이 복구 절차와 입회 인원은 가정한 값입니다.')
t1=term([cm('dvc-release sign -version 1.5.0 -bundle dvc-gate-kms-1.5.0.tar.gz'),'서명 방식   비밀번호 키 · 1개 중 1개 필요','서명 키 비밀번호: ' + dim('(입력한 글자는 보이지 않습니다)'),'유효 기간   90일 · 2027-03-24까지','서명 1 / 1 · manifest.json 과 manifest.json.sig 를 만들었습니다.'])
t2=term([cm('dvc-release sign -version 1.6.0 -bundle dvc-gate-kms-1.6.0.tar.gz'),'서명 방식   보안 토큰 · 2개 중 2개 필요','토큰 PIN: ' + dim('(첫 번째 보유자)'),'서명 1 / 2 · 아직 설치할 수 없습니다.','',cm('dvc-release sign -add manifest.json'),'토큰 PIN: ' + dim('(두 번째 보유자 · 자기 PC에서)'),'서명 2 / 2 · 이제 설치할 수 있습니다.'])
tb=f'<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 16px; align-items: start"><div style="display: flex; flex-direction: column; gap: 8px"><div style="font-size: 14px; font-weight: 500">지금 · 비밀번호 키</div>{t1}</div><div style="display: flex; flex-direction: column; gap: 8px"><div style="font-size: 14px; font-weight: 500">강화한 뒤 · 토큰 2개</div>{t2}</div></div>'
body+=sec('서명 도구',tb,'서명은 서버가 아니라 릴리스를 만드는 사람의 PC에서 서명 도구로 합니다. 서명 키와 비밀번호는 서버와 관리 콘솔에 올라오지 않습니다. 비밀번호 키 파일은 비밀번호로 암호화되어 있고, 비밀번호는 12자 이상이어야 합니다. 토큰 방식에서는 두 번째 보유자가 같은 소스로 직접 빌드해 해시가 같은지 확인한 뒤 서명합니다. 12자는 가정한 값입니다.')
P.append(page('Signing','릴리스 서명','릴리스 서명','릴리스에 서명하는 방식과 서버가 받아들이는 서명의 조건을 정합니다. 비밀번호로 보호한 키로 시작하고, 필요하면 보안 토큰으로 강화합니다.',body,1950))
ipsec=sec('접속 IP',cards([
 ('허용된 내 접속 IP','10.20.1.15','방화벽 적용됨 · 3 / 3 노드 · 장비 접속과 관리 콘솔'),
 ('변경하려면','신청 → 결재자 1명 승인','승인되면 이전 IP를 빼고 새 IP를 넣습니다 · 접수 메일에 결재자 연락처 표시'),
 ('로그인 방식','OTP + 이메일 인증번호','둘 다 맞아야 로그인됩니다')])+'<div>'+btn('접속 IP 변경 신청')+'</div>')
gput('MfaSettings','MfaSettings','내 보안 설정',[
 ('<a href="Targets.dc.html" style="display: inline-block; padding: 8px 0; font-size: 14px; font-weight: 500">← 접속 대상</a>','<div style="display: flex; align-items: center; justify-content: space-between; gap: 16px"><a href="Targets.dc.html" style="display: inline-block; padding: 8px 0; font-size: 14px; font-weight: 500">← 접속 대상</a>'+chip('포털 · 8443','n')+'</div>'),
 (('>로그인</td><td style="padding: 14px 16px; font-size: 14px; border-bottom: 1px solid #EEF0F4; ">OTP 앱</td>',3),'>로그인</td><td style="padding: 14px 16px; font-size: 14px; border-bottom: 1px solid #EEF0F4; ">OTP 앱 · 이메일</td>'),
 ('현재 OTP로 먼저 재인증해야 합니다.','현재 OTP로 먼저 재인증해야 합니다. 포털에 로그인해서 엽니다.')],h=1110,add=ipsec)
gput('MfaEnroll','MfaEnroll','OTP 재등록',[('최초 로그인 · 필수','OTP 재등록 · 포털'),('기기를 분실했을 때 한 번씩만 쓸 수 있습니다.','메일을 받을 수 없을 때 이메일 인증번호 대신 한 번씩만 쓸 수 있습니다. OTP 기기를 잃었다면 MFA 초기화를 요청하세요.')],h=1050)
mrow=lambda a: '<tr><th scope="row" style="text-align: left; padding: 14px 16px; font-size: 14px; font-weight: 500; border-bottom: 1px solid #EEF0F4; "><span style="font-family: \'JetBrains Mono\', monospace; font-size: 13px">'+a+'</span></th>'
mtd='<td style="padding: 14px 16px; font-size: 14px; line-height: 1.5; border-bottom: 1px solid #EEF0F4; ">'
gpage('Monitor','Monitor','실시간 모니터링',1110,[
 ('admin 계정 5회 실패 후 잠금','포털 · 비상 계정 admin 로그인 5회 시도'),
 ('margin-top: 4px">2</div><div style="font-size: 13px; color: #4B5563; margin-top: 4px">가장 오래된 요청 09:12</div>','margin-top: 4px">3</div><div style="font-size: 13px; color: #4B5563; margin-top: 4px">가장 오래된 요청 09:12</div>'),
 ('스냅샷 삭제 1 · 계정 변경 3','스냅샷 삭제 2 · 계정 변경 2'),
 ('>12-24 09:31<','>12-24 09:30<'),
 ('(출발지 10.20.3.77)</td>'+mtd+chip('높음','r')+'</td><td style="padding: 14px 16px; font-size: 14px; line-height: 1.5; border-bottom: 1px solid #EEF0F4; text-align: right; padding-top: 8px; padding-bottom: 8px; white-space: nowrap">'+btn('조사')+'</td></tr>','(출발지 10.20.3.77)</td>'+mtd+chip('높음','r')+'</td><td style="padding: 14px 16px; font-size: 14px; line-height: 1.5; border-bottom: 1px solid #EEF0F4; text-align: right; padding-top: 8px; padding-bottom: 8px; white-space: nowrap"><a href="LogCheck.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid #1D4ED8; font-size: 14px; font-weight: 500">로그 점검</a></td></tr>'),
 ('우회 접속은 장비의 로그인 기록과 게이트 노드 세션 기록을 대조해 찾습니다.','우회 접속은 <a href="LogCheck.dc.html">로그 점검</a>이 장비의 로그인 기록과 게이트 노드 세션 기록을 대조해 찾습니다.'),
 (mrow('12-24 09:15'),mrow('12-24 09:30')+mtd+'장비 ACL</td>'+mtd+'san-sw-core-a 지정 외 항목 2건 · san-array-01 1건</td>'+mtd+chip('높음','r')+'</td><td style="padding: 14px 16px; font-size: 14px; line-height: 1.5; border-bottom: 1px solid #EEF0F4; text-align: right; padding-top: 8px; padding-bottom: 8px; white-space: nowrap"><a href="AclCheck.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid #1D4ED8; font-size: 14px; font-weight: 500">보안 점검</a></td></tr>'+mrow('12-24 09:15'))])
poladd=sec('정책을 바꿀 때',cards([
 ('넓히는 변경','결재자 1명 승인 뒤 적용','사용자, 장비, 시간, IP를 더하거나 명령 차단을 푸는 변경'),
 ('좁히는 변경','바로 적용','막는 방향의 변경은 보안 관리자가 바로 실행하고 기록을 남김'),
 ('장비 ACL 기준','자동으로 따라감','정책이 바뀌면 보안 점검의 기준도 함께 바뀜')]),'넓히는 변경은 <a href="Requests.dc.html">계정 · 권한 결재</a> 화면에서 승인합니다. 승인 인원은 가정한 값입니다.')
gpage('Policy','Policy','접근 정책 · 명령어 통제',1230,[('padding-bottom: 8px">1건</td>','padding-bottom: 8px">2건</td>')],add=poladd)
gpage('Vault','Vault','계정 · 비밀번호 금고',1080,[('12-22 22:31 (세션 종료)','12-22 16:31 (세션 종료)'),('12-23 18:43 (세션 종료)','12-23 19:13 (세션 종료)'),('매일 장비의 계정 목록을 수집해 금고와 비교합니다.','보안 점검과 같은 수집(30분마다)으로 장비의 계정 목록을 받아 금고와 비교합니다.')])
# ---- Setup (install time)
adm=table([('이름',10,L),('회사 이메일',27,L),('전화번호',13,L),('역할',24,L),('결재 권한',10,L),('접속 IP',16,L)],[
 ['정○○',mono('jung.ciso@[회사 도메인]'),'[전화번호]','감사자',chip('있음'),mono('10.20.1.11')],
 ['박○○',mono('park.sec@[회사 도메인]'),'[전화번호]','보안 관리자 · 키 관리자',chip('있음'),mono('10.20.1.30')],
 ['김○○',mono('kim.storage@[회사 도메인]'),'[전화번호]','장비 사용자 · 운영자',chip('있음'),mono('10.20.1.15')],
],760)
ck=''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; align-items: center; font-size: 14px; line-height: 1.6"><span>{a}</span>{b}</div>' for a,b in [('설치 토큰',chip('확인됨 · 30분 뒤 만료')),('결재 권한 보유자 3명 이상',chip('3명')),('감사자 1명 이상',chip('1명')),('보안 관리자 1명 이상',chip('1명')),('메일 발송 시험',chip('성공'))])
bare('Setup','설치 · 최초 관리자 등록',f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">최초 관리자 등록</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">설치 직후에는 결재할 사람이 없으므로, 처음 한 번만 관리자를 손으로 등록합니다. 설치를 마치면 그 뒤의 계정은 포털 신청과 결재로만 만들어집니다.</p></div>
<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px">
{fld('sn','이름')}
{fld('se','회사 이메일','email','name@[회사 도메인]')}
{fld('sp','전화번호','tel','','결재자 연락처로 접수 메일에 표시됩니다')}
{fld('si','접속 IP','text','10.20.1.11','방화벽에서 허용할 고정 IP 1개')}
<div style="display: flex; flex-direction: column; gap: 6px"><label for="role" style="font-size: 13px; font-weight: 500">역할</label>{roleopt}</div>
<label style="display: flex; align-items: center; gap: 10px; min-height: 44px; font-size: 14px; align-self: end"><input type="checkbox" checked style="width: 20px; height: 20px"> 결재 권한 주기</label>
</div>
<div>{btn('관리자 추가')}</div>
<section style="display: flex; flex-direction: column; gap: 12px"><h2 style="margin: 0; font-size: 18px; font-weight: 700">등록한 관리자</h2>{adm}</section>
<section style="display: flex; flex-direction: column; gap: 8px; padding: 16px; border-radius: 8px; background: #F4F5F7"><h2 style="margin: 0; font-size: 16px; font-weight: 700">설치를 마치기 전 확인</h2>{ck}</section>
<button type="button" style="{pbtn}">등록을 마치고 설치 화면 닫기</button>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">이 화면은 서버 자신에서만 열리고, 서버 콘솔에 한 번 출력되는 설치 토큰이 있어야 합니다. 설치를 마치면 다시 열 수 없습니다. 최초 관리자도 메일로 받은 활성화 코드로 비밀번호와 OTP를 직접 등록해야 로그인할 수 있고, 누가 등록됐는지는 감사 로그의 첫 기록으로 남습니다. 결재자 본인이 요청할 때도 다른 2명이 결재할 수 있도록 결재 권한 보유자는 3명 이상이어야 하고, 부재를 생각하면 4명 이상을 권장합니다. 루트 키를 만들고 키 조각을 나누는 일은 이 화면 다음 단계이며, 설치 절차에 넣을지는 아직 정하지 않았습니다. 30분과 최소 인원은 가정한 값입니다.</p>""",1300,maxw=920,zone='설치 · 서버 로컬 전용')
# ---- Waiting for the user's word: screens the code needed and no board had
# They are drawn as they were built. Once the user agrees they move into
# their own rows; until then the row's title says that nobody has.
def hd(h,l): return f'<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">{h}</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">{l}</p></div>'
def warnbox(x): return f'<div style="padding: 12px 16px; border-radius: 8px; background: #FEF3C7; color: #78350F; font-size: 13px; line-height: 1.6">{x}</div>'
def pb1(x,c='#1D4ED8'): return f'<button type="button" style="height: 44px; border-radius: 8px; border: 1px solid {c}; background: {c}; color: #FFFFFF; font: inherit; font-size: 15px; font-weight: 500">{x}</button>'
def lk(x,to): return f'<a href="{to}.dc.html" style="display: inline-flex; align-items: center; justify-content: center; height: 44px; font-size: 14px; font-weight: 500">{x}</a>'
def nt(x): return f'<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">{x}</p>'
def area(i,l,ph='',hint=''): return f'<div style="display: flex; flex-direction: column; gap: 6px"><label for="{i}" style="font-size: 13px; font-weight: 500">{l}</label><textarea id="{i}" rows="3" placeholder="{ph}" style="padding: 10px 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%; resize: vertical"></textarea>'+(f'<span style="font-size: 12px; color: #4B5563">{hint}</span>' if hint else '')+'</div>'
otph='인증 앱에 표시된 번호 · 한 번 쓴 번호는 다시 쓸 수 없습니다'
tome=lk('내 보안 설정으로 돌아가기','MfaSettings')
bare('PortalLogin','포털 로그인',f"""{hd('로그인','계정은 회사 이메일입니다. 비밀번호가 맞으면 그 주소로 인증번호를 보냅니다.')}
{fld('pl-id','계정 (회사 이메일)','email','name@[회사 도메인]')}
{fld('pl-pw','비밀번호','password')}
{pb1('다음 · 인증번호 받기')}
<div style="display: flex; justify-content: space-between; align-items: center; border-top: 1px solid #EEF0F4; padding-top: 12px"><span style="font-size: 14px; color: #4B5563">처음인가요?</span><span style="display: inline-flex; gap: 16px">{lk('계정 활성화','Activate')}{lk('계정 신청','Signup')}</span></div>
{nt('포털 로그인은 내 보안 설정을 보고 바꾸는 데만 씁니다. 장비 접속(9443)과 관리 콘솔(9444)은 그 화면에서 따로 로그인합니다. 로그인은 모두 기록됩니다.')}""",700,note='설명: 시안에는 장비 접속 화면의 로그인만 있었습니다. 장비 접속 화면은 승인된 IP에서만 열리므로, IP를 바꾸려는 사람도 들어올 수 있게 포털에 로그인을 따로 두었습니다. 모양과 2단계 인증은 같습니다.')
bare('PasswordChange','비밀번호 변경',f"""{hd('비밀번호 변경','지금 쓰는 비밀번호와 OTP로 본인을 확인하고 새 비밀번호로 바꿉니다.')}
{warnbox('바꾸면 다른 화면에 로그인된 것은 모두 끝납니다. 바뀐 사실은 메일로도 알려 드립니다. 지금 비밀번호를 잊었다면 보안 관리자에게 MFA 초기화를 요청하세요.')}
{fld('pc-0','지금 비밀번호','password')}
{fld('pc-1','새 비밀번호','password','','12자 이상 · 영문, 숫자, 기호 포함')}
{fld('pc-2','새 비밀번호 확인','password')}
{fld('pc-o','OTP 6자리','text','000000',otph)}
{pb1('비밀번호 바꾸기')}
{tome}""",930,note='설명: 시안에는 로그인한 사람이 비밀번호를 바꾸는 화면이 없었습니다. 없으면 비밀번호가 샌 것 같을 때 결재자 2명의 MFA 초기화를 거쳐야 합니다. 내 보안 설정의 인증 수단 표에 "비밀번호" 줄과 "변경" 단추도 더했습니다.')
qrdemo=''.join(f'<rect x="{x}" y="{y}" width="1" height="1"></rect>' for y in range(21) for x in range(21) if ((x<7 and y<7) or (x>13 and y<7) or (x<7 and y>13)) and (x%14 in (0,6) or y%14 in (0,6) or (2<=x%14<=4 and 2<=y%14<=4)) or not ((x<8 and y<8) or (x>12 and y<8) or (x<8 and y>12)) and (x*7+y*11+x*y)%3==0)
bare('OtpAgain','OTP 재등록 · 확인과 새 QR 코드',f"""{hd('OTP 재등록','인증 앱을 바꾸거나 새 기기로 옮길 때 씁니다. 먼저 지금 쓰는 OTP로 본인을 확인합니다.')}
{warnbox('지금 쓰는 OTP 기기를 잃었다면 이 화면으로는 바꿀 수 없습니다. 보안 관리자에게 MFA 초기화를 요청하세요.')}
{fld('oa-1','OTP 6자리','text','000000',otph)}
{pb1('확인하고 새 QR 코드 보기')}
{tome}""",900,second=f"""{hd('OTP 등록','인증 앱(Google Authenticator, Microsoft Authenticator 등)으로 QR 코드를 스캔하세요. 등록을 마칠 때까지는 지금 쓰는 OTP가 그대로 유효합니다.')}
<div style="display: flex; gap: 16px; align-items: center"><div role="img" aria-label="OTP 등록용 QR 코드 (예시)" style="flex: 0 0 150px; height: 150px; border: 1px solid #DFE3EA; border-radius: 8px; display: flex; align-items: center; justify-content: center; box-sizing: border-box"><svg width="126" height="126" viewBox="0 0 21 21" shape-rendering="crispEdges" fill="#161A22">{qrdemo}</svg></div><div style="font-size: 13px; line-height: 1.7; color: #4B5563">TOTP · 6자리 · 30초<br>QR 코드를 읽은 뒤, 앱에 새로 생긴 항목의 6자리를 아래에 입력하세요. 10분 안에 마쳐야 합니다.</div></div>
{fld('oa-2','앱에 표시된 6자리 코드로 확인','text','000000')}
{pb1('등록 완료')}
<button type="button" style="height: 44px; border-radius: 8px; border: 1px solid #9CA3AF; background: #FFFFFF; color: #374151; font: inherit; font-size: 14px; font-weight: 500">그만두기</button>
{nt('등록이 끝나면 앞의 앱에 나오는 번호는 쓸 수 없고, 다른 화면에 로그인된 것은 모두 끝납니다. 바뀐 사실은 메일로도 알려 드립니다. 복구 코드는 그대로 쓸 수 있습니다.')}""",note='설명: 시안의 "OTP 재등록"은 한 화면에 QR 코드, "직접 입력" 문자열, 복구 코드를 함께 그렸습니다. 현재 OTP를 먼저 확인하는 화면을 앞에 두고, 복구 코드는 따로 재발급하게 나눴습니다. "직접 입력" 문자열은 OTP 비밀 값이 글자로 남으므로 넣지 않았습니다. QR 코드는 예시 그림입니다.')
bare('RecoveryAgain','복구 코드 재발급',f"""{hd('복구 코드 재발급','새 복구 코드 6개를 만듭니다. OTP로 본인을 확인합니다.')}
{warnbox('앞서 받은 복구 코드는 남은 것까지 모두 쓸 수 없게 됩니다. 새 코드는 다음 화면에서 한 번만 보여 줍니다.')}
{fld('ra-1','OTP 6자리','text','000000',otph)}
{pb1('새 복구 코드 만들기')}
{tome}""",880,second=f"""{hd('새 복구 코드','아래 복구 코드 6개를 지금 적어서 안전한 곳에 보관하세요. 이 화면을 닫으면 다시 볼 수 없습니다.')}
<div style="display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px">{rc}</div>
{warnbox('복구 코드는 메일을 받을 수 없을 때 로그인의 이메일 인증번호를 대신합니다. 하나에 한 번만 쓸 수 있고, OTP는 그대로 필요합니다. 메일이나 메신저로 보내지 말고, PC에 파일로 저장하지 마세요.')}
<label style="display: flex; align-items: center; gap: 10px; min-height: 44px; font-size: 14px"><input type="checkbox" style="width: 20px; height: 20px"> 복구 코드를 적어 두었습니다</label>
{pb1('확인하고 내 보안 설정으로')}
{nt('앞서 받은 복구 코드는 모두 쓸 수 없습니다. 바뀐 사실은 메일로도 알려 드립니다.')}""",note='설명: 활성화 직후의 복구 코드 화면과 같은 모양입니다.')
bare('IpChange','접속 IP 변경 신청',f"""{hd('접속 IP 변경 신청','장비 접속 화면과 관리 콘솔에 들어올 PC의 주소를 바꿉니다. 결재자 1명이 승인하면 바뀌고, 그때까지는 지금 IP를 그대로 씁니다.')}
{drows([('지금 IP',mono('10.20.1.15'))])}
{fld('ic-1','새 접속 IP','text','10.20.2.31','고정 IP 1개. 범위(10.20.2.0/24)는 받지 않습니다')}
{area('ic-2','사유','자리 이동, PC 교체 등','결재자에게 보이고 감사 로그에 남습니다')}
{fld('ic-3','OTP 6자리','text','000000',otph)}
{pb1('신청')}
{tome}""",1010,second=f"""{hd('신청이 접수됐습니다','접수 완료 메일을 보냈습니다. 아래 결재자 중 1명이 승인하면 접속 IP가 바뀝니다.')}
{apprlist(skip='kim.storage',need='이 중 1명이 승인해야 합니다')}
{drows([('번호',mono('C-0012')),('상태',chip('승인 대기 · 0 / 1','n')),('새 IP',mono('10.20.2.77')),('만료','7일 뒤 (12-31)')])}
{nt('승인되기 전까지는 지금 IP로만 들어올 수 있습니다. 승인되면 이전 IP에서는 들어올 수 없고, 관리 콘솔에 로그인돼 있던 것도 끝납니다.')}
<button type="button" style="height: 44px; border-radius: 8px; border: 1px solid #1D4ED8; background: #FFFFFF; color: #1D4ED8; font: inherit; font-size: 15px; font-weight: 500">내 보안 설정으로</button>""",note='설명: 시안에는 단추만 있었습니다. 계정 신청과 접수 확인 화면의 모양을 따랐습니다. 신청한 뒤에는 내 보안 설정에 "내 변경 요청" 표가 나와 상태와 거부 사유를 볼 수 있습니다.')
def cb(l,on=False): return f'<label style="display: flex; align-items: center; gap: 10px; min-height: 32px; font-size: 14px"><input type="checkbox"{" checked" if on else ""} style="width: 20px; height: 20px"> {l}</label>'
toad=lk('사용자 목록으로 돌아가기','Admins')
bare('AccountAct','계정에 대한 조치 · 사유와 OTP',f"""{hd('역할 변경 요청','바꾼 뒤에 가질 역할을 모두 고릅니다. 결재자 2명이 승인하면 바뀝니다.')}
{drows([('대상 계정','한○○ · han.dr@[회사 도메인]'),('지금 역할','운영자'),('요청하는 사람',mono('park.sec'))])}
<fieldset style="border: 0; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 4px"><legend style="font-size: 13px; font-weight: 500; padding: 0 0 6px">바꾼 뒤의 역할</legend>{cb('장비 사용자',True)}{cb('운영자',True)}{cb('보안 관리자')}{cb('키 관리자')}{cb('감사자')}</fieldset>
{area('aa-1','사유','','결재자와 감사 로그에 그대로 남습니다')}
{fld('aa-2','OTP 6자리','text','000000',otph)}
{pb1('변경 요청')}
{toad}""",1090,zone='관리 콘솔 · 9444',second=f"""{hd('잠금 해제 승인','비밀번호나 OTP를 여러 번 틀려 막힌 것을 기다리지 않고 풉니다. 본인이 틀린 것이 맞는지 먼저 확인하세요.')}
{drows([('대상 계정','오○○ · oh.san@[회사 도메인]'),('지금 역할','운영자'),('막힌 곳','198.51.100.7 · 12-24 09:46까지'),('승인하는 사람',mono('kim.storage'))])}
{fld('aa-3','OTP 6자리','text','000000',otph)}
{pb1('잠금 해제')}
{toad}""",note='설명: 역할 변경, 결재 권한 변경, MFA 초기화, 계정 잠금, 잠금 해제가 모두 이 모양입니다. 앞의 셋은 요청으로 올라가 결재자 2명을 기다리고, 잠금은 사유만 받고 바로 적용되며, 잠금 해제는 결재자 1명이 OTP로 승인합니다.')
def pnl(h,rows,ex=''): return f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">{h}</div>'+''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; font-size: 14px; line-height: 1.6"><span style="color: #4B5563; white-space: nowrap">{a}</span><span style="text-align: right">{b}</span></div>' for a,b in rows)+ex+'</div>'
def pgrid(x): return f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; align-items: start">{x}</div>'
def swrap(*b): return '<div style="display: flex; flex-wrap: wrap; gap: 8px">'+''.join(b)+'</div>'
body=sec('사용자 상세 · han.dr',pgrid(
 pnl('계정 정보',[('이름','한○○ · 스토리지운영팀'),('계정 (이메일)','han.dr@[회사 도메인]'),('전화번호','[전화번호]'),('접속 IP',mono('10.20.2.31')),('역할','운영자'),('상태','정상')])
 +pnl('결재를 기다리는 요청',[(mono('C-0013'),'역할 추가 · 1 / 2')])
 +pnl('조치',[],swrap(btn('역할 변경'),btn('결재 권한 부여'),btn('MFA 초기화'),btn('계정 잠금','r'))+nt('역할 변경, 결재 권한 변경, MFA 초기화는 요청으로 올라가 결재자 2명의 승인을 기다립니다. 접속 IP는 본인이 포털에서 바꿔 달라고 요청합니다.'))),
 '사용자 표에서 계정을 누르면 표 아래에 열립니다. 이름, 전화번호, 접속 IP는 누른 계정 것만 보여 줍니다. 조치 단추는 보안 관리자에게만 보입니다.')
body+=sec('사용자 상세 · oh.san · 비밀번호를 여러 번 틀린 계정',pgrid(
 pnl('계정 정보',[('이름','오○○ · 스토리지운영팀'),('계정 (이메일)','oh.san@[회사 도메인]'),('접속 IP',mono('10.20.1.22')),('상태',chip('비밀번호 실패 · PC 일부 차단','a')),('막힌 곳','198.51.100.7 · 12-24 09:46까지')])
 +pnl('조치',[],swrap(btn('잠금 해제'))+nt('결재 권한이 있는 사람에게 보이는 모습입니다. OTP로 승인합니다.'))),
 '비밀번호를 5번 틀리면 그 PC에서만 15분 동안 막히고, 되풀이하면 두 배씩 길어집니다(하루까지). 다른 사람이 틀려도 본인 PC에서는 로그인됩니다. 비밀번호를 맞힌 뒤의 OTP나 인증번호를 5번 틀리면 계정 전체가 15분 잠깁니다. 횟수와 시간은 가정한 값입니다.')
P.append(page('UserDetail','사용자 상세','사용자 상세','사용자 · 역할 화면에서 계정을 눌렀을 때 표 아래에 열리는 부분만 그렸습니다. 화면의 나머지는 "사용자와 역할" 보드와 같습니다.',body,866))
body=stats([('허용된 접속 IP','4','계정마다 1개 · 그 밖은 모두 차단'),('적용 대기','3','승인 대기 2 · 활성화 대기 1'),('방화벽 동기화','2 / 3 노드','마지막 적용 12-24 09:13')])
body='<div role="alert" style="background: #FEF2F2; border: 1px solid #FCA5A5; border-radius: 10px; padding: 12px 16px; font-size: 14px; line-height: 1.6; color: #991B1B">허용 목록이 적용되지 않은 노드가 있습니다. 아래 노드 표를 확인해 주세요.</div>'+body
body+=sec('접속 허용 목록',table([('계정',15,L),('허용 IP',15,L),('열리는 창구',24,L),('상태',18,L),('적용 노드',12,L),('동작',16,Rr)],[
 [mono('jung.ciso'),mono('10.20.1.11'),'관리 콘솔',chip('적용됨'),'2 / 3',btn('계정 잠금','r')],
 [mono('kim.storage'),mono('10.20.1.15'),'장비 접속 · 관리 콘솔',chip('적용됨'),'2 / 3',btn('계정 잠금','r')],
 [mono('choi.new'),mono('10.20.1.18'),'관리 콘솔',chip('활성화 대기','n'),'0 / 3','<br>'],
 [mono('han.dr'),mono('10.20.2.31'),'관리 콘솔',chip('승인 대기','a'),'0 / 3','<br>'],
],1000),'IP만 따로 빼지는 않습니다. 접속을 막으려면 계정을 잠그고, IP를 바꾸려면 본인이 포털에서 신청합니다. 계정을 잠그면 몇 초 안에 빠지면서 열려 있던 연결도 끊깁니다.')
body+=sec('노드마다 적용된 상태',table([('노드의 방화벽',18,L),('상태',14,L),('허용 중인 주소',24,L),('마지막 적용',15,L),('마지막 확인',15,L),('규칙을 되돌린 때',14,L)],[
 [mono('gate-kr-01-fw'),chip('적용됨'),'관리 콘솔 4 · 장비 접속 2',mono('12-24 09:13'),mono('12-24 09:46'),mono('12-22 18:02')],
 [mono('gate-kr-02-fw'),chip('적용됨'),'관리 콘솔 4 · 장비 접속 2',mono('12-24 09:13'),mono('12-24 09:46'),'없음'],
 [mono('gate-kr-03-fw'),chip('연결 끊김','r'),'관리 콘솔 4 · 장비 접속 2',mono('12-24 08:51'),mono('12-24 09:31'),'없음'],
],1000),'방화벽만 맡은 서비스가 5초마다 키 노드에서 목록을 받아 적용하고, 적용한 목록을 알려 옵니다. 30초 넘게 소식이 없으면 연결 끊김으로 봅니다. 키 노드와 10분 넘게 끊긴 노드는 목록을 비워 아무도 들이지 않습니다. 5초, 30초, 10분은 가정한 값입니다.')
P.append(page('NetworkBuilt','방화벽 · 만든 화면','접속 분리 · 방화벽','"접속 분리와 방화벽" 보드와 달라진 부분만 그렸습니다. 노드 표와 위쪽 경고를 더했고, "제거" 단추, "바뀐 시각", "차단된 접속 시도", "접근 정책과의 관계"는 뺐습니다. 표에는 일부 계정만 넣었습니다.',body,1160))
bare('Emergency','비상 복구 · 서버에서 쓰는 명령',f"""{hd('접속 IP를 되돌리기','결재자 모두가 관리 콘솔에 들어올 수 없을 때, 키 조각 보관자들이 키 노드 서버에 모여 고칩니다.')}
{term('''# kmsd emergency ip park.sec@corp.example 10.20.9.30
Why is this needed? It is mailed and recorded: 사무실 이전
account  park.sec@corp.example (박○○)
state    active
roles    security, key-admin, holds the approval right
to do    change the IP it logs in from
IP       10.20.1.30 -&gt; 10.20.9.30

Whoever enters a share agrees to exactly this.
3 shares are needed, from 3 people.
Key share 1 of 3:
Key share 2 of 3:
Key share 3 of 3:
Done. The approvers, security administrators
and auditors were mailed.'''.split(chr(10)))}
{nt('조각은 화면에 보이지 않고 이 변경 한 건에만 쓰입니다. 결재자 · 보안 관리자 · 감사자와 본인에게 메일이 가고, 쓰인 조각의 번호와 틀린 시도가 감사 로그에 남습니다.')}""",895,zone='키 노드 서버 · 로컬 터미널',second=f"""{hd('할 수 있는 일은 네 가지','이미 있는 계정을 고치기만 합니다. 계정을 만들거나 역할을 주지 못합니다.')}
{drows([(mono('ip'),'접속 IP 변경'),(mono('unlock'),'계정 잠금 해제'),(mono('reset'),'비밀번호 · OTP · 복구 코드를 없애고 새 활성화 코드 발송'),(mono('approver'),'결재 권한 부여')])}
{nt('시안에는 "2명 입회"라고 적었습니다. 두 사람이 지켜보고 있는지는 프로그램이 확인할 수 없어, 확인할 수 있는 키 조각으로 바꿨습니다. 조각 3개와 이 서버가 있으면 저장된 것을 이미 모두 열 수 있으므로 새 권한이 생기지는 않습니다.')}""",note='설명: 시안에 [비상 절차 미정]으로 남아 있던 부분입니다. 화면이 아니라 서버의 명령이고, 네트워크로는 할 수 없습니다.')
bare('Rekey','루트 키 교체 · 서버에서 쓰는 명령',f"""{hd('루트 키를 바꾸고 조각을 새로 나누기','조각을 가진 사람이 떠나거나 조각을 잃었을 때, 현재 조각을 가진 3명과 결재자 2명, 새 조각을 받을 사람들이 키 노드 서버에 모여 합니다.')}
{term('''# kmsd rekey jung.ciso@… park.sec@… kim.storage@… oh.san@… safe
Why is the root key changed? 이○○ 부서 이동

The new root key opens with any 3 of 5 new key shares, kept by:
  1. jung.ciso@corp.example (정○○)
  2. park.sec@corp.example (박○○)
  3. kim.storage@corp.example (김○○)
  4. oh.san@corp.example (오○○)
  5. safe
Current key share, 1 of 3:
Current key share, 2 of 3:
Current key share, 3 of 3:
Mail address of approver 1: jung.ciso@corp.example
OTP of jung.ciso@corp.example:
Mail address of approver 2: park.sec@corp.example
OTP of park.sec@corp.example:

Approved. The new shares are handed out now.'''.split(chr(10)))}
{nt('마지막 조각까지 확인되어야 한 번에 바뀝니다. 그 전에 끊기거나 한 시간이 지나면 아무것도 바뀌지 않습니다. 시작할 때와 끝났을 때 결재자 · 보안 관리자 · 감사자에게 메일이 가고, 끝난 뒤에는 보관자에게도 갑니다.')}""",1030,zone='키 노드 서버 · 로컬 터미널',second=f"""{hd('조각은 한 사람씩 자기 것만','처음 설치할 때(kmsd init)도 같은 방식입니다.')}
{term('''Share 2 of 5 is for park.sec@corp.example.
Nobody else should see the screen now.
Press Enter when they are ready:

Key share 2 of 5

  02ab 9c41 77e0 5d1f 8a36 …

Write it down, or keep it where only you
can get at it.
Press Enter when you have it:

Enter share 2 again (it is not shown):
Share 2 is right.'''.split(chr(10)))}
{nt('시안의 "조각 재분배 요청"과 "루트 키 교체 요청"을 하나로 합쳤습니다. 같은 루트 키를 다시 나누면 앞의 조각 3개로도 여전히 열리기 때문입니다. 바뀌기 전에 만든 백업은 앞의 조각으로만 열리므로, 앞의 조각은 새 조각으로 열리는 백업이 만들어진 것을 확인한 뒤 없앱니다. 시작 메일을 받았는데 모르는 일이면 서버에서 kmsd rekey-stop으로 멈춥니다.')}""",note='설명: 시안의 봉인 해제 화면에 있던 단추 두 개를 서버의 명령으로 만들었습니다. 새 조각이 네트워크와 게이트 노드를 거치지 않게 하려는 것입니다.')
body=stats([('루트 CA','오프라인','개인 키는 키 노드에 없음 · 따로 보관'),('중간 CA','1','노드 인증서 발급용 · 키 노드 안에 보관'),('유효한 노드 인증서','6','수명 24시간 · 자동 갱신'),('다시 등록할 노드','1','폐기됐거나 만료된 노드')])
body+=sec('노드 인증서',table([('노드',17,L),('상태',19,L),('일련번호',14,L),('발급',13,L),('만료',13,L),('비고',24,L)],[
 [mono('gate-kr-01'),chip('정상'),mono('62:21:9C:D7'),mono('12-24 06:10'),mono('12-25 06:10'),'<br>'],
 [mono('gate-kr-01-fw'),chip('정상'),mono('0B:8E:41:F0'),mono('12-24 06:12'),mono('12-25 06:12'),'<br>'],
 [mono('gate-kr-02'),chip('폐기됨 · 다시 등록','a'),mono('77:B0:3F:63'),'없음','없음','등록 코드가 12-24 10:40까지 열려 있음'],
 [mono('portal-kr-01'),chip('갱신 안 됨','a'),mono('3D:19:AC:52'),mono('12-23 11:02'),mono('12-24 11:02'),'<br>'],
],1000),'노드는 8시간마다 새 개인 키를 만들어 스스로 갱신합니다. 이미 바꾼 인증서가 다시 쓰이면 두 곳에 있다는 뜻이므로 키 노드가 그 노드를 막고 메일로 알립니다. 24시간과 8시간은 가정한 값입니다. 표에는 일부 노드만 넣었습니다.')
body+=sec('폐기된 인증서',table([('일련번호',17,L),('대상 노드',17,L),('폐기 시각',17,L),('사유',25,L),('폐기한 사람',24,L)],[
 [mono('77:B0:3F:63'),mono('gate-kr-02'),mono('12-24 09:32'),'서버 교체','키 노드 서버의 관리자'],
]),'노드마다 지금 막혀 있는 까닭만 보입니다. 다시 등록하면 이 표에서 빠지고, 지난 기록은 감사 로그에 남습니다.')
body+=sec('등록과 폐기',cards([
 ('노드 등록','키 노드 서버에서','kmsd node enroll 로 한 번만 쓰는 코드를 만들어 그 서버에서 입력합니다. 결재자 1명의 OTP가 필요하고, 코드는 1시간 동안 쓸 수 있습니다'),
 ('폐기','승인 없이 즉시','키 노드 서버에서 kmsd node revoke 로 막습니다. 결재자 · 보안 관리자 · 감사자에게 메일이 갑니다'),
 ('폐기 목록','나눠 주지 않음','노드는 키 노드하고만 인증서로 만나고, 키 노드가 연결마다 자기 기록과 맞춰 봅니다. 목록이 닿지 않은 노드가 생기지 않습니다')]))
P.append(page('CertsBuilt','인증서와 CA · 만든 화면','인증서 · CA','"인증서와 CA" 보드와 달라진 부분만 그렸습니다. 폐기 목록을 나눠 주는 부분(5분 · 15분)을 빼고 키 노드가 유효한 인증서만 받게 했으며, 노드마다의 상태 표를 더했습니다. 보기만 하는 화면입니다.',body,1157))
bare('NodeEnroll','노드 등록 · 서버에서 쓰는 명령',f"""{hd('키 노드에서 코드 만들기','새 게이트 노드나 포털 서버를 들일 때, 그리고 막힌 노드를 다시 들일 때 합니다. 결재자 한 명이 함께 있어야 합니다.')}
{term('''# kmsd node enroll gate-kr-02
Why is this needed? It is mailed and recorded: 서버 교체
Make a code that enrolls one server as gate-kr-02? Type yes: yes
Approver's mail address: park.sec@corp.example
Their OTP:

AEYTEM-ZUGU3D-GOJQGE-ZDGNBV-…

On the server that is to be gate-kr-02, run the enroll command of its
program (dvc-gate enroll, dvc-gate enroll -firewall or dvc-portal enroll)
and type this code. It works once, until 10:40. It is not shown again.'''.split(chr(10)))}
{nt('코드에는 키 노드의 CA를 확인하는 값이 들어 있습니다. 그래서 새 서버는 코드만 있으면 진짜 키 노드인지 스스로 확인하고, 인증서 파일을 옮길 일이 없습니다. 코드가 만들어질 때와 등록이 끝났을 때 결재자 · 보안 관리자 · 감사자에게 메일이 갑니다.')}""",930,zone='서버의 로컬 터미널',second=f"""{hd('새 서버에서 코드 입력','개인 키는 이 서버에서 만들어지고 밖으로 나가지 않습니다.')}
{term('''# dvc-gate enroll
Enrolment code, from "kmsd node enroll" at
the key node:

This server is gate-kr-02 now. The service
takes the certificate up within seconds.
It is good until 2026-12-25 09:41 and is
renewed by the service, over and over.'''.split(chr(10)))}
{hd('키 노드에서 막기','탈취가 의심되면 승인 없이 바로 막습니다.')}
{term('''# kmsd node revoke gate-kr-02
Why? It is mailed and recorded: 서버 교체
gate-kr-02 is shut out. It takes a new code
to enroll it again.'''.split(chr(10)))}""",note='설명: 시안의 "재발급 승인"을 키 노드 서버의 명령으로 만들었습니다. 최초 관리자들이 활성화를 마치기 전, 처음 설치할 때는 승인할 사람이 없으므로 OTP를 묻지 않습니다.')
body=stats([('복구 저장 서버','연결됨',mono('kms-rec-01')+' · 12-20 14:05부터'),('키 노드에만 있는 변경','0건','마지막 확인 12-24 09:41 · 1분마다 확인'),('마지막 전체 사본','12-24 02:00','하루 1회 · 이후는 변경 기록 · 38 MB'),('새 키 만들기 · 회전','가능','복구 저장 서버가 받았다고 답해야 만들어집니다')])
body+=sec('실시간으로 보내는 데이터',table([('데이터',20,L),('내용',44,L),('전송',22,L),('상태',14,L)],[
 ['키 저장소','루트 키로 감싼 용도별 키와 모든 버전','완료 확인 뒤 처리(동기)',chip('연결됨')],
 ['계정 · 역할 · 방화벽','사용자 계정, 역할, 결재 권한, 암호화된 비밀번호 해시와 OTP 시드, 허용 IP, 신청과 결재 기록','즉시',chip('연결됨')],
 ['금고','암호화된 장비 계정 비밀번호와 SSH 키','즉시',chip('연결됨')],
 ['노드 인증서','감싼 상태의 노드 CA 키, 발급과 폐기 기록','즉시',chip('연결됨')],
 ['감사 로그','해시 체인으로 묶인 모든 기록','즉시',chip('연결됨')],
 ['키 노드 설정','설정 파일과 버전','바뀔 때 전체 사본과 함께',chip('연결됨')],
],1000),'키를 만들거나 회전하는 작업은 복구 저장 서버가 받았다고 확인해야 완료됩니다. 나머지는 요청을 먼저 처리하고 바로 뒤따라 보냅니다. 복구 저장 서버에 남은 자리: 212 GB')
body+=sec('문제가 있을 때 보이는 상태',table([('상태',20,L),('뜻',50,L),('새 키',14,L),('메일',16,L)],[
 [chip('닿지 않음','r'),'복구 저장 서버에 닿지 않습니다. 변경은 키 노드에 쌓아 두고, 다시 이어지면 밀린 것부터 보냅니다','멈춤','30초 뒤 · 하루 1회'],
 [chip('디스크가 참','r'),'복구 저장 서버의 디스크에 자리가 모자라 받지 못합니다','멈춤','30초 뒤 · 하루 1회'],
 [chip('받지 않음','r'),'복구 저장 서버가 이 키 노드를 알아보지 못합니다. 그 서버가 바뀌었는지 확인하고 다시 잇습니다','멈춤','30초 뒤 · 하루 1회'],
 [chip('보내기를 멈춤','r'),'같은 키 노드가 두 대 돌고 있습니다. 키 노드가 복제됐는지 확인합니다','멈춤','바로'],
 [chip('전체 사본 실패','a'),'변경은 가고 있지만 하루 한 번의 전체 사본을 보내지 못했습니다','가능','30초 뒤 · 하루 1회'],
],1000),'상태마다 같은 뜻의 문장이 화면 맨 위에 나옵니다. 주소와 자세한 오류는 키 노드 서버의 명령으로만 봅니다. 30초와 하루 1회는 가정한 값입니다.')
P.append(page('RecoveryBuilt','실시간 복구 저장 · 만든 화면','실시간 복구 저장','"실시간 복구 저장" 보드와 달라진 부분만 그렸습니다. 전송 지연 시간 대신 키 노드에만 있는 변경의 수를 보이고, 문제의 종류를 나누었습니다. 접근 정책과 세션 녹화는 아직 만들지 않아 표에 없습니다. 보기만 하는 화면이라 "복구 훈련 요청" 단추가 없습니다.',body,1320))
bare('RecoveryPair','복구 저장 서버 · 서버에서 쓰는 명령',f"""{hd('두 서버를 잇기','두 서버가 서로의 공개 키를 기억하게 합니다. 처음 한 번, 그리고 어느 한 쪽을 새로 세웠을 때 합니다.')}
{term('''[kms-rec-01]# dvc-recovery pair

K7QF2M-9TXAEN-…

On the key node, run

  kmsd recovery set kms-rec-01:8300

with the address the key node reaches this
server by, and type this code. It works once,
until 10:40, and is not shown again.'''.split(chr(10)))}
{term('''[kms-kr-01]# kmsd recovery set kms-rec-01:8300
Code, from "dvc-recovery pair" there:
Why is this needed? It is mailed and recorded: 처음 설치
Send everything this key node has, encrypted, to
kms-rec-01:8300? Type yes: yes
Approver's mail address: park.sec@corp.example
Their OTP:

Paired with kms-rec-01. The first whole copy is
on its way.
It is there. From now on every change follows
within a moment.'''.split(chr(10)))}
{nt('시안의 "노드 인증서"를 쓰지 않습니다. 복구 저장 서버가 필요한 날은 키 노드와 그 CA가 없어진 날이기 때문입니다. 이은 사실은 결재자 · 보안 관리자 · 감사자에게 메일로 갑니다.')}""",1130,maxw=560,zone='서버의 로컬 터미널',second=f"""{hd('키 노드가 없어졌을 때','되살리는 것은 사람이 합니다. 이전 키 노드가 켜져 있으면 먼저 끕니다.')}
{term('''[kms-rec-01]# dvc-recovery export kr.recovery
kr.recovery holds the key node as it was at
2026-12-24 09:41:07:
the whole copy that came at 2026-12-24 02:00:03,
412 changes and 1893 entries of the audit log
after it. It opens with the key shares of the
set be1f9211.

Take it to the server that is to be the key
node, and run

  kmsd restore kr.recovery'''.split(chr(10)))}
{term('''[새 서버]# kmsd restore kr.recovery
Key share, 1 of 3:
Key share, 2 of 3:
Key share, 3 of 3:'''.split(chr(10)))}
{nt('-before 로 시각을 정하면 그때의 상태로 만듭니다. 기록이 빠지거나 바뀌었으면 복원하지 않습니다. -check 를 붙이면 아무것도 바꾸지 않고 끝까지 열어 봅니다.')}""",note='설명: 시안에는 없던 "잇기" 명령과, 시안의 복원 절차 가운데 서버에서 치는 부분입니다. 코드와 숫자는 예시입니다.')
bare('KeyNodes','키 노드 여러 대 · 서버에서 쓰는 명령',f"""{hd('세 대를 하나로 묶기','첫 번째 노드에서 시작하고, 나머지를 한 대씩 들입니다. 이유와 결재자 1명의 OTP가 필요하고, 들인 사실은 메일로 갑니다.')}
{term('''[kms-kr-01]# kmsd cluster invite
Why is this needed? It is recorded: 3중화
Let one more key node have everything this one
has, encrypted? Type yes: yes
Approver's mail address: park.sec@corp.example
Their OTP:

Type this at the new key node, once, until 10:40:

  kmsd cluster join 10.20.0.11:8201

Code: K7QF2M-9TXAEN-…

Whoever has the code can bring in a machine of
theirs. Do not mail it.'''.split(chr(10)))}
{term('''[kms-kr-02]# kmsd cluster join 10.20.0.11:8201
Code, from "kmsd cluster invite" there:

[kms-kr-02]# kmsd unseal
Key share, 1 of 3:'''.split(chr(10)))}
{term('''[kms-kr-01]# kmsd cluster status
cluster  kms-kr-01; kms-kr-01 leads;
         3 of 3 are well

NAME       ROLE     SEALED  BEHIND  STATE
kms-kr-01  leads    no      0       well
kms-kr-02  follows  no      0       well
kms-kr-03  follows  no      0       well
kms-us-01  standby  yes     0       well'''.split(chr(10)))}
{nt('시안의 "노드 인증서" 대신 미리 기억한 공개 키로 서로를 알아봅니다. 노드 CA의 키는 봉인된 저장소 안에 있는데, 정전 뒤처럼 모두 봉인된 때에도 만나야 하기 때문입니다.')}""",1280,maxw=560,zone='키 노드 서버의 로컬 터미널',second=f"""{hd('한 대만 남았을 때','대기 복제본이나 남은 한 대를 새 원본으로 승격합니다. 다른 노드를 네트워크에서 떼거나 디스크를 지운 뒤에 합니다.')}
{term('''[kms-us-01]# kmsd cluster promote
kms-us-01 goes on alone from here, with
everything it was given. What the others did and
could not pass on is lost.

None of the others may start again as it is:
kms-kr-01, kms-kr-02, kms-kr-03.
There would be two that take themselves for the
original. Take them off the network, or erase
their disks, before you go on.

Why is this needed? It is recorded and mailed:
주 리전 화재
Are all of them down, for good? Type promote:
promote

Whoever enters a share agrees to this. 3 shares
are needed, from 3 people.
Key share 1 of 3:
Key share 2 of 3:
Key share 3 of 3:

kms-us-01 is the original now and works.'''.split(chr(10)))}
{nt('시안은 "운영자가 요청하고 결재자 1명이 승인"이었습니다. 리더가 없는 동안에는 감사 기록을 남길 수 없어 OTP를 확인할 수 없으므로, 키 조각을 가진 세 사람이 결정합니다. 비상 복구와 같습니다. 첫 기록과 메일에 이유와 조각 번호가 남습니다.')}
{nt('다른 노드가 하나라도 닿으면 하지 않습니다. 꺼져 있는 동안 빠진 노드도 마찬가지입니다. 거절된 승격은 기록에 남습니다. 과반이 살아 있으면 승격이 필요 없습니다. 몇 초 안에 저절로 이어집니다.')}""",note='설명: 시안의 "클러스터 노드"와 "대기 복제본 승격" 가운데 만들어진 부분입니다. 화면이 아니라 서버의 명령입니다. 시안의 개요와 상태 · 알림 화면은 아직 만들지 않았습니다. 코드와 숫자는 예시입니다.')
# ======== canvas
W={'StepUp':480,'MfaEnroll':480}
ROWS=[('설치 · 처음 한 번만',['Setup']),
 ('포털 · 포트 8443 · 사내망 전체',['Signup','SignupRefused','Activate','RecoveryCodes','MfaSettings','MfaEnroll']),
 ('장비 접속 · 포트 9443 · 장비 사용자의 IP만',['Login','Targets','StepUp','Terminal','WebSession','MyRequests']),
 ('관리 콘솔 · 포트 9444 · 접속 통제와 결재',['Monitor','AccessApprovals','Sessions','Policy','Vault','AclCheck','LogCheck','Admins','Requests','Decide','Network']),
 ('관리 콘솔 · 키 관리',['Main','Keys','Unseal','Clients','Certs','Approvals']),
 ('관리 콘솔 · 시스템',['Health','Recovery','Audit','Settings','Upgrade','Signing']),
 ('설명 · 계정 신청 흐름과 통보 메일',['Process','Mails']),
 ('확인 대기 · 만들면서 더한 화면 · 사용자가 아직 확인하지 않음',['PortalLogin','PasswordChange','OtpAgain','RecoveryAgain','IpChange','UserDetail','AccountAct','NetworkBuilt','Emergency','Rekey','CertsBuilt','NodeEnroll','RecoveryBuilt','RecoveryPair','KeyNodes'])]
PD={n:(t,h) for n,t,h in P}
boards={}; notes={}; order=[]; y=0
for i,(lab,names) in enumerate(ROWS):
    notes[f't{i+1}']={'x':0,'y':y,'text':lab,'kind':'title1','maxW':5000}
    y+=300; x=0; mh=0
    for n in names:
        t,h=PD[n]; w=W.get(n,1280)
        b={'x':x,'y':y,'w':w,'h':h,'title':t}
        if w==1280: b['expand']='fill'
        b['is_interactive']=True
        boards[n+'.dc.html']=b; order.append(n+'.dc.html'); x+=w+80; mh=max(mh,h)
    y+=mh+220
assert set(PD)==set(n[:-8] for n in order),set(PD)^set(n[:-8] for n in order)
c={"v":3,"createdOnFiles":{"v":1,"at":"2026-12-24T01:50:00Z"},"title":"the DVC Gate KMS 시안","launch":{"view":"canvas"},"pages":[],"boards":boards,"order":order,"notes":notes,"designSystems":[]}
json.dump(c,open(os.path.join(R,'canvas.json'),'w'),ensure_ascii=False)
