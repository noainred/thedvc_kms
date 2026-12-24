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
                pad='; padding-top: 8px; padding-bottom: 8px' if '<button' in c or '<a data-lb' in c else ''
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
 ('시스템',[('Health','상태 · 알림'),('Recovery','복구'),('Audit','키 감사 로그'),('Settings','설정'),('Upgrade','업그레이드'),('Signing','릴리스 서명')]),
 ('서버 관리',[('Servers','서버 목록'),('ServerDetail','서버 상세'),('ServerOps','조작 · 작업'),('ServerEvents','알람 · 이벤트'),('BmcCheck','BMC 점검'),('ServerAdd','서버 등록')])]
def page(name,title,h1,lead,body,h,script='renderVals() { return {}; }'):
    h+=56
    gi=next((i for i,(g,it) in enumerate(GROUPS) if any(f==name for f,_ in it)),0)
    tabs=''
    for i,(g,it) in enumerate(GROUPS):
        st='background: #1D4ED8; color: #FFFFFF' if i==gi else 'background: #F3F4F6; color: #374151'
        tabs+=f'<a href="{it[0][0]}.dc.html" style="display: inline-flex; align-items: center; height: 44px; padding: 0 16px; border-radius: 8px; font-size: 14px; font-weight: 500; {st}">{g}</a>'
    zone=chip('관리 콘솔 · 9444','n')
    links=''
    for f,l in GROUPS[gi][1]:
        cur = f==name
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
<span style="margin-left: auto; display: inline-flex; align-items: center; gap: 16px">{zone}<a href="Targets.dc.html" style="display: inline-flex; align-items: center; height: 44px; font-size: 14px; font-weight: 500">장비 접속 화면</a></span>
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
body=stats([('루트 키','1','키 조각 5개 중 3개로 봉인 해제'),('용도별 키','8','사용 중 6 · 비활성 1 · 삭제 예정 1'),('감싼 데이터 키','1,284','항목마다 데이터 키 1개'),('다음 정기 회전','01-15','vault-cred-eu')])
body+=sec('용도별 키',table([('키 이름',14,L),('용도',19,L),('리전 범위',8,L),('현재 버전',8,L),('마지막 회전',11,L),('다음 회전',11,L),('상태',9,L),('동작',20,Rr)],[
 [mono('vault-cred-kr'),'장비 계정 비밀번호 · SSH 키','한국',mono('v4'),'2026-12-01','2027-03-01',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('vault-cred-us'),'장비 계정 비밀번호 · SSH 키','미주',mono('v4'),'2026-12-01','2027-03-01',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
 [mono('vault-cred-eu'),'장비 계정 비밀번호 · SSH 키','유럽',mono('v3'),'2026-10-15','2027-01-15',chip('회전 임박','a'),btn('회전')+' '+btn('비활성화','r')],
 [mono('otp-seed'),'사용자 OTP 시드','전체',mono('v2'),'2026-11-10','2027-02-10',chip('정상'),btn('회전')+' '+btn('비활성화','r')],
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
P.append(page('Keys','키 관리','키 관리','루트 키가 용도별 키를 감싸고, 용도별 키가 항목별 데이터 키를 감쌉니다. 게이트 노드는 감싸기와 풀기를 요청만 합니다.',body,1530))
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
body=stats([('등록된 호출자','6','게이트 노드 3 · 기타 3'),('유효한 인증서','5','수명 24시간 · 자동 갱신'),('폐기된 인증서','1','relay-eu-02 · 탈취 의심'),('풀기를 요청할 수 있는 호출자','3','게이트 노드만')])
body+=sec('호출자',table([('호출자',13,L),('종류',13,L),('리전',8,L),('쓸 수 있는 키',20,L),('허용 작업',14,L),('인증서 만료',12,L),('상태',10,L),('동작',10,Rr)],[
 [mono('gate-kr-01'),'게이트 노드','한국',mono('vault-cred-*')+' '+mono('otp-seed'),'감싸기 · 풀기','18시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('gate-kr-02'),'게이트 노드','한국',mono('vault-cred-*')+' '+mono('otp-seed'),'감싸기 · 풀기','18시간 뒤',chip('일시 차단','r'),btn('폐기','r')],
 [mono('gate-kr-03'),'게이트 노드','한국',mono('vault-cred-*')+' '+mono('otp-seed'),'감싸기 · 풀기','21시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('audit-writer'),'감사 기록기','한국',mono('audit-sign'),'서명','20시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('relay-us-01'),'리전 중계 노드','미주',mono('node-ca'),'인증서 갱신','9시간 뒤',chip('정상'),btn('폐기','r')],
 [mono('relay-eu-02'),'리전 중계 노드','유럽',mono('node-ca'),'인증서 갱신','만료 전 폐기',chip('폐기됨','a'),btn('재발급')],
],1080),'리전 중계 노드는 풀기를 요청할 수 없고 자기 인증서 갱신만 합니다. 장비 값은 게이트 노드가 세션마다 하나씩 내려줍니다. 리전 중계 노드는 여러 리전을 쓸 때의 예시이며, 둘지는 아직 정하지 않았습니다.')
pol=''.join(f'<div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">{a}</div><div style="font-size: 14px; line-height: 1.6; color: #374151">{b}</div><div style="font-size: 13px; line-height: 1.6; color: #4B5563">{c}</div></div>' for a,b,c in [
 ('승인 묶기','풀기 요청에는 승인된 세션의 서명된 증명이 있어야 합니다.','게이트 노드가 장악돼도 승인 없이 금고 전체를 훑을 수 없습니다.'),
 ('속도 제한','호출자 한 곳당 1분에 풀기 20건까지 허용합니다.','넘으면 그 호출자를 일시 차단하고 키 관리자와 보안 관리자에게 알립니다. 20건은 가정한 값입니다.'),
 ('리전 · 장비 범위','암호문에 리전과 장비 ID를 함께 묶어 암호화합니다.','다른 장비나 다른 리전의 암호문으로 바꿔 요청하면 복호화가 실패합니다.'),
 ('증명의 유효 시간 · 일회성','승인 증명은 발급 뒤 60초 안에 한 번만 쓸 수 있습니다.','쓴 증명의 번호를 3노드가 공유해 다른 노드에서도 다시 쓸 수 없습니다. 60초는 가정한 값입니다.')])
body+=sec('풀기 요청이 통과해야 하는 조건',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px">{pol}</div>')
P.append(page('Clients','호출자와 정책','호출자 · 정책','키 노드에 요청할 수 있는 호출자와 각 호출자가 쓸 수 있는 키를 정합니다. 모든 호출자는 단기 인증서로 서로 인증합니다.',body,1095))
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
],1140),'계정은 회사 이메일이며 화면에는 @ 앞부분만 표시합니다. 결재자의 이름, 이메일, 전화번호는 계정 정보에 등록된 값을 접수 메일과 접수 화면에 보여 줍니다. 계정과 권한은 게이트 노드가 아닌 키 노드 쪽에 저장해, 게이트 노드가 장악돼도 계정과 권한을 바꿀 수 없게 합니다. 계정 잠금은 막는 방향의 조치라 보안 관리자가 바로 실행하고, 잠그면 방화벽의 허용 IP도 함께 빠집니다. admin은 서버실 로컬 터미널에서만 쓰는 비상 계정입니다.')
body+=sec('MFA 정책',cards([
 ('MFA 필수','모든 계정 · 예외 없음','등록하지 않은 계정은 어떤 장비에도 접속할 수 없습니다'),
 ('로그인','OTP + 이메일 인증번호','둘 다 맞아야 로그인 · 보안키(FIDO2)는 OTP 대신 사용 가능'),
 ('재인증','민감한 작업마다','승인 필요 장비 접속, 권한 변경, 녹화 내려받기, 결재'),
 ('코드 재사용','차단','한 번 쓴 코드는 거부'),
 ('실패 잠금','5회 실패 시 15분','보안 관리자에게 알림'),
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
def bare(name,title,inner,h,script='renderVals() { return {}; }',maxw=480,zone='포털 · 8443'):
    doc=head.replace('<title>키 관리 개요</title>',f'<title>{title}</title>')+f"""<div style="min-height: {h}px; box-sizing: border-box; padding: 48px 24px; display: flex; align-items: center; justify-content: center">
<main style="width: 100%; max-width: {maxw}px; background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 32px; box-sizing: border-box; display: flex; flex-direction: column; gap: 20px">
<div style="display: flex; align-items: center; gap: 10px; font-size: 16px; font-weight: 700"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#1D4ED8" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"></circle><path d="M11 12l9-9"></path><path d="M16 7l3 3"></path></svg>the DVC Gate KMS<span style="margin-left: auto">{chip(zone,'n')}</span></div>
{inner}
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
<div style="display: flex; flex-wrap: wrap; gap: 8px"><button type="button" style="flex: 1 1 160px; height: 44px; border-radius: 8px; border: 1px solid #1D4ED8; background: #FFFFFF; color: #1D4ED8; font: inherit; font-size: 14px; font-weight: 500">인증번호 다시 받기</button><button type="button" style="flex: 1 1 160px; height: 44px; border-radius: 8px; border: 1px solid #9CA3AF; background: #FFFFFF; color: #374151; font: inherit; font-size: 14px; font-weight: 500">복구 코드로 로그인</button></div>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">둘 중 어느 쪽이 틀렸는지는 알려 주지 않습니다. 5번 틀리면 계정이 15분 동안 잠기고 보안 관리자에게 알립니다. 복구 코드는 메일을 받을 수 없을 때 이메일 인증번호를 대신합니다. 5분, 5번, 15분은 가정한 값입니다.</p>"""
bare('Login','로그인 · OTP와 이메일 인증',sif('a','true',lg1)+sif('b','false',lg2),900,"""state = { step: 0 };
renderVals() {
const s = this.state.step;
return { a: s === 0, b: s === 1, next: () => this.setState({ step: 1 }) };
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
# ---- Requests (admin)
act=sif('pending','true','<span style="display: inline-flex; gap: 8px"><button type="button" onClick="{{ approve }}" style="height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid #1D4ED8; background: #1D4ED8; color: #FFFFFF; font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap">승인</button>'+btn('거부','r')+'</span>')+sif('approved','false',chip('승인 완료 · 통보 메일 발송'))
prog=sif('pending','true',chip('1 / 2 · jung.ciso','a'))+sif('approved','false',chip('2 / 2'))
body=stats([('계정 신청 대기','{{ waiting }}','이메일 인증을 마친 신청만'),('이메일 인증 대기','1','목록에 올리지 않음 · 24시간 뒤 삭제'),('활성화 대기','{{ activating }}','승인됐지만 MFA 미등록'),('메일 발송 실패','1','R-0030 · 재시도 중')])
body+=sec('계정 신청 대기',table([('접수 번호',9,L),('계정',10,L),('신청 역할',8,L),('소속',11,L),('신청 IP',11,L),('이메일',9,L),('접수 시각',10,L),('승인',13,L),('동작',19,Rr)],[
 [mono('R-0031'),mono('han.dr'),'운영자','스토리지운영팀',mono('10.20.2.31'),chip('인증됨'),mono('12-24 09:20'),prog,act],
 [mono('R-0032'),mono('yoon.audit'),'감사자','정보보호팀',mono('10.20.1.21'),chip('인증됨'),mono('12-24 10:02'),chip('0 / 2','n'),'<span style="display: inline-flex; gap: 8px">'+btn('승인')+btn('거부','r')+'</span>'],
],1120),'신청은 결재 권한이 있는 사람 전원에게 가고, 그중 서로 다른 2명이 승인해야 합니다. 지금 결재 권한 보유자는 3명입니다. 결재자는 신청한 역할 그대로 승인하거나 거부합니다. 거부할 때는 사유를 적어야 하며, 그 사유가 신청자에게 메일로 갑니다.')
det=''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; font-size: 14px; line-height: 1.6"><span style="color: #4B5563; white-space: nowrap">{a}</span><span style="text-align: right">{b}</span></div>' for a,b in [('신청자','한○○ · 스토리지운영팀'),('계정 (이메일)','han.dr@[회사 도메인]'),('전화번호','[전화번호]'),('신청 IP',mono('10.20.2.31')),('신청 역할','운영자'),('신청 사유','DR 센터 노드 운영 담당 배정'),('접수','12-24 09:20 · 만료 12-31')])
chk=''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; font-size: 14px; line-height: 1.6"><span>{a}</span>{b}</div>' for a,b in [('이메일 인증',chip('인증됨')),('회사 메일 주소',chip('일치')),('같은 메일의 기존 계정',chip('없음')),('신청 IP가 관리 대역 안',chip('일치')),('같은 IP를 쓰는 다른 계정',chip('없음')),('인사 정보 대조',chip('[연동 여부 미정]','n')),('1차 승인',chip('jung.ciso · 09:48'))])
body+=sec('신청 상세 · R-0031',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px"><div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">신청 내용</div>{det}</div><div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 16px; font-weight: 700">확인 항목</div>{chk}</div><div style="background: #FFFFFF; border: 1px solid #DFE3EA; border-radius: 12px; padding: 20px; display: flex; flex-direction: column; gap: 10px"><div style="font-size: 16px; font-weight: 700">거부할 때</div><label for="rej" style="font-size: 13px; font-weight: 500">거부 사유 (신청자에게 전달됨)</label><textarea id="rej" rows="3" style="padding: 10px 12px; border: 1px solid #9CA3AF; border-radius: 8px; font: inherit; font-size: 14px; box-sizing: border-box; width: 100%"></textarea><div>{btn("사유를 적고 거부","r")}</div></div></div>')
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
P.append(page('Requests','계정 · 권한 결재','계정 · 권한 결재','신청자가 포털에서 올린 계정 신청과, 계정과 권한에 대한 그 밖의 요청을 확인하고 승인하거나 거부합니다. 결과는 요청자에게 메일로 알립니다.',body,1750,script3))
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
 ('보내는 주소','[발신 주소]','회사 메일 서버를 거쳐 발송 · 관리망에서 발송 가능 확인됨'),
 ('실패하면','3번 재시도 뒤 알림','운영자에게 알리고, 계정 · 권한 결재 화면에서 재발송 가능'),
 ('발송 기록','감사 로그에 남김','누구에게 어떤 종류를 언제 보냈는지 · 본문은 남기지 않음')]),'이 밖에 만료 알림, 활성화 완료 알림, 새 활성화 코드, 접속 IP 변경 결과 메일이 있습니다. 메일에는 IP와 내부 주소를 싣지 않습니다. 접수 완료 메일에는 요청에 따라 결재자의 이름, 이메일, 전화번호를 싣고, 장비 접속 요청과 접속 IP 변경 요청에도 같은 형식을 씁니다.')
P.append(page('Mails','통보 메일','통보 메일','계정 신청의 단계, 로그인, 장비 접속과 명령 요청 때 보내는 메일입니다. 신청자는 메일만 보고도 지금 어느 단계인지와 누가 결재하는지 알 수 있습니다.',body,2140))
# ---- Activate
qr='<div role="img" aria-label="OTP 등록용 QR 코드 자리" style="width: 148px; height: 148px; border: 1px dashed #9CA3AF; border-radius: 8px; display: flex; align-items: center; justify-content: center; font-size: 13px; color: #4B5563; background: #F9FAFB">QR 코드</div>'
bare('Activate','계정 활성화',f"""<div><h1 style="margin: 0; font-size: 24px; font-weight: 700">계정 활성화</h1><p style="margin: 8px 0 0; font-size: 14px; line-height: 1.6; color: #4B5563">승인 통보 메일로 받은 코드를 넣고, 비밀번호를 정한 뒤 OTP를 등록합니다. 끝나면 신청한 IP에서 역할에 맞는 화면(장비 접속 9443, 관리 콘솔 9444)이 열립니다.</p></div>
{fld('ac','활성화 코드','text','승인 통보 메일의 코드')}
{fld('np','새 비밀번호','password','','12자 이상 · 영문, 숫자, 기호 포함')}
{fld('np2','새 비밀번호 확인','password')}
<div style="display: flex; flex-wrap: wrap; gap: 16px; align-items: center">{qr}<div style="flex: 1 1 200px; font-size: 13px; line-height: 1.7; color: #4B5563">인증 앱으로 QR 코드를 읽은 뒤, 앱에 표시된 6자리를 아래에 입력하세요. 보안 키(FIDO2)는 로그인한 뒤 내 설정에서 추가할 수 있습니다.</div></div>
{fld('oc','OTP 6자리','text','000000')}
<a href="Login.dc.html" style="display: flex; align-items: center; justify-content: center; height: 44px; border-radius: 8px; background: #1D4ED8; color: #FFFFFF; font-size: 15px; font-weight: 500">활성화하고 로그인하기</a>
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">코드는 한 번 쓰면 무효가 되고 5번 틀리면 폐기됩니다. 24시간이 지났거나 폐기됐다면 보안 관리자에게 새 코드를 요청하세요. 활성화가 끝나면 메일을 받을 수 없을 때 쓰는 복구 코드 6개를 한 번만 보여 줍니다.</p>""",1060)

# ---- Network
body=stats([('허용된 접속 IP','4','계정마다 1개 · 그 밖은 모두 차단'),('적용 대기','3','승인 대기 2 · 활성화 대기 1'),('방화벽 동기화','3 / 3 노드','마지막 적용 12-24 09:13'),('차단된 접속 시도','7','오늘 · 포트 9443과 9444')])
body+=sec('접속 창구 분리',table([('창구',12,L),('포트',8,L),('닿을 수 있는 곳',20,L),('하는 일',36,L),('인증',24,L)],[
 ['포털',mono('8443'),'사내망 전체','계정 신청, 이메일 인증, 계정 활성화, 내 보안 설정, 접속 IP 변경 신청. 장비와 키 정보는 보이지 않습니다.','신청은 이메일 인증번호 · 내 설정은 로그인'],
 ['장비 접속',mono('9443'),'장비 사용자 역할이 있는 계정의 IP만','접속 대상 목록, SSH와 웹 세션, 접속과 명령 요청, 내 요청의 진행 상황','이메일 + 비밀번호, 그리고 OTP + 이메일 인증번호'],
 ['관리 콘솔',mono('9444'),'관리 역할이나 결재 권한이 있는 계정의 IP만','결재, 모니터링, 세션 기록, 접근 정책, 금고, 보안 점검, 로그 점검, 사용자, 키, 서버 상태, 감사 로그','장비 접속과 같은 로그인 · 역할에 따라 보이는 메뉴가 다름'],
 ['키 API',mono('8200'),'게이트 노드만','금고 비밀번호를 감싸고 푸는 요청','노드 인증서 (상호 인증)'],
 ['클러스터',mono('8201'),'키 노드끼리만','복제와 리더 선출','노드 인증서'],
 ['복구 전송',mono('8300'),'키 노드 → 복구 저장 서버','복구용 데이터 실시간 전송','노드 인증서'],
 ['릴리스 받기',mono('443'),'게이트 노드 → 릴리스 저장소 한 곳','새 버전 확인과 내려받기. 나가는 방향만 열고, 키 노드는 밖으로 나가지 않습니다.','TLS + 릴리스 서명'],
 ['장비 쪽 연결','장비별','게이트 노드 → 장비 관리 주소','SSH와 HTTPS로 장비에 대신 접속합니다. 장비는 게이트 노드에서 오는 접속만 받도록 설정하고, 보안 점검과 로그 점검으로 확인합니다.','금고의 장비 계정'],
 ['설치 화면','로컬','서버 자신에서만','최초 관리자 등록. 설치를 마치면 닫히고 다시 열 수 없습니다.','설치 토큰'],
 ['서버 직접 접속','없음','서버실 로컬 터미널만','방화벽이나 계정이 모두 잠겼을 때의 비상 복구 · 2명 입회','[비상 절차 미정]'],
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
 ('모두 잠겼을 때','로컬 터미널에서 복구','허용 목록이 잘못돼 아무도 못 들어오면 서버실에서 2명 입회로 되돌립니다')]))
P.append(page('Network','접속 분리와 방화벽','접속 분리 · 방화벽','계정을 다루는 포털, 장비에 접속하는 화면, 관리 콘솔을 서로 다른 포트와 서버로 나누고, 장비 접속 화면과 관리 콘솔은 승인된 IP에서만 열립니다.',body,2177))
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
body+=sec('업그레이드 설정',cfg,'새 버전 확인과 내려받기는 게이트 노드 한 대가 하고, 받은 릴리스를 내부로 나눠 줍니다. 키 노드는 밖으로 나가지 않고 게이트 노드에서 받은 파일의 서명을 스스로 다시 확인합니다. 감시 폴더에 넣은 파일도 같은 서명 확인을 거칩니다. 확인 주기와 시간대는 가정한 값입니다.')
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
ck=''.join(f'<div style="display: flex; justify-content: space-between; gap: 16px; align-items: center; font-size: 14px; line-height: 1.6"><span>{a}</span>{b}</div>' for a,b in [('설치 토큰',chip('확인됨 · 30분 뒤 만료')),('결재 권한 보유자 3명 이상',chip('3명')),('감사자 1명 이상',chip('1명')),('메일 발송 시험',chip('성공'))])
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
<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">이 화면은 서버 자신에서만 열리고, 서버 콘솔에 한 번 출력되는 설치 토큰이 있어야 합니다. 설치를 마치면 다시 열 수 없습니다. 최초 관리자도 메일로 받은 활성화 코드로 비밀번호와 OTP를 직접 등록해야 로그인할 수 있고, 누가 등록됐는지는 감사 로그의 첫 기록으로 남습니다. 결재자 본인이 요청할 때도 다른 2명이 결재할 수 있도록 결재 권한 보유자는 3명 이상이어야 하고, 부재를 생각하면 4명 이상을 권장합니다. 루트 키를 만들고 키 조각을 나누는 일은 이 화면 다음 단계이며, 설치 절차에 넣을지는 아직 정하지 않았습니다. 30분과 최소 인원은 가정한 값입니다.</p>""",1270,maxw=920,zone='설치 · 서버 로컬 전용')
# ======== physical servers (proposal, not yet agreed): inventory, detail, operations, alarms, BMC checks, enrolment
# Every server is reached through its management board (BMC) over Redfish. Names, models and numbers are examples.
import math
def lbtn(t,href,primary=False):
    st='background: #1D4ED8; color: #FFFFFF' if primary else 'background: #FFFFFF; color: #1D4ED8'
    return f'<a data-lb href="{href}" style="display: inline-flex; align-items: center; height: 44px; padding: 0 14px; border-radius: 8px; border: 1px solid #1D4ED8; {st}; font-size: 14px; font-weight: 500; white-space: nowrap">{t}</a>'
SST={'ok':('정상','g'),'warn':('경고','a'),'crit':('위험','r'),'unk':('수집 실패','n')}
def sst(k): return chip(*SST[k])
SV=[('db-prod-01','ok','on','Dell R760','A-01',20,2,'주문 DB'),
 ('db-prod-02','warn','on','Dell R760','A-01',18,2,'주문 DB'),
 ('app-prod-01','ok','on','HPE DL380 Gen11','A-01',14,2,'주문 API'),
 ('app-prod-02','ok','on','HPE DL380 Gen11','A-01',12,2,'주문 API'),
 ('app-prod-03','crit','on','HPE DL380 Gen11','A-02',20,2,'주문 API'),
 ('app-prod-04','ok','on','HPE DL380 Gen11','A-02',18,2,'주문 API'),
 ('bk-media-01','warn','on','Dell R760xd2','A-02',12,2,'백업'),
 ('mon-01','ok','on','Lenovo SR630 V3','A-02',10,1,'모니터링'),
 ('esx-mgmt-01','ok','on','Dell R660','A-03',20,1,'가상화'),
 ('esx-mgmt-02','ok','off','Dell R660','A-03',19,1,'가상화'),
 ('db-dr-01','ok','on','Dell R760','D-01',20,2,'DR 주문 DB'),
 ('app-dr-01','unk','unk','HPE DL380 Gen11','D-01',18,2,'DR 주문 API')]
assert len(SV)==12 and sum(s[1]=='ok' for s in SV)==8 and sum(s[2]=='on' for s in SV)==10
SALM={'esx-mgmt-02':'없음 · 작업 S-0041로 꺼 둠','db-prod-02':'전원 공급 장치 2 · 이중화 상실','app-prod-03':'메모리 DIMM B4 오류','bk-media-01':'디스크 베이 7 고장 예측','app-dr-01':'BMC 응답 없음 · 06:05부터'}
SPW={'on':'켜짐','off':'꺼짐','unk':'알 수 없음'}
def uloc(r,u,n): return f'{r} · U{u}' if n==1 else f'{r} · U{u}–{u+n-1}'
CARET='<svg aria-hidden="true" width="12" height="12" viewBox="0 0 12 12" fill="none" stroke="#4B5563" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.5 4.5l3.5 3.5 3.5-3.5"></path></svg>'
def tree(rows):
    o=''
    for d,l,c,flag,cur,par in rows:
        st='background: #EFF6FF; color: #1E3A8A; font-weight: 700' if cur else 'color: #161A22; font-weight: 500'
        ic=CARET if par else '<span style="width: 12px"></span>'
        fl=f'<span style="font-size: 12px; font-weight: 500; color: #7F1D1D; white-space: nowrap">{flag}</span>' if flag else ''
        ac=' aria-current="true"' if cur else ''
        o+=f'<li><a href="Servers.dc.html"{ac} style="display: flex; align-items: center; gap: 8px; min-height: 44px; padding: 0 12px 0 {12+d*18}px; border-radius: 8px; font-size: 14px; {st}">{ic}<span style="flex: 1; min-width: 0">{l}</span>{fl}<span style="font-size: 13px; font-weight: 400; color: #4B5563">{c}</span></a></li>'
    return f'<ul style="list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 2px">{o}</ul>'
def seg(opts,cur=0):
    o=''
    for i,t in enumerate(opts):
        st='background: #1D4ED8; color: #FFFFFF; border-color: #1D4ED8' if i==cur else 'background: #FFFFFF; color: #374151; border-color: #9CA3AF'
        pr='true' if i==cur else 'false'
        o+=f'<button type="button" aria-pressed="{pr}" style="flex: 1; height: 44px; border: 1px solid; {st}; border-radius: 8px; font: inherit; font-size: 14px; font-weight: 500">{t}</button>'
    return f'<div style="display: flex; gap: 8px">{o}</div>'
def rack(name,sub,top=22,bot=9):
    n=top-bot+1; g=''
    for i in range(n):
        g+=f'<div style="grid-column: 1; grid-row: {i+1}; font-size: 11px; color: #4B5563; text-align: right; line-height: 24px">{top-i}</div><div style="grid-column: 2; grid-row: {i+1}; background: #F3F4F6; border-radius: 4px"></div>'
    for s in SV:
        if s[4]!=name: continue
        u,k=s[5],s[6]; bg,fg=CH[SST[s[1]][1]]
        word=SST[s[1]][0] if s[2]!='off' else '꺼짐'
        if s[2]=='off': bg,fg=CH['n']
        g+=f'<div style="grid-column: 2; grid-row: {top-(u+k-1)+1} / span {k}; background: {bg}; color: {fg}; border-radius: 4px; padding: 0 10px; display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 12px; overflow: hidden; white-space: nowrap"><span style="font-family: \'JetBrains Mono\', monospace; font-weight: 500">{s[0]}</span><span>{word}</span></div>'
    return f'<div style="{card}; display: flex; flex-direction: column; gap: 12px"><div style="display: flex; align-items: baseline; justify-content: space-between; gap: 8px"><h3 style="margin: 0; font-size: 15px">랙 {name}</h3><span style="font-size: 13px; color: #4B5563">{sub}</span></div><div role="img" aria-label="랙 {name} 배치: {sub}" style="display: grid; grid-template-columns: 20px minmax(0, 1fr); grid-template-rows: repeat({n}, 24px); gap: 2px 8px">{g}</div></div>'
def twocol(side,main):
    return f'<div style="display: flex; flex-wrap: wrap; gap: 24px; align-items: flex-start"><div style="flex: 0 0 280px; max-width: 100%">{side}</div><div style="flex: 1 1 600px; min-width: 0; display: flex; flex-direction: column; gap: 16px">{main}</div></div>'
def banner2(k,t):
    b,c=CH[k]; return f'<div role="status" style="padding: 14px 16px; background: {b}; color: {c}; border-radius: 8px; font-size: 14px; line-height: 1.6">{t}</div>'
# ---- Servers: the inventory, by place
body=stats([('등록된 서버','12','Dell 6 · HPE 5 · Lenovo 1'),('하드웨어 상태','정상 8','경고 2 · 위험 1 · 수집 실패 1'),('전원','켜짐 10','꺼짐 1 · 알 수 없음 1'),('마지막 수집','12-24 09:30','5분마다 · 다음 09:35')])
side=f'<nav aria-label="법인과 위치" style="{card}; padding: 12px; display: flex; flex-direction: column; gap: 12px">'+seg(['법인별','서비스별'])+tree([
 (0,'전체 서버','12','',True,True),
 (1,'Seoul 법인','10','',False,True),
 (2,'전산실 A','10','',False,True),
 (3,'랙 A-01','4','경고 1',False,False),
 (3,'랙 A-02','4','위험 1 · 경고 1',False,False),
 (3,'랙 A-03','2','',False,False),
 (1,'Busan 법인','2','',False,True),
 (2,'랙 D-01','2','수집 실패 1',False,False)])+'</nav>'
flt=f'<div role="search" aria-label="서버 검색" style="{card}; display: flex; flex-wrap: wrap; gap: 16px; align-items: end">'
flt+='<div style="flex: 2 1 220px">'+lab('s-q','검색',tin('s-q',ph='서버 이름, 일련번호, 모델'))+'</div>'
flt+='<div style="flex: 1 1 140px">'+lab('s-st','상태',sel('s-st',['전체','정상','경고','위험','수집 실패']))+'</div>'
flt+='<div style="flex: 1 1 140px">'+lab('s-vd','제조사',sel('s-vd',['전체','Dell','HPE','Lenovo']))+'</div>'
flt+='<span style="display: inline-flex; gap: 8px">'+btn('내보내기 (CSV)')+lbtn('서버 등록','ServerAdd.dc.html',True)+'</span></div>'
nw=lambda x: f'<span style="white-space: nowrap">{x}</span>'
rows=[[nw(mono(s[0])),sst(s[1]),SALM.get(s[0],'—'),nw(SPW[s[2]]),nw(s[3]),nw(f'{s[4]} · U{s[5]}'),nw(s[7]),lbtn('열기','ServerDetail.dc.html')] for s in SV]
tb=table([('서버',14,L),('상태',11,L),('열린 알람',21,L),('전원',10,L),('모델',15,L),('위치',11,L),('서비스',10,L),('동작',8,Rr)],rows,900)
body+=secx(sech('서버 목록','전체 서버 12대'),twocol(side,flt+tb),'왼쪽에서 법인, 전산실, 랙을 고르면 그 안의 서버만 보입니다. "서비스별"로 바꾸면 같은 서버를 서비스 묶음으로 봅니다. 상태는 각 서버의 관리 보드(BMC)가 알려 주는 하드웨어 상태이고, 운영체제 안쪽의 상태(사용률, 서비스 동작)는 여기에 나오지 않습니다. 수집에 실패한 서버는 "정상"으로 치지 않습니다. 장비 사용자는 접근 정책이 허용한 서버만 봅니다.')
body+=sec('랙 배치','<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px">'+rack('A-01','4대 · 경고 1')+rack('A-02','4대 · 위험 1 · 경고 1')+rack('A-03','2대 · 꺼짐 1')+rack('D-01','2대 · 수집 실패 1')+'</div>','목록의 위치는 서버가 놓인 가장 아래 칸입니다. 왼쪽 숫자는 랙의 칸(U) 번호이고 U9 ~ U22만 그렸습니다. 랙과 칸 번호는 서버를 등록할 때 사람이 적는 값입니다. 관리 보드는 자기가 랙의 어디에 있는지 알지 못합니다. 서버 이름, 모델, 배치는 모두 예시입니다.')
P.append(page('Servers','서버 목록 · 물리 서버','서버 목록','물리 서버를 법인과 서비스로 묶어 한 화면에서 봅니다. 서버마다 달린 관리 보드(BMC)에서 표준 방식(Redfish)으로 부품 목록과 상태를 읽어 옵니다.',body,1973))
# ---- ServerDetail: one server
def spark(vals,label,w=240,h=56):
    lo,hi=min(vals),max(vals); n=len(vals)
    pts=[(round(5+i*(w-10)/(n-1),1),round(h-7-(v-lo)/((hi-lo) or 1)*(h-14),1)) for i,v in enumerate(vals)]
    d='M'+' L'.join(f'{x} {y}' for x,y in pts); x,y=pts[-1]
    return f'<svg role="img" aria-label="{label}" viewBox="0 0 {w} {h}" style="display: block; width: 100%; height: auto"><path d="M5 {h-1} H{w-5}" stroke="#DFE3EA" stroke-width="1"></path><path d="{d}" fill="none" stroke="#1D4ED8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"></path><circle cx="{x}" cy="{y}" r="4" fill="#1D4ED8" stroke="#FFFFFF" stroke-width="2"></circle></svg>'
def tile(label,vals,unit,fmt='{:.0f}'):
    cur=fmt.format(vals[-1]); lo=fmt.format(min(vals)); hi=fmt.format(max(vals))
    return f'<div style="{card}; display: flex; flex-direction: column; gap: 8px"><div style="font-size: 13px; color: #4B5563">{label}</div><div style="font-size: 28px; font-weight: 700">{cur} <span style="font-size: 15px; font-weight: 500; color: #4B5563">{unit}</span></div>'+spark(vals,f'{label} 최근 24시간: 최저 {lo}, 최고 {hi}, 지금 {cur} {unit}')+f'<div style="display: flex; justify-content: space-between; font-size: 12px; color: #4B5563"><span>어제 09:30</span><span>최저 {lo} · 최고 {hi}</span><span>지금</span></div></div>'
def wave(base,amp,ph,n=48,k=1.0):
    return [base+amp*math.sin((i/n)*2*math.pi*k+ph)+amp*0.22*math.sin(i*1.7+ph*3)+amp*0.15*math.sin(i*0.37+ph) for i in range(n)]
act='<div style="display: flex; flex-wrap: wrap; align-items: center; gap: 12px">'+sst('crit')+chip('전원 켜짐','n')+chip('HPE iLO 6','n')+'<span style="margin-left: auto; display: inline-flex; flex-wrap: wrap; gap: 8px">'+lbtn('콘솔 열기','StepUp.dc.html',True)+lbtn('전원 조작 요청','ServerOps.dc.html')+btn('식별등 켜기')+'</span></div>'
tabs='<nav aria-label="서버 상세 구역" style="display: flex; flex-wrap: wrap; gap: 0 24px; border-bottom: 1px solid #DFE3EA">'
for i,(a,t) in enumerate([('sum','요약'),('sen','센서'),('hw','하드웨어'),('fw','펌웨어'),('ev','이벤트'),('task','작업')]):
    st='color: #161A22; font-weight: 700; border-bottom: 2px solid #1D4ED8' if i==0 else 'color: #4B5563; font-weight: 500; border-bottom: 2px solid transparent'
    tabs+=f'<a href="#{a}" style="display: inline-flex; align-items: center; height: 44px; padding: 0 4px; font-size: 14px; {st}">{t}</a>'
tabs+='</nav>'
body='<div style="font-size: 13px; color: #4B5563"><a href="Servers.dc.html">전체 서버</a> › Seoul 법인 › 전산실 A › 랙 A-02 › app-prod-03</div>'+act+tabs
body+=banner2('r','<b>위험 · 메모리 DIMM B4에서 정정할 수 없는 오류</b> · 12-24 08:52 · 알람 메일 발송됨 · 교체를 위한 정상 종료 요청 <a href="ServerOps.dc.html" style="color: #7F1D1D; text-decoration: underline">S-0043</a>이 결재를 기다립니다 (0 / 2)')
s1='<div id="sum" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; align-items: stretch">'
s1+=cardt('기본 정보',kv([('제조사 · 모델','HPE ProLiant DL380 Gen11'),('일련번호',mono('[일련번호]')),('자산 번호',mono('[자산 번호]')),('위치','전산실 A · 랙 A-02 · U20–21'),('서비스','주문 API'),('담당','choi.sys · 서버운영팀'),('운영체제','RHEL 9 · 등록할 때 적은 값')]))
s1+=cardt('관리 보드 (BMC)',kv([('종류 · 펌웨어','iLO 6 · '+mono('v1.58')+' '+chip('기준 이상')),('주소',mono('10.99.10.23')+' · 관리망'),('연결','Redfish · TLS 1.3'),('인증서','내부 CA 발급 · '+mono('2027-06-30')+'까지'),('옛 방식 (IPMI)',chip('꺼짐')),('마지막 수집',mono('12-24 09:30')+' · '+chip('성공'))]))
s1+=cardt('계정 · 접근',kv([('읽기용 계정',mono('dvc-ro')+' · 금고 보관'),('조작용 계정',mono('dvc-op')+' · 승인된 때만 꺼냄'),('비밀번호 교체',mono('12-20 02:00')+' · 다음 '+mono('01-19')),('접근 정책','"운영 서버 콘솔"'),('최근 콘솔 세션',mono('12-23 14:05')+' · choi.sys · <a href="Sessions.dc.html">녹화</a>'),('BMC 점검','<a href="BmcCheck.dc.html">기준과 같음</a>')]))
s1+='</div>'
body+=sec('요약',s1,'사람은 BMC 비밀번호를 볼 수 없습니다. 콘솔 열기는 장비 접속 화면(9443)에서 OTP 재인증을 거쳐 세션으로 열리고 녹화됩니다. 운영체제 항목은 관리 보드가 알려 주는 값이 아니라 등록할 때 사람이 적은 값입니다.')
body+=sec('부품 상태',cards([
 ('프로세서',sst('ok'),'2개 · 모두 정상'),
 ('메모리',sst('crit'),'16개 중 1개 오류 · DIMM B4'),
 ('저장 장치',sst('ok'),'디스크 8개 · RAID 정상'),
 ('전원 공급 장치',sst('ok'),'2개 · 이중화 유지'),
 ('팬',sst('ok'),'6개 · 모두 정상'),
 ('온도',sst('ok'),'흡기 24 °C · 기준 35 °C 아래'),
 ('네트워크',sst('ok'),'4포트 중 4포트 연결')],150))
body+='<section id="sen" style="display: flex; flex-direction: column; gap: 12px"><h2 style="margin: 0; font-size: 18px; font-weight: 700">센서 · 최근 24시간</h2><div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 16px">'
body+=tile('소비 전력',wave(410,38,0.4,k=2.0),'W')+tile('흡기 온도',wave(23.6,1.3,3.6,k=1.0),'°C','{:.1f}')+tile('프로세서 온도 (높은 쪽)',wave(60,5,0.7,k=2.0),'°C')+tile('팬 속도 (평균)',wave(37,4,5.2,k=1.5),'%')
body+='</div><p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">센서 값은 5분마다 읽은 값이고 그래프는 예시입니다. 프로세서와 메모리의 사용률은 관리 보드로는 알 수 없어 여기에 나오지 않습니다. 사용률까지 보려면 운영체제에 접속해 읽는 기능이 따로 필요하며, 이 시안의 범위 밖입니다.</p></section>'
body+='<div id="hw">'+sec('하드웨어',table([('부품',16,L),('수량',10,L),('내용',44,L),('상태',30,L)],[
 ['프로세서','2','Intel Xeon Gold 6430 · 32코어',sst('ok')],
 ['메모리','16','32 GB DDR5 · 합계 512 GB',sst('crit')+' DIMM B4 · 정정할 수 없는 오류'],
 ['저장 장치','8','1.92 TB SSD · RAID 컨트롤러 1개',sst('ok')],
 ['네트워크','4포트','25GbE 2포트 · 10GbE 2포트',sst('ok')],
 ['전원 공급 장치','2','800 W · 이중화',sst('ok')],
 ['팬','6','—',sst('ok')],
],900),'부품 목록은 관리 보드에서 읽은 그대로이고, 사람이 고칠 수 없습니다. 부품이 바뀌면 다음 수집 때 바뀐 내용이 이벤트로 남습니다.')+'</div>'
okv=chip('기준과 같음'); 
body+='<div id="fw">'+sec('펌웨어',table([('구성 요소',26,L),('지금 버전',18,L),('기준 버전',18,L),('상태',38,L)],[
 ['시스템 펌웨어 (BIOS)',mono('v2.16'),mono('v2.16'),okv],
 ['관리 보드 (iLO 6)',mono('v1.58'),mono('v1.56 이상'),chip('기준 이상')],
 ['RAID 컨트롤러',mono('[버전]'),mono('[버전]'),okv],
 ['네트워크 카드',mono('[버전]'),mono('[버전]'),chip('기준 미만','a')+' 다음 정기 작업 때 올릴 대상'],
],900),'기준 버전은 관리자가 정합니다. 이 시안의 범위에서는 버전을 비교해 알려 주기만 하고, 이 시스템이 펌웨어를 올리지는 않습니다. 버전 값은 예시입니다.')+'</div>'
body+='<div id="ev">'+sec('이벤트',table([('시각',14,L),('출처',14,L),('내용',54,L),('심각도',18,L)],[
 [mono('12-24 08:52'),'하드웨어 로그','메모리 DIMM B4 · 정정할 수 없는 오류',chip('위험','r')],
 [mono('12-24 08:52'),'이 시스템','알람 메일 발송 · 운영자와 서버 담당',chip('정보','n')],
 [mono('12-23 22:10'),'하드웨어 로그','메모리 DIMM B4 · 정정된 오류가 기준 횟수를 넘음',chip('경고','a')],
 [mono('12-23 14:05'),'이 시스템','콘솔 세션 시작 · choi.sys · 녹화됨',chip('정보','n')],
 [mono('12-20 02:00'),'이 시스템','BMC 계정 비밀번호 교체 · 읽기용과 조작용',chip('정보','n')],
],900),'서버의 하드웨어 로그와 이 시스템이 한 일을 한 줄로 이어 보여 줍니다. 전체 서버의 이벤트는 <a href="ServerEvents.dc.html">알람 · 이벤트</a> 화면에 있습니다.')+'</div>'
body+='<div id="task">'+sec('작업',table([('번호',10,L),('조작',26,L),('요청자',12,L),('승인',18,L),('실행',16,L),('결과',18,L)],[
 [mono('S-0043'),'정상 종료 · 메모리 교체',mono('choi.sys'),chip('0 / 2','n'),mono('12-24 22:00')+' 예약',chip('결재 대기','a')],
 [mono('S-0031'),'재시작 · 커널 갱신 뒤',mono('choi.sys'),mono('park.sec')+' · '+mono('jung.ciso'),mono('12-10 02:10'),chip('완료')],
],900),'전원 조작은 <a href="ServerOps.dc.html">조작 · 작업</a> 화면에서 요청하고 결재합니다.')+'</div>'
P.append(page('ServerDetail','서버 상세 · app-prod-03','app-prod-03','HPE ProLiant DL380 Gen11 · 랙 A-02 · 주문 API. 관리 보드에서 읽은 부품, 센서, 이벤트와 이 서버에 한 작업을 한곳에서 봅니다.',body,2861))
# ---- ServerOps: power operations, requested, approved, carried out
body=stats([('결재 대기','1','S-0043 · app-prod-03 정상 종료'),('예약됨','1','S-0042 · 13:00 전원 켜기'),('오늘 완료','2','정상 종료 1 · 식별등 1'),('오늘 실패','1','S-0040 · BMC 응답 없음')])
body+=sec('조작별 통제',table([('조작',20,L),('서버에 미치는 영향',26,L),('필요한 승인',16,L),('요청할 때',22,L),('지원',16,L)],[
 ['식별등 켜기 · 끄기','없음 · 서버 앞의 표시등만 깜박임','없음 · 기록만','—',chip('지원')],
 ['원격 콘솔','화면과 키보드를 쓰는 사람에 따름','접근 정책에 따름','OTP 재인증 · 녹화',chip('지원')],
 ['전원 켜기','꺼진 서버가 부팅됨','결재자 1명','사유',chip('지원')],
 ['정상 종료 · 정상 재시작','운영체제에 종료를 요청 · 서비스 중단','결재자 2명','사유 · OTP 재인증 · 서버 이름 입력',chip('지원')],
 ['강제 끄기 · 강제 재시작 · 전원 재투입','바로 끊김 · 데이터가 깨질 수 있음','결재자 2명','사유 · OTP 재인증 · 서버 이름 입력',chip('지원')],
 ['부팅 장치 지정 · 가상 미디어 연결','다른 운영체제로 부팅될 수 있음','—','—',chip('막음','r')],
 ['펌웨어 올리기 · BIOS 설정 변경','실패하면 서버를 못 쓰게 될 수 있음','—','—',chip('막음','r')],
],1100),'여기에 없는 조작은 모두 막습니다. "막음"인 두 줄은 이 시안의 범위에 넣지 않은 기능이고, 조작용 계정에도 그 권한을 주지 않습니다. 요청자 본인은 자기 요청을 승인할 수 없습니다. 승인 인원은 가정한 값입니다.')
fm=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; align-items: start">'
fm+=lab('o-srv','서버',sel('o-srv',[s[0] for s in SV],4),'한 요청에 서버 4대까지')
fm+=lab('o-op','조작',sel('o-op',['전원 켜기','정상 종료','정상 재시작','강제 끄기','강제 재시작','전원 재투입'],1),'지금 상태: 전원 켜짐')
fm+=lab('o-when','실행 시각',tin('o-when','datetime-local',val='2026-12-24T22:00'),'비워 두면 승인 직후 실행')
fm+=lab('o-chg','변경 번호',tin('o-chg',val='CHG-1201'))
fm+=lab('o-why','사유',tin('o-why',val='메모리 DIMM B4 교체'),'필수')
fm+=lab('o-name','확인 · 서버 이름을 그대로 입력',tin('o-name',ph='app-prod-03'),'다른 서버를 고른 실수를 막음')
fm+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">조작 요청</button><span style="font-size: 13px; color: #4B5563">요청하면 OTP로 다시 인증합니다. 같은 서비스의 서버를 한꺼번에 모두 끄는 요청은 받지 않습니다.</span></div></div>'
body+=sec('새 조작 요청',fm,'요청하면 접수 메일이 가고, 결재 권한이 있는 사람 전원에게 결재 요청 메일이 갑니다. 한 요청에 4대까지와 "같은 서비스 전부를 한꺼번에 끄지 못함"은 한 번의 실수나 탈취된 계정으로 여러 대가 꺼지는 일을 막으려는 제한이며, 가정한 값입니다.')
body+=sec('내가 결재할 요청',table([('번호',8,L),('요청자',10,L),('서버',12,L),('조작 · 사유',30,L),('실행',14,L),('승인 현황',10,L),('동작',16,Rr)],[
 [mono('S-0043'),mono('choi.sys'),mono('app-prod-03'),'정상 종료 · 메모리 DIMM B4 교체 CHG-1201',mono('12-24 22:00'),chip('0 / 2','n'),ab],
],1100),'승인할 때 OTP로 다시 인증합니다. 한 명이라도 반려하면 요청은 끝납니다. 결재되지 않은 요청은 24시간 뒤 자동으로 취소됩니다.')
body+=sec('작업 기록',table([('번호',8,L),('서버',11,L),('조작 · 사유',26,L),('요청자 · 승인자',22,L),('실행',15,L),('결과',18,L)],[
 [mono('S-0044'),mono('db-prod-02'),'식별등 켜기 · 전원 공급 장치 교체 위치 확인',mono('choi.sys')+' · 승인 없음',mono('12-24 09:40'),chip('완료')],
 [mono('S-0042'),mono('esx-mgmt-02'),'전원 켜기 · 메모리 증설 끝',mono('choi.sys')+' · '+mono('park.sec'),mono('12-24 13:00')+' 예약',chip('승인됨 · 예약','i')],
 [mono('S-0041'),mono('esx-mgmt-02'),'정상 종료 · 메모리 증설 CHG-1198',mono('choi.sys')+' · '+mono('park.sec')+' · '+mono('jung.ciso'),mono('12-24 07:10'),chip('완료 · 꺼짐 확인')],
 [mono('S-0040'),mono('app-dr-01'),'강제 재시작 · 응답 없음 조치',mono('choi.sys')+' · '+mono('park.sec')+' · '+mono('jung.ciso'),mono('12-24 06:12'),chip('실패 · BMC 응답 없음','r')],
 [mono('S-0031'),mono('app-prod-03'),'정상 재시작 · 커널 갱신 뒤',mono('choi.sys')+' · '+mono('park.sec')+' · '+mono('jung.ciso'),mono('12-10 02:10'),chip('완료 · 켜짐 확인')],
],1100)+more,'누가 요청하고 누가 승인했는지, 관리 보드가 어떻게 답했는지가 감사 로그에 남습니다. 실패한 조작은 다시 시도하지 않고 사람에게 알립니다.')
body+=sec('실행하는 방식',cards([
 ('계정','승인된 순간에만 꺼냄','조작용 계정의 비밀번호는 금고에 있고, 승인된 그 조작을 실행할 때만 꺼냅니다. 쓰고 나면 교체합니다'),
 ('실행 전','상태를 다시 읽음','요청했을 때와 전원 상태가 다르면 실행하지 않고 요청자에게 알립니다'),
 ('실행 후','결과를 확인','전원 상태가 실제로 바뀌었는지 다시 읽고, 정한 시간 안에 바뀌지 않으면 실패로 기록합니다'),
 ('이 시스템의 서버','조작 대상에서 뺌','게이트 노드와 키 노드가 올라간 서버는 보기만 하고, 여기서 끄거나 재시작할 수 없습니다')],220),'게이트 노드와 키 노드를 조작 대상에서 뺀 것은 이 시스템이 자기 서버의 전원을 스스로 끄는 일을 막으려는 것이며, 가정한 값입니다.')
P.append(page('ServerOps','서버 조작 · 작업','조작 · 작업','서버의 전원을 켜고 끄는 조작을 요청하고 결재합니다. 승인된 조작만 관리 보드로 전달되고, 누가 언제 무엇을 했는지 기록으로 남습니다.',body,2251))
# ---- ServerEvents: open alarms, hardware event log, alarm rules
body=stats([('열린 알람','4','위험 1 · 경고 2 · 수집 실패 1'),('오늘 이벤트','14','하드웨어 로그 9 · 이 시스템 5'),('알람 메일','오늘 3건','06:05 · 08:52 · 09:12'),('마지막 수집','12-24 09:30','5분마다 · 이벤트는 받는 즉시')])
ib='<span style="display: inline-flex; gap: 8px">'+btn('조사')+btn('닫기')+'</span>'
body+=sec('열린 알람',table([('서버',12,L),('부품',14,L),('내용',22,L),('심각도',10,L),('처음 발생',11,L),('알람 메일',9,L),('상태 · 동작',22,Rr)],[
 [mono('app-prod-03'),'메모리 DIMM B4','정정할 수 없는 오류',chip('위험','r'),mono('12-24 08:52'),chip('발송됨'),chip('작업 S-0043 결재 대기','a')],
 [mono('db-prod-02'),'전원 공급 장치 2','입력 전원 없음 · 이중화 상실',chip('경고','a'),mono('12-24 09:12'),chip('발송됨'),chip('조사 중 · choi.sys','a')],
 [mono('bk-media-01'),'디스크 베이 7','고장 예측',chip('경고','a'),mono('12-22 03:40'),chip('발송됨'),chip('부품 요청됨 · choi.sys','a')],
 [mono('app-dr-01'),'관리 보드 (BMC)','3번 이어서 응답 없음',chip('수집 실패','n'),mono('12-24 06:05'),chip('발송됨'),ib],
],1100),'알람은 부품 상태가 정상으로 돌아오면 스스로 닫힙니다. 사람이 닫을 때는 사유를 적어야 하고, 닫은 사람과 사유가 감사 로그에 남습니다. 수집에 실패한 서버는 상태를 알 수 없으므로 따로 알람으로 올립니다.')
ef=f'<div role="search" aria-label="이벤트 검색" style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 16px; align-items: start">'
ef+=lab('e-srv','서버',sel('e-srv',['모든 서버']+[s[0] for s in SV]))+lab('e-sev','심각도',sel('e-sev',['전체','위험','경고','정보']))+lab('e-from','시작일',tin('e-from','date',val='2026-12-18'))+lab('e-to','종료일',tin('e-to','date',val='2026-12-24'))+lab('e-q','검색어',tin('e-q',ph='부품, 내용'))
ef+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">검색</button>'+btn('조건 지우기')+'</div></div>'
body+=secx(sech('하드웨어 이벤트','조건에 맞는 이벤트 61건 · 최근 7건 표시',btn('내보내기 (CSV)')),ef+table([('시각',13,L),('서버',13,L),('출처',13,L),('내용',45,L),('심각도',16,Rr)],[
 [mono('12-24 09:12'),mono('db-prod-02'),'하드웨어 로그','전원 공급 장치 2 · 입력 전원 없음 · 이중화 상실',chip('경고','a')],
 [mono('12-24 08:52'),mono('app-prod-03'),'하드웨어 로그','메모리 DIMM B4 · 정정할 수 없는 오류',chip('위험','r')],
 [mono('12-24 07:10'),mono('esx-mgmt-02'),'이 시스템','정상 종료 실행 (S-0041) · 꺼짐 확인',chip('정보','n')],
 [mono('12-24 07:02'),mono('esx-mgmt-02'),'하드웨어 로그','덮개 열림 감지',chip('정보','n')],
 [mono('12-24 06:05'),mono('app-dr-01'),'이 시스템','관리 보드가 3번 이어서 응답하지 않음',chip('수집 실패','n')],
 [mono('12-23 22:10'),mono('app-prod-03'),'하드웨어 로그','메모리 DIMM B4 · 정정된 오류가 기준 횟수를 넘음',chip('경고','a')],
 [mono('12-22 03:40'),mono('bk-media-01'),'하드웨어 로그','디스크 베이 7 · 고장 예측',chip('경고','a')],
],1000)+more,'서버의 하드웨어 로그를 읽어 온 것과 이 시스템이 한 일을 함께 보여 줍니다. 서버 쪽 로그는 이 시스템이 지우지 않습니다. 읽어 온 사본은 감사 로그와 같은 방식으로 보관하고 SIEM에도 보낼 수 있습니다.')
body+=sec('알람 규칙',table([('조건',34,L),('심각도',12,L),('받는 사람',24,L),('메일',30,L)],[
 ['부품 상태가 "위험"',chip('위험','r'),'운영자 · 서버 담당','즉시 · 닫힐 때까지 하루 1번'],
 ['부품 상태가 "경고"',chip('경고','a'),'서버 담당','즉시 1번'],
 ['관리 보드가 3번 이어서 응답 없음',chip('수집 실패','n'),'운영자 · 서버 담당','즉시 · 닫힐 때까지 하루 1번'],
 ['흡기 온도가 35 °C 이상으로 10분',chip('경고','a'),'운영자 · 서버 담당','즉시 1번'],
 ['승인 없이 전원 상태가 바뀜',chip('위험','r'),'보안 관리자 · 서버 담당','즉시'],
 ['부품이 바뀜 (일련번호가 달라짐)',chip('정보','n'),'서버 담당','하루치를 모아 1번'],
],1000),'"승인 없이 전원 상태가 바뀜"은 누군가 이 시스템을 거치지 않고 서버 앞에서나 다른 길로 전원을 조작했을 때 알립니다. 규칙의 기준 값과 받는 사람은 관리자가 바꿀 수 있고, 여기 적힌 값은 가정한 값입니다.')
am=mail('서버 알람','운영자 · 서버 담당','[the DVC Gate KMS] 서버 하드웨어 알람: 위험 1건',['발생 시각: 12-24 08:52','app-prod-03 · 메모리 · 정정할 수 없는 오류','관리 콘솔의 "서버 관리 › 알람 · 이벤트" 화면에서 내용을 확인해 주세요.','전원 조작이 필요하면 "조작 · 작업" 화면에서 요청합니다. 이 메일에서는 조작할 수 없습니다.'],'<p style="margin: 0; font-size: 13px; line-height: 1.6; color: #4B5563">관리 보드의 주소와 서버 일련번호는 메일에 싣지 않고 콘솔에서만 보여 줍니다.</p>')
body+=sec('알람 메일 · 수집 방식',f'<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 16px">{am}'+cards([
 ('주기 수집','5분마다 읽기','금고의 읽기 전용 계정으로 부품 상태와 센서를 읽습니다. 서버의 설정은 바꿀 수 없는 계정입니다'),
 ('서버가 보내는 이벤트','받는 즉시 알람','관리 보드가 이벤트를 게이트 노드로 보내도록 등록해 두어, 5분을 기다리지 않고 알립니다'),
 ('수집 실패','정상으로 치지 않음','읽어 오지 못한 서버는 상태를 알 수 없는 것으로 보고 따로 알립니다'),
 ('한계','운영체제 안쪽은 보이지 않음','서비스가 죽거나 디스크가 가득 찬 것은 하드웨어 상태가 아니라서 여기에 나오지 않습니다')],200)+'</div>','5분, 3번, 35 °C는 가정한 값입니다.')
P.append(page('ServerEvents','서버 알람 · 이벤트','알람 · 이벤트','서버의 하드웨어 이상을 모아 보고 메일로 알립니다. 관리 보드에서 주기적으로 읽어 오고, 서버가 보내는 이벤트도 함께 받습니다.',body,2412))
# ---- BmcCheck: BMC settings against the baseline, passwords, logins
body=stats([('점검 대상','12','관리 보드 12개 · 서버 12대'),('마지막 점검','12-24 09:30','30분마다 · 다음 10:00'),('기준과 다른 항목','5','서버 4대'),('비밀번호 교체','23 / 24','보류 1 · app-dr-01')])
body+=sec('기준',table([('항목',20,L),('기준',34,L),('까닭',46,L)],[
 ['옛 방식 (IPMI) 원격 접속','꺼짐','이 방식은 비밀번호를 알아낼 실마리가 원격에서 새는 구조적 약점이 있어, 꺼져 있어야 합니다'],
 ['접속 암호화','TLS 1.2 이상 · 내부 CA가 발급한 인증서','서버가 스스로 만든 인증서로는 중간에서 가로채는 것을 알아챌 수 없습니다'],
 ['접속 허용 IP','게이트 노드 3대 (gate-kr-01 ~ 03)만','관리 보드로 가는 길을 이 시스템 하나로 모읍니다'],
 ['로컬 계정','금고가 관리하는 읽기용 1개 · 조작용 1개만','그 밖의 계정은 누가 쓰는지 알 수 없는 계정입니다'],
 ['출고 때의 기본 계정','없음 또는 사용 안 함','널리 알려진 이름과 비밀번호라서 가장 먼저 시도됩니다'],
 ['쓰지 않는 서비스','telnet · SNMP v1/v2c · 가상 미디어 꺼짐','암호화하지 않거나, 이 시안의 범위에서 쓰지 않는 길은 닫아 둡니다'],
 ['시각 · 원격 로그','지정한 시각 서버와 로그 서버','시각이 어긋나면 기록을 대조할 수 없고, 로그가 밖에 있어야 지워도 남습니다'],
 ['관리 보드 펌웨어','기준 버전 이상','관리 보드의 알려진 취약점이 고쳐진 버전인지 봅니다'],
 ['보안 부팅','켜짐','서명되지 않은 부트 코드가 올라오는 것을 막습니다'],
],1100),'기준은 보안 관리자가 정하고, 기준을 느슨하게 바꾸는 변경은 결재자 1명의 승인을 받습니다. 제조사마다 항목의 이름과 읽는 방법이 달라, 실제 장비로 확인해 확정해야 합니다.')
bad=lambda n: chip(f'{n}건','r')
body+=secx(sech('점검 결과','서버 12대',btn('지금 점검')),table([('서버',14,L),('관리 보드',14,L),('수집 방식',20,L),('마지막 점검',14,L),('확인한 항목',12,L),('기준과 다른 항목',14,L),('동작',12,Rr)],[
 [mono('mon-01'),'XCC 2','읽기용 계정 · Redfish',mono('12-24 09:30'),'9',bad(1),btn('보기')],
 [mono('esx-mgmt-01'),'iDRAC 9','읽기용 계정 · Redfish',mono('12-24 09:30'),'9',bad(2),btn('보기')],
 [mono('bk-media-01'),'iDRAC 9','읽기용 계정 · Redfish',mono('12-24 09:30'),'9',bad(1),btn('보기')],
 [mono('db-dr-01'),'iDRAC 9','읽기용 계정 · Redfish',mono('12-24 09:30'),'9',bad(1),btn('보기')],
 [mono('app-dr-01'),'iLO 6','읽기용 계정 · Redfish',chip('수집 실패 · 응답 없음','a'),'알 수 없음','알 수 없음',btn('재시도')],
 ['그 밖의 서버 7대','iDRAC 9 · iLO 6','읽기용 계정 · Redfish',mono('12-24 09:30'),'9','0','<br>'],
],1000),'수집에 실패한 서버는 "이상 없음"으로 치지 않고 따로 알립니다.')
body+=sec('기준과 다른 항목',table([('서버',11,L),('항목',15,L),('기준',15,L),('지금 값',21,L),('발견',10,L),('알람 메일',8,L),('상태 · 동작',20,Rr)],[
 [mono('mon-01'),'옛 방식 (IPMI)','꺼짐','켜짐',mono('12-24 09:30'),chip('발송됨'),ib],
 [mono('esx-mgmt-01'),'로컬 계정','금고의 계정 2개만',mono('svc_backup')+' · 관리자 권한',mono('12-23 16:00'),chip('발송됨'),chip('조사 중 · park.sec','a')],
 [mono('esx-mgmt-01'),'접속 허용 IP','게이트 노드 3대만',mono('10.20.3.0/24')+' 추가됨',mono('12-23 16:00'),chip('발송됨'),chip('조사 중 · park.sec','a')],
 [mono('bk-media-01'),'관리 보드 펌웨어','기준 버전 이상','기준 미만',mono('12-20 09:30'),chip('발송됨'),chip('정기 작업에 올림','a')],
 [mono('db-dr-01'),'접속 암호화','내부 CA 인증서','스스로 만든 인증서',mono('12-22 10:00'),chip('발송됨'),ib],
],1120),'이 시스템은 관리 보드의 설정을 스스로 고치지 않고 알리기만 합니다. 예외는 금고가 하는 비밀번호 교체 하나입니다. esx-mgmt-01의 추가 대역은 <a href="AclCheck.dc.html">보안 점검</a>에서 FC 스위치에 발견된 대역과 같습니다. 닫을 때는 사유를 적어야 하고, 닫은 사람과 사유가 감사 로그에 남습니다.')
body+=sec('BMC 계정 비밀번호',table([('계정',16,L),('권한',26,L),('쓰는 때',22,L),('교체',18,L),('상태',18,Rr)],[
 [mono('dvc-ro')+' · 서버마다 1개','읽기만 · 설정을 바꿀 수 없음','5분마다 수집 · 30분마다 점검','30일마다',chip('12 / 12')],
 [mono('dvc-op')+' · 서버마다 1개','전원 조작 · 콘솔 · 계정 관리는 못 함','승인된 조작을 실행할 때만','30일마다 · 쓴 직후',chip('11 / 12 · 보류 1','a')],
],1000)+cards([
 ('서버마다 다른 비밀번호','한 대가 뚫려도 번지지 않음','비밀번호는 금고가 만들고, 화면과 로그에 나오지 않습니다'),
 ('교체 확인','새 비밀번호로 로그인해 봄','로그인에 성공한 뒤에만 금고의 값을 바꿉니다. 실패하면 이전 값을 지우지 않고 알립니다'),
 ('보류','app-dr-01 · 응답 없음','관리 보드가 응답하지 않아 교체를 미뤘습니다. 다시 연결되면 가장 먼저 교체합니다')],220),'금고의 비밀번호를 감싸는 키는 키 노드에 있고, 이 화면의 누구도 비밀번호를 볼 수 없습니다. 30일은 가정한 값입니다.')
body+=sec('BMC 로그인 기록',table([('확인하는 것',18,L),('최근 7일',16,L),('세션과 일치',16,L),('허가되지 않은 접속',20,L),('자세히',30,Rr)],[
 ['관리 보드 12개의 로그인 기록','58','57',bad(1)+' esx-mgmt-01',lbtn('로그 점검에서 보기','LogCheck.dc.html')],
],1000),'관리 보드에 남은 로그인 기록도 스토리지나 스위치와 같은 방식으로 게이트 노드의 세션 기록과 대조합니다. 이 제안이 정해지면 <a href="LogCheck.dc.html">로그 점검</a> 화면의 장비 목록에 서버의 관리 보드를 더합니다. 그 화면은 아직 고치지 않았습니다.')
P.append(page('BmcCheck','BMC 점검 · 서버 관리 보드','BMC 점검','서버 관리 보드(BMC)의 설정이 정한 기준과 같은지 주기적으로 확인하고, 다르면 메일로 알립니다. 관리 보드의 계정 비밀번호는 금고가 서버마다 다르게 만들어 주기적으로 바꿉니다.',body,2549))
# ---- ServerAdd: enrolment, one by one or found on the network
body=stats([('등록된 서버','12','이번 달 새로 등록 2'),('등록 대기','1','결재자 1명 승인 대기'),('새로 발견','2','대역 탐색 12-24 09:00'),('지원 확인','확인 전','실제 장비로 확인해야 함')])
fm=f'<div style="{card}; display: flex; flex-direction: column; gap: 16px"><div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; align-items: start">'
fm+=lab('a-bmc','관리 보드 주소',tin('a-bmc',val='10.99.10.31'),'관리망의 주소 · 게이트 노드에서 닿아야 함')
fm+=lab('a-name','서버 이름',tin('a-name',val='app-prod-05'))
fm+=lab('a-svc','서비스',sel('a-svc',['주문 API','주문 DB','백업','모니터링','가상화','새 서비스 만들기']),'서비스별 보기와 일괄 조작 제한에 씀')
fm+=lab('a-site','법인 · 전산실',sel('a-site',['Seoul 법인 · 전산실 A','Busan 법인 · 전산실 D']))
fm+=lab('a-rack','랙',tin('a-rack',val='A-03'))
fm+=lab('a-u','칸 (U)',tin('a-u',val='16–17'),'랙 배치 그림에 씀')
fm+=lab('a-own','담당',tin('a-own',val='choi.sys'),'알람 메일을 받는 사람')
fm+=lab('a-id','관리 보드 관리자 계정',tin('a-id',ph='처음 한 번만 씁니다'),'등록이 끝나면 이 계정의 비밀번호도 교체')
fm+=lab('a-pw','비밀번호',tin('a-pw','password',ph='화면과 로그에 남지 않습니다'))
fm+=f'</div><div style="display: flex; align-items: center; gap: 12px; flex-wrap: wrap"><button type="button" style="{pb}">연결 확인</button><span style="font-size: 13px; color: #4B5563">다음 단계에서 인증서 지문과 읽어 온 모델, 일련번호를 보여 줍니다.</span></div></div>'
body+=sec('서버 한 대 등록',fm)
body+=sec('등록 절차',cards([
 ('1. 연결 확인','인증서 지문을 사람이 확인','관리 보드의 인증서 지문을 보여 주고, 맞다고 확인한 것만 등록합니다. 그 뒤에 지문이 달라지면 연결을 끊고 알립니다'),
 ('2. 인식','모델 · 일련번호 · 부품 읽기','표준 방식(Redfish)으로 읽습니다. 응답하지 않는 장비는 등록할 수 없습니다'),
 ('3. 계정 만들기','읽기용 · 조작용 계정 생성','금고가 두 계정을 새로 만들고, 처음 넣은 관리자 계정의 비밀번호도 바꿔 금고에 둡니다'),
 ('4. 기준 점검','BMC 점검을 한 번 실행','기준과 다른 항목을 등록 요청에 함께 보여 줍니다'),
 ('5. 결재','결재자 1명 승인','승인되면 목록에 올라가고 수집을 시작합니다')],200),'서버를 빼는 것(등록 해제)도 결재자 1명의 승인을 받고, 금고가 만든 계정을 지운 뒤에 끝납니다. 승인 인원은 가정한 값입니다.')
body+=secx(sech('대역에서 찾기','10.99.10.0/24 · 12-24 09:00 탐색',btn('탐색 요청')),table([('관리 보드 주소',16,L),('제조사 · 모델',26,L),('일련번호',16,L),('상태',20,L),('동작',22,Rr)],[
 [mono('10.99.10.31'),'HPE ProLiant DL380 Gen11',mono('[일련번호]'),chip('새로 발견','i'),btn('등록 시작')],
 [mono('10.99.10.32'),'HPE ProLiant DL380 Gen11',mono('[일련번호]'),chip('새로 발견','i'),btn('등록 시작')],
 [mono('10.99.10.40'),'알 수 없음 · 표준 방식으로 응답하지 않음','—',chip('등록할 수 없음','n'),'<br>'],
 ['그 밖의 12개 주소','등록된 서버','—',chip('등록됨'),'<br>'],
],1000),'탐색은 정해 둔 관리망 대역 안에서만 하고, 대역을 정하거나 바꾸는 것은 결재자 1명의 승인을 받습니다. 탐색은 로그인하지 않고 누구에게나 보이는 정보만 읽습니다. 여러 대를 한 번에 등록할 때는 같은 항목을 CSV 파일로 올릴 수 있습니다.')
body+=sec('등록 대기',table([('서버',14,L),('관리 보드',14,L),('요청자',12,L),('기준과 다른 항목',26,L),('요청',14,L),('승인 현황',20,Rr)],[
 [mono('app-dr-02'),'iLO 6 · '+mono('10.99.20.24'),mono('choi.sys'),'1건 · 스스로 만든 인증서',mono('12-24 09:05'),chip('0 / 1','n')],
],1000))
nv=chip('확인 전','a')
body+=sec('지원 범위',table([('관리 보드',24,L),('목록 · 상태 · 센서',16,L),('전원 조작',14,L),('원격 콘솔',14,L),('알아 둘 점',32,L)],[
 ['Dell iDRAC 9',nv,nv,nv,'원격 화면은 제조사 고유 방식'],
 ['HPE iLO 5 · iLO 6',nv,nv,nv,'원격 화면은 제조사 고유 방식'],
 ['Lenovo XCC · XCC 2',nv,nv,nv,'원격 화면은 제조사 고유 방식'],
 ['그 밖의 Redfish 장비',nv,nv,chip('지원 안 함','n'),'표준 항목만 읽음'],
 ['IPMI만 되는 옛 장비',chip('지원 안 함','n'),chip('지원 안 함','n'),chip('지원 안 함','n'),'보안 약점 때문에 등록하지 않음'],
],1000)+cards([
 ('표준으로 되는 것','목록 · 상태 · 센서 · 전원','제조사와 상관없이 같은 방식으로 읽고 조작합니다'),
 ('제조사마다 다른 것','원격 화면 · 일부 설정 이름','제조사별로 따로 만들고 따로 확인해야 합니다'),
 ('등록하지 않는 것','가상 서버','가상 서버는 가상화 관리 도구에서 다루고, 여기에는 그 아래의 물리 서버만 올립니다')],220),'"확인 전"은 아직 실제 장비로 동작을 확인하지 않았다는 뜻입니다. 어떤 제조사와 세대의 서버가 몇 대 있는지 정해지면 그 장비로 확인한 뒤 표를 채웁니다.')
P.append(page('ServerAdd','서버 등록','서버 등록','서버의 관리 보드 주소를 넣어 등록합니다. 등록할 때 금고가 전용 계정을 만들고, 그 뒤로 사람은 관리 보드의 비밀번호를 쓰지 않습니다.',body,2258))
# ---- SvcInv: where this is headed. Physical servers inside the DVC's service inventory, which is another product
# with a dark screen of its own. Drawn after a screenshot the user gave; details of the real screen may differ.
DK={'bg':'#0B1220','pn':'#111A2E','ln':'#22304D','tx':'#E5E7EB','mu':'#9FB0CC','ac':'#2563EB'}
DCH={'g':('#0F3B2A','#86EFAC'),'a':('#42300A','#FCD34D'),'r':('#4A1717','#FCA5A5'),'n':('#1E293B','#CBD5E1'),'i':('#1E2A5A','#A5B4FC')}
def dchip(t,k='g'):
    b,c=DCH[k]; return f'<span style="display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 13px; white-space: nowrap; background: {b}; color: {c}">{t}</span>'
def dbtn(t,href,primary=False):
    st=f'background: {DK["ac"]}; color: #FFFFFF; border: 1px solid {DK["ac"]}' if primary else f'background: transparent; color: {DK["tx"]}; border: 1px solid #3B4A6B'
    return f'<a href="{href}" style="display: inline-flex; align-items: center; height: 44px; padding: 0 14px; border-radius: 8px; {st}; font-size: 14px; font-weight: 500; white-space: nowrap">{t}</a>'
def dseg(opts,cur=0):
    o=''
    for i,t in enumerate(opts):
        st=f'background: {DK["ac"]}; color: #FFFFFF' if i==cur else f'background: transparent; color: {DK["mu"]}'
        pr='true' if i==cur else 'false'
        o+=f'<button type="button" aria-pressed="{pr}" style="height: 44px; padding: 0 16px; border: 0; border-radius: 6px; {st}; font: inherit; font-size: 14px; font-weight: 500; white-space: nowrap">{t}</button>'
    return f'<div style="display: inline-flex; padding: 2px; border: 1px solid {DK["ln"]}; border-radius: 8px; background: {DK["pn"]}">{o}</div>'
def dpanel(inner,pad=20):
    return f'<div style="background: {DK["pn"]}; border: 1px solid {DK["ln"]}; border-radius: 12px; padding: {pad}px">{inner}</div>'
def dtile(a,b,c):
    return f'<div style="background: {DK["bg"]}; border: 1px solid {DK["ln"]}; border-radius: 10px; padding: 14px 16px"><div style="font-size: 13px; color: {DK["mu"]}">{a}</div><div style="font-size: 24px; font-weight: 700; margin-top: 2px">{b}</div><div style="font-size: 12px; color: {DK["mu"]}; margin-top: 2px">{c}</div></div>'
def dtable(cols,rows,minw=860,cur=-1,nw=False):
    h=''.join(f'<th scope="col" style="width: {w}%; text-align: {a}; padding: 12px 12px; font-size: 13px; font-weight: 500; white-space: nowrap; color: {DK["mu"]}; border-bottom: 1px solid {DK["ln"]}">{l}</th>' for l,w,a in cols)
    b=''
    for j,r in enumerate(rows):
        bg='background: #16254A' if j==cur else ''
        b+=f'<tr style="{bg}">'
        for i,c in enumerate(r):
            a=cols[i][2]; pad='8px 12px' if '<a ' in c else '12px 12px'
            if nw: pad+='; white-space: nowrap'
            tag='th scope="row"' if i==0 else 'td'
            b+=f'<{tag} style="text-align: {a}; padding: {pad}; font-size: 14px; font-weight: {500 if i==0 else 400}; line-height: 1.5; border-bottom: 1px solid #1A2540">{c}</{tag.split()[0]}>'
        b+='</tr>\n'
    return f'<div style="overflow-x: auto"><table class="t" style="min-width: {minw}px"><thead><tr>{h}</tr></thead><tbody>\n{b}</tbody></table></div>'
def dkv(rows):
    return '<dl style="margin: 0; display: grid; grid-template-columns: max-content 1fr; gap: 8px 20px; font-size: 14px">'+''.join(f'<dt style="color: {DK["mu"]}">{k}</dt><dd style="margin: 0">{v}</dd>' for k,v in rows)+'</dl>'
dmono=lambda t: f'<span style="font-family: \'JetBrains Mono\', monospace; font-size: 13px; white-space: nowrap">{t}</span>'
SPEC={'db-prod-01':(64,512,15.4),'db-prod-02':(64,512,15.4),'app-prod-01':(64,512,15.4),'app-prod-02':(64,512,15.4),'app-prod-03':(64,512,15.4),'app-prod-04':(64,512,15.4),'bk-media-01':(32,256,384.0),'mon-01':(32,128,3.8),'esx-mgmt-01':(48,384,1.9),'esx-mgmt-02':(48,384,1.9)}
SEO=[s for s in SV if s[4].startswith('A-')]
assert len(SEO)==10 and sum(SPEC[s[0]][0] for s in SEO)==544 and sum(SPEC[s[0]][1] for s in SEO)==4224 and round(sum(SPEC[s[0]][2] for s in SEO),1)==484.0
dst=lambda k: dchip(SST[k][0],SST[k][1])
trow=''
for d,l,vm,bm,cur,par in [(0,'Seoul 법인','576','10',True,True),(1,'전산실 A','—','10',False,True),(2,'랙 A-01','—','4',False,False),(2,'랙 A-02','—','4',False,False),(2,'랙 A-03','—','2',False,False),(0,'Busan 법인','324','2',False,True),(0,'Ashburn 법인','484','0',False,True),(0,'Frankfurt 법인','480','0',False,True),(0,'Shanghai 법인','400','0',False,True)]:
    st=f'background: #16254A; font-weight: 700' if cur else 'font-weight: 500'
    ic=CARET.replace('#4B5563',DK['mu']) if par else '<span style="width: 12px"></span>'
    trow+=f'<li><a href="SvcInv.dc.html" style="display: flex; align-items: center; gap: 8px; min-height: 44px; padding: 0 12px 0 {12+d*18}px; border-radius: 8px; font-size: 14px; color: {DK["tx"]}; {st}">{ic}<span style="flex: 1; min-width: 0">{l}</span><span style="width: 44px; text-align: right; font-weight: 400; color: {DK["mu"]}">{vm}</span><span style="width: 44px; text-align: right; font-weight: 400; color: {DK["mu"]}">{bm}</span></a></li>'
side=dpanel(f'<div style="display: flex; align-items: center; padding: 4px 12px 10px; font-size: 13px; color: {DK["mu"]}; border-bottom: 1px solid {DK["ln"]}"><span style="flex: 1">법인 · 전산실 · 랙</span><span style="width: 44px; text-align: right">VM</span><span style="width: 44px; text-align: right">물리</span></div><ul style="list-style: none; margin: 8px 0 0; padding: 0; display: flex; flex-direction: column; gap: 2px">{trow}</ul>',12)
tiles='<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px">'+dtile('물리 서버','10','베어메탈 8 · 호스트 2')+dtile('하드웨어 상태','정상 7','경고 2 · 위험 1')+dtile('코어','544','10대 합계')+dtile('메모리','4,224 <span style="font-size: 14px; font-weight: 500">GB</span>','10대 합계')+dtile('디스크','484.0 <span style="font-size: 14px; font-weight: 500">TB</span>','10대 합계')+dtile('진행 중인 조작','2','결재 대기 1 · 예약 1')+'</div>'
KIND=lambda n: '가상화 호스트' if n.startswith('esx') else '베어메탈'
mg=lambda: '<span style="display: inline-flex; gap: 8px">'+dbtn('콘솔','StepUp.dc.html')+dbtn('전원','ServerOps.dc.html')+'</span>'
rows=[[dmono(s[0]),KIND(s[0]),s[7],s[3],dst(s[1]),'켜짐' if s[2]=='on' else '꺼짐',str(SPEC[s[0]][0]),f'{SPEC[s[0]][1]} GB',mg()] for s in SEO]
mt=dtable([('서버',14,L),('구분',13,L),('서비스',10,L),('모델',16,L),('상태',9,L),('전원',7,L),('코어',5,Rr),('메모리',9,Rr),('관리',17,Rr)],rows,840,cur=4,nw=True)
sel_=f'<div style="display: flex; flex-wrap: wrap; gap: 24px; align-items: flex-start; border-top: 1px solid {DK["ln"]}; padding-top: 16px"><div style="flex: 1 1 300px; min-width: 0; display: flex; flex-direction: column; gap: 12px"><h3 style="margin: 0; font-size: 16px">app-prod-03 <span style="font-size: 13px; font-weight: 400; color: {DK["mu"]}">· 고른 서버</span></h3>'
sel_+=dkv([('상태',dchip('위험','r')+' 메모리 DIMM B4 오류'),('서비스','주문 API'),('위치','전산실 A · 랙 A-02 · U20–21'),('진행 중인 조작',dmono('S-0043')+' 정상 종료 · '+dchip('결재 대기 0 / 2','a'))])+'</div>'
sel_+=f'<div style="flex: 1 1 380px; min-width: 0; display: flex; flex-direction: column; gap: 10px">'
for b,t in [(dbtn('콘솔 열기','StepUp.dc.html',True),'Gate KMS로 넘어가 OTP로 다시 인증한 뒤 열립니다. 화면은 녹화됩니다.'),(dbtn('전원 조작 요청','ServerOps.dc.html'),'Gate KMS에 요청이 올라가고, 결재자가 승인해야 실행됩니다.'),(dbtn('식별등 켜기','ServerOps.dc.html'),'승인 없이 실행하고 기록만 남깁니다.')]:
    sel_+=f'<div style="display: flex; align-items: center; gap: 12px"><span style="flex: 0 0 150px">{b}</span><span style="font-size: 13px; line-height: 1.6; color: {DK["mu"]}">{t}</span></div>'
sel_+='</div></div>'
main=dpanel(f'<div style="display: flex; flex-direction: column; gap: 16px"><div style="display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap"><h2 style="margin: 0; font-size: 22px">Seoul 법인</h2><span style="font-size: 14px; color: {DK["mu"]}">물리 서버 10대 · 전산실 1곳 · 랙 3개</span></div>{tiles}{mt}{sel_}</div>')
flow='<div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px">'
for n,a,b in [('1','서비스 인벤토리','서버를 고르고 콘솔이나 전원 버튼을 누릅니다. 여기에는 조작할 수 있는 계정이 없습니다'),('2','Gate KMS · 확인','누른 사람을 OTP로 다시 확인하고, 전원 조작이면 결재자의 승인을 기다립니다'),('3','Gate KMS · 실행','승인된 조작만 금고의 조작용 계정으로 관리 보드에 전달하고, 한 일을 기록하고 녹화합니다'),('4','서비스 인벤토리','결과와 진행 상황을 받아 서버 줄에 보여 줍니다')]:
    flow+=f'<div style="background: {DK["bg"]}; border: 1px solid {DK["ln"]}; border-radius: 10px; padding: 16px; display: flex; flex-direction: column; gap: 6px"><div style="font-size: 13px; color: {DK["mu"]}">{n}단계</div><div style="font-size: 16px; font-weight: 700">{a}</div><div style="font-size: 13px; line-height: 1.6; color: {DK["mu"]}">{b}</div></div>'
flow+='</div>'
has=dchip('이미 있음'); new=dchip('새로 만듦','i'); no=dchip('하지 않음','n')
split=dtable([('하는 일',26,L),('the DVC · 서비스 인벤토리',37,L),('the DVC Gate KMS',37,L)],[
 ['서버 찾기 · 목록 · 부품 · 센서',has+' 관리 보드를 읽어 모음',no+' 같은 것을 두 번 만들지 않음'],
 ['법인 · 서비스 소속',has,no+' 받아서 씀'],
 ['부품 장애 알림',has,no],
 ['콘솔 · 전원 버튼',new+' 버튼과 진행 상황 표시만',new+' 확인 · 결재 · 실행 · 녹화'],
 ['조작용 계정과 비밀번호',no+' 갖지 않음',new+' 금고에 보관 · 주기적으로 교체'],
 ['관리 보드 설정 점검',no,new+' 기준과 다르면 알림'],
],860)
body=f'<div style="display: flex; flex-wrap: wrap; align-items: center; gap: 12px 20px"><h1 style="margin: 0; font-size: 24px; font-weight: 700">서비스 인벤토리</h1><span style="font-size: 14px; color: {DK["mu"]}">Seoul 법인 · <b style="color: {DK["tx"]}">576</b> VM · <b style="color: {DK["tx"]}">10</b> 물리 서버</span><span style="margin-left: auto">'+dchip('제안 · the DVC 화면을 본떠 그림','i')+'</span></div>'
body+=f'<div style="display: flex; flex-wrap: wrap; align-items: center; gap: 12px">'+dseg(['법인별','서비스별'])+f'<label for="v-q" style="position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%)">폴더 · 장비 이름 찾기</label><input id="v-q" type="text" placeholder="폴더 · 장비 이름 찾기" style="height: 48px; padding: 0 14px; width: 300px; max-width: 100%; box-sizing: border-box; border: 1px solid {DK["ln"]}; border-radius: 8px; background: {DK["pn"]}; color: {DK["tx"]}; font: inherit; font-size: 14px"><span style="margin-left: auto">'+dseg(['모두','VM 만','물리 서버만'],2)+'</span></div>'
body+=f'<div style="display: flex; flex-wrap: wrap; gap: 20px; align-items: flex-start"><div style="flex: 0 0 260px; max-width: 100%">{side}</div><div style="flex: 1 1 600px; min-width: 0">{main}</div></div>'
body+=dpanel(f'<div style="display: flex; flex-direction: column; gap: 12px"><h2 style="margin: 0; font-size: 18px">버튼을 누르면 일어나는 일</h2>{flow}</div>')
body+=dpanel(f'<div style="display: flex; flex-direction: column; gap: 12px"><h2 style="margin: 0; font-size: 18px">두 제품이 나눠 맡는 일</h2>{split}<p style="margin: 0; font-size: 13px; line-height: 1.6; color: {DK["mu"]}">서버를 보는 일은 서비스 인벤토리가 이미 하고 있으므로, Gate KMS는 서버를 조작하는 일과 그 계정을 지키는 일만 맡습니다. 이렇게 나누면 서비스 인벤토리가 뚫려도 서버를 끄거나 콘솔을 열 수 없습니다. 이 화면은 the DVC의 서비스 인벤토리를 본떠 그린 제안이고, 실제 화면과 세부는 다를 수 있습니다. 서버 이름과 숫자는 예시입니다.</p></div>')
def dpage(name,title,body,h):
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
body{{margin:0;font-family:'Noto Sans KR',system-ui,sans-serif;color:{DK["tx"]};background:{DK["bg"]}}}
a{{color:#93C5FD;text-decoration:none}}a:hover{{color:#BFDBFE}}
.t{{border-collapse:separate;border-spacing:0;width:100%}}
.t tbody tr:last-child td,.t tbody tr:last-child th{{border-bottom:0}}
</style>
</helmet>
<main style="max-width: 1280px; margin: 0 auto; padding: 28px 32px; box-sizing: border-box; display: flex; flex-direction: column; gap: 20px; background: {DK["bg"]}; color: {DK["tx"]}">
{body}
</main>
</x-dc>
<script type="text/x-dc" data-dc-script data-props='{{"$preview":{{"width":1280,"height":{h}}}}}'>
class Component extends DCLogic {{
renderVals() {{ return {{}}; }}
}}
</script>
</body>
</html>
'''
    open(os.path.join(R,name+'.dc.html'),'w').write(html)
    return (name,title,h)
P.append(dpage('SvcInv','서비스 인벤토리에 넣은 모습 · the DVC',body,2019))
# ======== canvas
W={'StepUp':480,'MfaEnroll':480}
ROWS=[('설치 · 처음 한 번만',['Setup']),
 ('포털 · 포트 8443 · 사내망 전체',['Signup','Activate','MfaSettings','MfaEnroll']),
 ('장비 접속 · 포트 9443 · 장비 사용자의 IP만',['Login','Targets','StepUp','Terminal','WebSession','MyRequests']),
 ('관리 콘솔 · 포트 9444 · 접속 통제와 결재',['Monitor','AccessApprovals','Sessions','Policy','Vault','AclCheck','LogCheck','Admins','Requests','Network']),
 ('관리 콘솔 · 키 관리',['Main','Keys','Unseal','Clients','Certs','Approvals']),
 ('관리 콘솔 · 시스템',['Health','Recovery','Audit','Settings','Upgrade','Signing']),
 ('설명 · 계정 신청 흐름과 통보 메일',['Process','Mails']),
 ('관리 콘솔 · 서버 관리 · 물리 서버 (제안 · 검토 전)',['Servers','ServerDetail','ServerOps','ServerEvents','BmcCheck','ServerAdd']),
 ('the DVC · 서비스 인벤토리에 넣은 모습 (제안 · 검토 전)',['SvcInv'])]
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
