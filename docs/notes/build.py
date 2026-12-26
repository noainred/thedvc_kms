# -*- coding: utf-8 -*-
"""Builds docs/obsidian: the documents of the repository as linked notes, a
folder that Obsidian opens as a vault or that is copied into one.

  docs/notes/src   notes written for this: the data flows, the API, ...
  README.md, CLAUDE.md, docs/decisions.md, docs/design/cluster.md, LICENSE
                   cut into notes here, so that nothing is kept twice
  docs/guide/build.py, design/mockup/project
                   the lists of what was asked for and what was assumed, and
                   of the screens

It stops when a link leads nowhere, when a part of those documents is in no
note, when no note leads to one, and when the notes about the API, the
settings and the commands leave out something the code has, or name something
it does not have.

    python3 docs/notes/build.py [--zip FILE]

With --zip the notes also go into FILE, with the two PDFs the notes point to.
Only files this script made are replaced or removed in docs/obsidian. The
numbers of the pages come from docs/the_DVC_Gate_KMS_all.pdf, which
docs/all/build.py makes: run that one first. Needs pypdf.
"""
import ast, glob, json, os, re, sys, zipfile
from pypdf import PdfReader

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, 'docs', 'notes', 'src')
OUT = os.path.join(ROOT, 'docs', 'obsidian')
PDFS = ['the_DVC_Gate_KMS_all.pdf', 'the_DVC_Gate_KMS_process_guide.pdf']
bad = []


def read(*p):
    with open(os.path.join(ROOT, *p), encoding='utf-8') as f:
        return f.read()


def outside(text):
    """The lines of a document, each with whether it is outside of code."""
    code = False
    for line in text.split('\n'):
        fence = line.lstrip().startswith('```')
        yield line, not (code or fence)
        code ^= fence


# ---------------------------------------------------------------- documents
class Doc:
    """A document cut at its headings: parts[(h2, h3)] is the text under one."""

    def __init__(self, *path):
        self.path, self.parts, self.used = '/'.join(path), {}, set()
        at, self.order = ('', ''), []
        self.parts[at] = []
        for line, plain in outside(read(*path)):
            m = plain and re.match(r'(#{1,3}) (.*)', line)
            if m:
                at = {1: ('', ''), 2: (m[2], ''), 3: (at[0], m[2])}[len(m[1])]
                if at not in self.parts:
                    self.parts[at] = []
                    self.order.append(at)
                continue
            self.parts[at].append(line)

    def take(self, h2='', h3=''):
        self.used.add((h2, h3))
        return '\n'.join(self.parts[(h2, h3)]).strip()

    def rest(self):
        return [k for k in [('', '')] + self.order if k not in self.used and '\n'.join(self.parts[k]).strip()]


readme, rules = Doc('README.md'), Doc('CLAUDE.md')
decisions, cluster = Doc('docs', 'decisions.md'), Doc('docs', 'design', 'cluster.md')
NODE, ACC, UP = '키 노드', '계정 디렉터리', '업그레이드'
INST = '서버에 설치하기 (Rocky Linux 9 · 10)'

# note: (folder, tags, state, [(document, h2, h3, heading in the note)])
CUT = {
    '키 노드': ('04 운영', '운영, 키', '만들어짐', [
        (readme, NODE, '', ''), (readme, NODE, '지금 되는 것', '지금 되는 것'),
        (readme, NODE, '디스크가 쓰기에 실패할 때', '디스크가 쓰기에 실패할 때'), (readme, NODE, '아직 없는 것', '아직 없는 것')]),
    '백업과 복원': ('04 운영', '운영, 복구', '만들어짐', [(readme, NODE, '백업과 복원', '')]),
    '복구 저장 서버': ('04 운영', '운영, 복구', '만들어짐', [(readme, NODE, '복구 저장 서버', '')]),
    '키 노드 여러 대': ('04 운영', '운영, 클러스터', '만들어짐', [(readme, NODE, '키 노드 여러 대', '')]),
    '루트 키 교체와 키 조각 재분배': ('04 운영', '운영, 키', '만들어짐', [(readme, NODE, '루트 키 교체와 키 조각 재분배', '')]),
    '노드 인증서': ('04 운영', '운영, 인증서', '만들어짐', [(readme, NODE, '노드 인증서', '')]),
    '계정 디렉터리': ('04 운영', '운영, 계정', '만들어짐', [
        (readme, ACC, '', ''), (readme, ACC, '지금 되는 것', '지금 되는 것'), (readme, ACC, '아직 없는 것', '아직 없는 것')]),
    '비상 복구': ('04 운영', '운영, 계정', '만들어짐', [(readme, ACC, '비상 복구', '')]),
    '포털': ('04 운영', '운영, 화면', '만들어짐', [(readme, '포털', '', '')] + [
        (readme, '포털', h, h) for h in ('지금 되는 것', '띄워 보기', '시안과 다른 점', '아직 없는 것')]),
    '관리 콘솔': ('04 운영', '운영, 화면', '일부 메뉴만', [(readme, '관리 콘솔', '', '')] + [
        (readme, '관리 콘솔', h, h) for h in ('지금 되는 것', '띄워 보기', '시안과 다른 점', '아직 없는 것')]),
    '관리 콘솔 포트의 방화벽': ('04 운영', '운영, 방화벽', '만들어짐', [(readme, '관리 콘솔', '관리 콘솔 포트의 방화벽', '')]),
    '업그레이드에서 지금 되는 것': ('04 운영', '운영, 업그레이드', '서버 한 대씩', [
        (readme, UP, '', ''), (readme, UP, '지금 되는 것', '지금 되는 것'), (readme, UP, '아직 없는 것', '아직 없는 것')]),
    '업그레이드 써 보기': ('04 운영', '운영, 업그레이드', '서버 한 대씩', [(readme, UP, '써 보기', '')]),
    '설치 1 패키지': ('04 운영', '운영, 설치', '만들어짐', [(readme, INST, '', ''), (readme, INST, '패키지 만들기', '패키지 만들기')]),
    '설치 2 키 노드': ('04 운영', '운영, 설치', '만들어짐', [(readme, INST, '키 노드 설치 순서', '')]),
    '설치 3 게이트 노드': ('04 운영', '운영, 설치', '만들어짐', [(readme, INST, '게이트 노드 설치 순서', '')]),
    '설치 4 포털': ('04 운영', '운영, 설치', '만들어짐', [(readme, INST, '포털 설치 순서', '')]),
    '설치 5 복구 저장 서버': ('04 운영', '운영, 설치', '만들어짐', [(readme, INST, '복구 저장 서버 설치 순서', '')]),
    '설치되는 것과 서비스 제한': ('04 운영', '운영, 설치', '만들어짐', [
        (readme, INST, '설치되는 것', '설치되는 것'), (readme, INST, '서비스에 건 제한', '서비스에 건 제한')]),
    '확인이 필요한 결정': ('05 설계와 결정', '결정', '', [(decisions, None, None, '')]),
    '키 노드 3중화 설계': ('05 설계와 결정', '설계, 클러스터', '만들어짐', [(cluster, None, None, '')]),
    '개발 원칙': ('05 설계와 결정', '결정', '', [(rules, None, None, '')]),
    '저장소 구조': ('06 개발', '개발', '', [
        (readme, '', '', ''), (readme, '들어 있는 것', '', '들어 있는 것'), (readme, '읽을 때 알아 둘 점', '', '읽을 때 알아 둘 점')]),
    '개발 환경과 자동 검사': ('06 개발', '개발', '', [
        (readme, NODE, h, h) for h in ('빌드와 테스트', '자동 검사', '띄워 보기')] + [(readme, '시안과 안내서 다시 만들기', '', '시안과 안내서 다시 만들기')]),
    '라이선스': ('06 개발', '개발', '사용을 허락하지 않음', [(readme, '라이선스', '', '')]),
}
BEFORE = {  # links that make a note cut from a document part of the rest
    '키 노드': '흐름은 [[흐름 06 암호화와 금고]], [[흐름 07 봉인과 키 조각]], [[흐름 08 감사 로그]]에, 주소는 [[키 API와 금고 API]]에 있습니다.',
    '백업과 복원': '그림은 [[흐름 09 백업과 복원]]에 있습니다.',
    '복구 저장 서버': '그림은 [[흐름 10 복구 저장 서버]]에, 설치는 [[설치 5 복구 저장 서버]]에 있습니다.',
    '키 노드 여러 대': '그림은 [[흐름 11 키 노드 복제]]에, 까닭은 [[키 노드 3중화 설계]]에 있습니다.',
    '루트 키 교체와 키 조각 재분배': '그림은 [[흐름 07 봉인과 키 조각]]에 있습니다.',
    '노드 인증서': '그림은 [[흐름 12 노드 인증서]]에 있습니다.',
    '계정 디렉터리': '흐름은 [[흐름 02 계정 신청부터 활성화까지]], [[흐름 03 로그인과 세션]], [[흐름 04 계정 변경과 결재]]에, 주소는 [[계정 API]]에 있습니다.',
    '비상 복구': '평소의 길은 [[흐름 04 계정 변경과 결재]]입니다. 이것은 그 길이 막혔을 때만 씁니다.',
    '포털': '주소는 [[화면 주소#포털 (8443)]]에, 설치는 [[설치 4 포털]]에, 시안은 [[화면 시안]]에 있습니다.',
    '관리 콘솔': '주소는 [[화면 주소#관리 콘솔 (9444)]]에, 설치는 [[설치 3 게이트 노드]]에, 시안은 [[화면 시안]]에 있습니다. 콘솔에 닿을 수 있는 PC는 [[관리 콘솔 포트의 방화벽]]이 정합니다.',
    '관리 콘솔 포트의 방화벽': '그림은 [[흐름 05 방화벽 허용 목록]]에 있습니다.',
    '업그레이드에서 지금 되는 것': '그림은 [[흐름 13 릴리스와 업그레이드]]에, 명령은 [[업그레이드 써 보기]]에 있습니다.',
    '업그레이드 써 보기': '그림은 [[흐름 13 릴리스와 업그레이드]]에 있습니다.',
    '설치 1 패키지': '전체 순서는 [[흐름 01 최초 설치]]에 있습니다. 다음: [[설치 2 키 노드]]',
    '설치 2 키 노드': '앞: [[설치 1 패키지]] · 다음: [[설치 3 게이트 노드]] · 설정: [[설정 파일#키 노드: kmsd.json]]',
    '설치 3 게이트 노드': '앞: [[설치 2 키 노드]] · 다음: [[설치 4 포털]] · 설정: [[설정 파일#게이트 노드: dvc-gate.json]]',
    '설치 4 포털': '앞: [[설치 3 게이트 노드]] · 다음: [[설치 5 복구 저장 서버]] · 설정: [[설정 파일#포털: dvc-portal.json]]',
    '설치 5 복구 저장 서버': '앞: [[설치 4 포털]] · 쓰는 방법: [[복구 저장 서버]] · 설정: [[설정 파일#복구 저장 서버: dvc-recovery.json]]',
    '설치되는 것과 서비스 제한': '설치 순서는 [[설치 1 패키지]]부터입니다.',
    '키 노드 3중화 설계': '쓰는 방법은 [[키 노드 여러 대]]에, 그림은 [[흐름 11 키 노드 복제]]에 있습니다.',
}
FILES = {'docs/decisions.md': '확인이 필요한 결정', 'docs/design/cluster.md': '키 노드 3중화 설계', 'LICENSE': '라이선스',
         'README.md': '저장소 구조', 'CLAUDE.md': '개발 원칙'}


def slug(h):
    return re.sub(r'[^\w\- ]', '', h.lower()).replace(' ', '-')


where = {}  # README heading, as GitHub writes it in an address: (note, heading)
for note, (_, _, _, parts) in CUT.items():
    for doc, h2, h3, head in parts:
        if doc is readme and (h3 or h2):
            where.setdefault(slug(h3 or h2), (note, head))


def links(text, src):
    """Links between the documents, as links between the notes."""
    def one(m):
        label, to = m[1].strip('`'), m[2]
        if re.match(r'https?://', to):
            return m[0]
        if to.startswith('#'):
            if to[1:] not in where:
                bad.append('%s: %s leads to no part of README.md' % (src, to))
                return m[0]
            note, head = where[to[1:]]
        elif to in FILES:
            note, head = FILES[to], ''
        else:
            bad.append('%s: link to %s' % (src, to))
            return m[0]
        name = note + ('#' + head if head else '')
        return '[[%s]]' % name if label in (note, to) else '[[%s%s%s]]' % (name, bar, label)
    out = []
    for line, plain in outside(text):
        bar = r'\|' if line.startswith('|') else '|'
        out.append(re.sub(r'\[([^\]\[]+)\]\(([^)]+)\)', one, line) if plain else line)
    return '\n'.join(out)


notes = {}  # name: (folder, text)


def add(name, folder, text):
    if name in notes:
        bad.append('two notes are called %s' % name)
    if re.search(r'[\\/:*?"<>|#^\[\]]', name):
        bad.append('%s: Obsidian takes no such name' % name)
    # Long messages are broken, or the drawing gets too wide to read.
    text = text.replace('```mermaid\nsequenceDiagram\n', '```mermaid\n%%{init: {"sequence": {"wrap": true, "width": 150, "actorMargin": 20}}}%%\nsequenceDiagram\n')
    notes[name] = (folder, text.rstrip() + '\n')


for name, (folder, tags, state, parts) in CUT.items():
    body, origin = [], []
    if name in BEFORE:
        body.append('> [!info] 함께 보기\n> ' + BEFORE[name])
    for doc, h2, h3, head in parts:
        if h2 is None:  # the whole document, without its title
            text = re.sub(r'\A# .*\n', '', read(*doc.path.split('/'))).strip()
            doc.used.update(doc.parts)
            origin.append(doc.path)
        else:
            text = doc.take(h2, h3)
            origin.append(doc.path + (' · ' + (h3 or h2) if h2 else ''))
        body.append(('## %s\n\n' % head if head else '') + links(text, name))
    if name == '라이선스':
        body.append('## 전문\n\n```text\n%s\n```' % read('LICENSE').strip())
        origin.append('LICENSE')
    add(name, folder, '---\ntags: [%s]\n%s원본: "%s"\n---\n# %s\n\n%s' % (
        tags, '상태: %s\n' % state if state else '', ', '.join(dict.fromkeys(origin)), name, '\n\n'.join(b for b in body if b.strip())))

# ---------------------------------------------------------- lists filled in
guide = read('docs', 'guide', 'build.py')


def guidelist(var):
    m = re.search(r'^%s = .*?for t in (\[.*?\])\)' % var, guide, re.S | re.M)
    return '\n'.join('- ' + t for t in ast.literal_eval(m[1]))


BUILT, PART, NONE = '만들어짐', '일부', '시안만'
STATE = {  # of the screens that are more than a drawing
    'Signup': BUILT, 'SignupRefused': BUILT, 'Activate': BUILT, 'RecoveryCodes': BUILT, 'MfaSettings': PART, 'MfaEnroll': '아래 확인 대기의 화면 두 개로 나눠 만듦',
    'Admins': PART, 'Requests': BUILT, 'Decide': BUILT, 'Network': '아래 확인 대기의 "만든 화면"', 'Certs': '아래 확인 대기의 "만든 화면"',
    'Recovery': '아래 확인 대기의 "만든 화면"', 'Mails': BUILT, 'Process': '설명 그림'}


def screens():
    canvas = json.loads(read('design', 'mockup', 'project', 'canvas.json'))
    reader, page = PdfReader(os.path.join(ROOT, 'docs', PDFS[0])), {}

    def walk(items):
        for x in items:
            if isinstance(x, list):
                walk(x)
            else:
                page[x.title] = reader.get_destination_page_number(x) + 1
    walk(reader.outline)
    rows = sorted((n['y'], n['text']) for n in canvas['notes'].values() if n.get('kind') == 'title1')
    out, seen = [], 0
    for i, (y, title) in enumerate(rows):
        end = rows[i + 1][0] if i + 1 < len(rows) else 1e9
        out.append('## %s\n\n| 화면 | 상태 | 그림 |\n| --- | --- | --- |' % title.split(' · 만들면서')[0])
        wait = title.startswith('확인 대기')
        for f, b in sorted(canvas['boards'].items(), key=lambda kv: (kv[1]['y'], kv[1]['x'])):
            if y <= b['y'] < end:
                seen += 1
                if b['title'] not in page:
                    bad.append('no page of the PDF is about the screen %s: run docs/all/build.py' % b['title'])
                n = page.get(b['title'], 0)
                out.append('| %s | %s | [[%s#page=%d\\|%d쪽]] |' % (
                    b['title'], BUILT if wait else STATE.get(f.replace('.dc.html', ''), NONE), PDFS[0], n, n))
        out.append('')
    if seen != len(canvas['boards']):
        bad.append('%d screens of %d are in the list' % (seen, len(canvas['boards'])))
    return '\n'.join(out)


def missing():
    out = []
    for h2, name in ((NODE, '키 노드'), (ACC, '계정'), ('포털', '포털'), ('관리 콘솔', '관리 콘솔과 장비 접속'), (UP, '업그레이드')):
        out.append('### %s\n\n%s' % (name, links(readme.take(h2, '아직 없는 것'), '지금 상태')))
    return '\n\n'.join(out)


FILL = {'missing': missing, 'checked': lambda: links(readme.take(INST, '확인한 것과 못 한 것'), '지금 상태'), 'screens': screens,
        'decided': lambda: guidelist('a15'), 'assumed': lambda: guidelist('b15'), 'open': lambda: guidelist('c15')}

for path in sorted(glob.glob(os.path.join(SRC, '**', '*.md'), recursive=True)):
    rel = os.path.relpath(path, SRC)
    text = re.sub(r'<!-- (\w+) -->', lambda m: FILL[m[1]](), read(path))
    head, body = re.match(r'---\n(.*?)\n---\n(.*)', text, re.S).groups()
    add(os.path.basename(rel)[:-3], os.path.dirname(rel), '---\n%s\n원본: "docs/notes/src/%s"\n---\n%s' % (head, rel, body))

# ------------------------------------------------------------------- checks
for doc in (readme, rules, decisions, cluster):
    for h2, h3 in doc.rest():
        bad.append('%s: "%s" is in no note' % (doc.path, h3 or h2 or 'the beginning'))

heads, to = {}, {}
for name, (_, text) in notes.items():
    heads[name] = [m[1] for line, plain in outside(text) if plain for m in [re.match(r'#{1,6} (.*)', line)] if m]
for name, (_, text) in notes.items():
    to[name] = set()
    for line, plain in outside(text):
        if not plain:
            continue
        for m in re.finditer(r'\[\[([^\]]+)\]\]', re.sub(r'`[^`]*`', '', line)):
            if line.startswith('|') and re.search(r'(?<!\\)\|', m[1]):
                bad.append('%s: [[%s]] cuts its table: write \\|' % (name, m[1]))
            note, _, head = re.split(r'\\?\|', m[1])[0].partition('#')
            if note in PDFS:
                continue
            if note not in notes:
                bad.append('%s: there is no note %s' % (name, note))
            elif head and head not in heads[note]:
                bad.append('%s: %s has no heading "%s"' % (name, note, head))
            to[name].add(note)
        if re.search(r'\]\((?!https?://)', line):
            bad.append('%s: a link that is not one of Obsidian: %s' % (name, line[:80]))
reached, todo = set(), ['시작하기']
while todo:
    n = todo.pop()
    if n not in reached:
        reached.add(n)
        todo += to.get(n, ())
bad += ['%s: no way leads there from 시작하기' % n for n in notes if n not in reached]

# What the code answers to, and with which permission, against the notes.
PERM = dict(re.findall(r'^\t(Perm\w+)\s*= "([\w.]+)"', read('internal', 'api', 'api.go'), re.M), permLocal='로컬', permNode='노드')
code = {}


def gofiles(d):
    return [read(os.path.relpath(p, ROOT)) for p in sorted(glob.glob(os.path.join(ROOT, d, '*.go'))) if not p.endswith('_test.go')]


for src in gofiles('internal/api'):
    for r, p in re.findall(r'\badd\("([A-Z]+ /[^"]*)", (\w+)', src):
        code[r] = PERM[p]
    for r in re.findall(r'\blist\("([A-Z]+ /[^"]*)"', src):
        code[r] = 'accounts.read'
    for r in re.findall(r'\blocal\("([A-Z]+ /[^"]*)"', src):
        code[r] = '로컬'
    for op in re.findall(r'^\t\t"([\w-]+)":\s+s\.core\.', src, re.M):
        code['POST /v1/keys/{name}/' + op] = 'keys.manage'
code.pop('POST /v1/keys/{name}/', None)
paths = dict(re.findall(r'(Path\w+)\s*= "([^"]+)"', '\n'.join(gofiles('internal/stream'))))


def served(*dirs):
    out = set()
    for src in [s for d in dirs for s in gofiles(d)]:
        named = dict(paths, **dict(re.findall(r'^const (\w+Path) = "([^"]+)"', src, re.M)))
        src = re.sub(r'"([A-Z]+) "\s*\+\s*(?:stream\.)?(\w+)', lambda m: '"%s %s"' % (m[1], named.get(m[2], '')), src)
        out |= {r.replace('{$}', '') for r in re.findall(r'"((?:GET|POST|PUT|DELETE) /[^"\s]*)"', src)}
    return out


said = {}  # of the key API and its socket: the permission
apart = {  # what other listeners answer to
    ('노드끼리의 API', '키 노드끼리 (8201)'): served('internal/cluster'),
    ('노드끼리의 API', '복구 저장 서버 (8300)'): served('internal/depot'),
    ('노드끼리의 API', '서버 안의 소켓'): served('internal/daemon', 'internal/firewall'),
    ('화면 주소', '포털 (8443)'): served('internal/portal', 'internal/signin'),
    ('화면 주소', '관리 콘솔 (9444)'): served('internal/console', 'internal/signin'),
}
for name in ('키 API와 금고 API', '계정 API', '로컬 관리 소켓 API', '노드끼리의 API', '화면 주소'):
    part, perm, found = '', '', {}
    for line, plain in outside(notes[name][1]):
        if plain and line.startswith('#'):
            part, perm = line.lstrip('# '), '로컬' if name.startswith('로컬') else ''
        m = re.search(r'권한은 모두 `([\w.]+)`', line)
        perm = m[1] if m else perm
        for r in re.findall(r'`((?:GET|POST|PUT|DELETE) /[^`]*)`', line) if line.startswith('|') else ():
            found.setdefault(part, set()).add(r)
            if (name, part) in apart:
                continue
            cell = line.split('|')[2].strip(' `').split('`')[0]
            if r in said:
                bad.append('%s: %s is there twice' % (name, r))
            said[r] = cell if cell in PERM.values() else perm
    for (n, part), routes in apart.items():
        if n == name:
            bad += ['%s, %s: left out: %s' % (n, part, r) for r in sorted(routes - found.get(part, set()))]
            bad += ['%s, %s: the code has no %s' % (n, part, r) for r in sorted(found.get(part, set()) - routes)]
for r, p in sorted(code.items()):
    if r not in said:
        bad.append('the API notes leave out %s' % r)
    elif said[r] != p:
        bad.append('%s needs %s; the notes say %s' % (r, p, said[r] or 'nothing'))
bad += ['the code has no %s' % r for r in sorted(set(said) - set(code))]

# Every setting is in the note about the settings, and nothing else is.
conf = notes['설정 파일'][1]
want = set()
for d in ('cmd/kmsd/config.go', 'cmd/dvc-gate/main.go', 'cmd/dvc-portal/main.go', 'cmd/dvc-recovery/main.go', 'cmd/dvc-upgrade/main.go',
          'internal/service/service.go', 'internal/signing/signing.go'):
    for m in re.finditer(r'^type ([Cc]onfig|\w+Config|TLS|KeyAPI|Policy) struct \{(.*?)^\}', read(*d.split('/')), re.S | re.M):
        want |= set(re.findall(r'json:"(\w+)', m[2]))
m = re.search(r'^type Client struct \{(.*?)^\}', read('internal', 'api', 'api.go'), re.S | re.M)
want |= set(re.findall(r'json:"(\w+)', m[1]))
have = set()
for line in conf.split('\n'):
    if line.startswith('| `'):
        have |= {w for t in re.findall(r'`([\w.]+)`', line.split('|')[1]) for w in t.split('.')}
        have |= set(re.findall(r'`(name|allow|keys|door)`', line))
bad += ['the note about the settings leaves out %s' % w for w in sorted(want - have)]
bad += ['no program has the setting %s' % w for w in sorted(have - want)]

# So are the commands.
cmds = notes['명령 모음'][1]
for prog in sorted(os.listdir(os.path.join(ROOT, 'cmd'))):
    src = '\n'.join(gofiles('cmd/' + prog))
    names = set(re.findall(r'^  (?:%s )?([a-z][\w-]+)(?=  |$| [A-Z\[]| \.\.\.)' % prog, '\n'.join(re.findall(r'`([^`]*)`', src)), re.M))
    if prog == 'kmsd':
        for sub in re.findall(r'subcommand\(\w+, args, ((?:"[\w-]+"(?:, )?)+)', src):
            names |= set(re.findall(r'"([\w-]+)"', sub))
    part = cmds.split('\n## %s\n' % prog, 1)[1].split('\n## ', 1)[0] if '\n## %s\n' % prog in cmds else ''
    if not names or not part:
        bad.append('no commands of %s' % prog)
    bad += ['the note about the commands leaves out %s %s' % (prog, n) for n in sorted(names) if not re.search(r'[`| ]%s[` \[|]' % re.escape(n), part)]

if bad:
    sys.exit('\n'.join(dict.fromkeys(bad)))

# ------------------------------------------------------------------ writing
made = set()
for name, (folder, text) in notes.items():
    path = os.path.join(OUT, folder, name + '.md')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(text)
    made.add(path)
for path in glob.glob(os.path.join(OUT, '**', '*.md'), recursive=True):
    if path not in made and re.match(r'---\n(?:[^\n]+\n)*?원본: ', read(os.path.relpath(path, ROOT))):
        os.remove(path)
print('%d notes, %d routes, %d settings' % (len(notes), len(said) + sum(map(len, apart.values())), len(want)))

if '--zip' in sys.argv:
    with zipfile.ZipFile(sys.argv[sys.argv.index('--zip') + 1], 'w', zipfile.ZIP_DEFLATED) as z:
        for path in sorted(made):
            z.write(path, 'the DVC Gate KMS/' + os.path.relpath(path, OUT))
        for p in PDFS:
            z.write(os.path.join(ROOT, 'docs', p), 'the DVC Gate KMS/첨부/' + p)
