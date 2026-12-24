// Renders the parts of the combined PDF. Reads a job file (JSON):
//   { "pages": [{ "src": "x.html", "out": "x.pdf" }],
//     "boards": { "dir": "...", "fonts": "...", "items": [{ "file", "out", "label", "count" }] } }
const { chromium } = require('playwright');
const fs = require('fs'), path = require('path');
const job = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const HEAD = 44;       // height of the strip that names a screen
const WIDE = 1280;     // every screen page is this wide
(async () => {
  const b = await chromium.launch();
  for (const j of job.pages || []) {
    const p = await b.newPage({ viewport: { width: 1123, height: 794 } });
    await p.goto('file://' + path.resolve(j.src));
    await p.evaluate(() => document.fonts.ready);
    await p.waitForTimeout(300);
    await p.pdf({ path: j.out, preferCSSPageSize: true, printBackground: true });
    await p.close();
  }
  const bd = job.boards;
  for (const it of (bd ? bd.items : [])) {
    let t = fs.readFileSync(path.join(bd.dir, it.file), 'utf8');
    const m = t.match(/"width":(\d+),"height":(\d+)/); const W = +m[1], H = +m[2];
    // Same static rendering as the height check: no scripts, no placeholder branches.
    t = t.replace(/<script[\s\S]*?<\/script>/g, '');
    t = t.replace(/<sc-if value="[^"]*" hint-placeholder-val="\{\{ false \}\}">[\s\S]*?<\/sc-if>/g, '');
    t = t.replace(/<link rel="stylesheet"[^>]*>/g, '');
    t = t.replace('</head>', `<style>@font-face{font-family:'Noto Sans KR';src:url('file://${bd.fonts}/NotoSansKR.ttf');font-weight:100 900}@font-face{font-family:'JetBrains Mono';src:url('file://${bd.fonts}/JetBrainsMono.ttf');font-weight:100 800}sc-if{display:contents}html,body{margin:0}</style></head>`);
    const p = await b.newPage({ viewport: { width: WIDE, height: H } });
    await p.emulateMedia({ media: 'screen' });
    await p.setContent(t); await p.evaluate(() => document.fonts.ready); await p.waitForTimeout(150);
    const total = await p.evaluate(({ W, H, WIDE, HEAD, label, count }) => {
      // A narrow screen (a dialog) sits centred on a page as wide as the others.
      const frame = document.createElement('div');
      frame.style.cssText = `width:${W}px;margin:0 auto;position:relative;background:#fff;` + (W < WIDE ? 'box-shadow:0 0 0 1px #D1D5DB;margin-top:24px;margin-bottom:24px' : '');
      while (document.body.firstChild) frame.appendChild(document.body.firstChild);
      const strip = document.createElement('div');
      strip.style.cssText = `height:${HEAD}px;background:#111827;color:#F9FAFB;display:flex;align-items:center;justify-content:space-between;padding:0 24px;font:500 14px 'Noto Sans KR',sans-serif;box-sizing:border-box`;
      const l = document.createElement('span'); l.textContent = label;
      const r = document.createElement('span'); r.textContent = count; r.style.color = '#9CA3AF';
      strip.append(l, r);
      document.body.style.background = W < WIDE ? '#F3F4F6' : '#fff';
      document.body.append(strip, frame);
      document.body.insertBefore(strip, frame);
      const need = Math.ceil(frame.getBoundingClientRect().height) + HEAD + (W < WIDE ? 48 : 0);
      return need;
    }, { W, H, WIDE, HEAD, label: it.label, count: it.count });
    await p.pdf({ path: it.out, width: WIDE + 'px', height: (total + 1) + 'px', printBackground: true, pageRanges: '1' });
    console.log(it.file.padEnd(24), W, total);
    await p.close();
  }
  await b.close();
})();
