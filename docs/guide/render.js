const { chromium } = require('playwright');
const path = require('path');
(async () => {
  const b = await chromium.launch();
  const p = await b.newPage({ viewport: { width: 1123, height: 794 } });
  await p.goto('file://' + path.join(__dirname, 'doc.html'));
  await p.evaluate(() => document.fonts.ready);
  await p.waitForTimeout(500);
  const rep = await p.evaluate(() => {
    const out = [];
    document.querySelectorAll('.pg').forEach((el, i) => {
      const last = el.lastElementChild.getBoundingClientRect();
      const box = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      const free = Math.round(box.bottom - parseFloat(cs.paddingBottom) - last.bottom);
      const wide = [...el.querySelectorAll('*')].filter(n => n.getBoundingClientRect().right > box.right - parseFloat(cs.paddingRight) + 1).length;
      // text overflow inside svg boxes
      const clip = [...el.querySelectorAll('foreignObject > div')].filter(d => d.scrollHeight > d.clientHeight + 1 || d.scrollWidth > d.clientWidth + 1).map(d => d.textContent.slice(0, 24));
      out.push({ page: i + 1, free, wide, clip });
    });
    return out;
  });
  for (const r of rep) console.log(JSON.stringify(r));
  await p.pdf({ path: path.resolve(process.argv[2] || path.join(__dirname, 'out.pdf')), preferCSSPageSize: true, printBackground: true });
  await b.close();
})();
