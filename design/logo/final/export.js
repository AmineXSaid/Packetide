// Render PNG sizes and a preview sheet. Run: node export.js
const {chromium} = require('playwright'); const fs = require('fs');
(async () => {
  const b = await chromium.launch(); const p = await b.newPage();
  for (const s of [16, 24, 32, 48, 64, 128, 256, 512, 1024]) {
    const src = s <= 32 ? 'packetide-icon-small.svg' : 'packetide-icon.svg';
    await p.setViewportSize({width: s, height: s});
    await p.setContent(`<style>*{margin:0}body{background:transparent}</style><img src="data:image/svg+xml;base64,${fs.readFileSync(src).toString('base64')}" width="${s}" height="${s}">`);
    await p.screenshot({path: `png/icon-${s}.png`, omitBackground: true});
  }
  const pg = await b.newPage({viewport: {width: 1100, height: 520}, deviceScaleFactor: 2});
  await pg.goto('file://' + process.cwd() + '/preview.html'); await pg.screenshot({path: 'preview.png', fullPage: true});
  await b.close();
})();
