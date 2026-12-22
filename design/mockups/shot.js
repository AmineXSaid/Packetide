const {chromium}=require('playwright');(async()=>{const b=await chromium.launch();const p=await b.newPage({viewport:{width:1440,height:900},deviceScaleFactor:2});
for (const n of ['1-dark-stacked','2-light-filter-error','3-dark-live-side']){await p.goto('file://'+process.cwd()+'/'+n+'.html');await p.waitForTimeout(200);await p.screenshot({path:n+'.png'});}
await b.close()})()
