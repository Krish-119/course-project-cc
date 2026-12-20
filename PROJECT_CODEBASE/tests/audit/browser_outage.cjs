// FR-18 / NFR-11. Only identity is a fixture. Every operational read returns 503.
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const {chromium} = require(process.env.AUDIT_PLAYWRIGHT);
const root = process.argv[2];
const pages = ['login','','incidents','incidents/00000000-0000-4000-8000-000000000001','rca','investigation','topology','infrastructure','metrics','logs','traces','remediation','history','intelligence','knowledge','evaluation','settings'];
const server = http.createServer((req,res) => {
  let file = path.join(root, new URL(req.url,'http://localhost').pathname);
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) file = path.join(root,'index.html');
  const type = {'.js':'application/javascript','.css':'text/css','.html':'text/html'}[path.extname(file)];
  res.setHeader('Content-Type', type || 'application/octet-stream');
  fs.createReadStream(file).pipe(res);
});
async function audit() {
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const browser = await chromium.launch({executablePath: process.env.AUDIT_CHROME,headless:true});
  try {
    const page = await browser.newPage({viewport:{width:1024,height:768}});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/api/v1/**', route => {
      if (process.env.AUDIT_API) return (async () => {
        const url = new URL(route.request().url());
        const response = await route.fetch({url:process.env.AUDIT_API+url.pathname+url.search});
        await route.fulfill({response});
      })();
      const identity = new URL(route.request().url()).pathname === '/api/v1/me';
      return route.fulfill({status:identity ? 200 : 503,json:identity ?
        {username:'audit-viewer',role:'VIEWER',is_active:true,automation_paused:true} :
        {error:{code:'AUDIT_OUTAGE',message:'Audit fixture: backend unavailable',retryable:true}}});
    });
    if (process.env.AUDIT_API) {
      await page.goto('http://127.0.0.1:'+server.address().port+'/login');
      await page.locator('input').first().fill('viewer');
      await page.locator('input[type=password]').fill(process.env.AUDIT_VIEWER_PASS);
      await page.locator('button[type=submit]').click();
      await page.waitForURL('**/', {timeout:10000});
    }
    for (const route of pages) {
      if (process.env.AUDIT_API && route === 'login') continue;
      await page.goto('http://127.0.0.1:'+server.address().port+'/'+route);
      await page.waitForLoadState('networkidle');
      const data=await page.evaluate(() => ({path:location.pathname,headings:[...document.querySelectorAll('h1')].map(e=>e.innerText),overflow:document.documentElement.scrollWidth>innerWidth,body:document.body.innerText.slice(-850)}));
      console.log(JSON.stringify({...data,errors:errors.splice(0)}));
      if (['intelligence','history','login','infrastructure'].includes(route)) await page.screenshot({path:'reports/codex_audit/screenshots/'+route+(process.env.AUDIT_API?'-live':'-outage')+'.png'});
    }
  } finally { await browser.close(); }
}
audit().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>server.close());
