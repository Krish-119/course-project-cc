// FR-18, FR-16, BR-18. No external requests, synthetic signals or actuator.
const { chromium } = require(process.env.APPDATA + '/npm/node_modules/@playwright/cli/node_modules/playwright')
const fs = require('node:fs')
const base='http://127.0.0.1:28642'
const report=[]
const focused=process.argv.includes('--decisions')
async function main(){
 const browser=await chromium.launch({channel:'chrome',headless:true})
 try{
 for(const role of focused?['operator','admin']:['operator','admin','viewer']){
  const page=await browser.newPage({viewport:{width:1366,height:840}})
  page.setDefaultTimeout(6500)
  let calls=[],errors=[]
  page.on('response',r=>{if(r.url().includes('/api/')) calls.push([r.request().method(),new URL(r.url()).pathname,r.status()])})
  page.on('pageerror',e=>errors.push(e.name))
  await page.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():r.abort())
  async function capture(step){
   await page.waitForTimeout(350)
   await page.waitForLoadState('networkidle',{timeout:20000}).catch(()=>errors.push('networkidle timeout'))
   const state=await page.evaluate(()=>({
    path:location.pathname,
    tail:document.body.innerText.slice(-400),
    overflow:document.documentElement.scrollWidth-innerWidth,
    unnamedButtons:[...document.querySelectorAll('button')].filter(b=>b.offsetWidth&&!b.innerText.trim()&&!b.title&&!b.hasAttribute('aria-label')&&!b.hasAttribute('aria-labelledby')).length
   }))
   report.push({role,step,...state,calls,errors})
   calls=[];errors=[]
   fs.writeFileSync('reports/carbon_deep_review/'+(focused?'07_decisions':'07_sessions')+'.json',JSON.stringify(report,null,2))
  }
  await page.goto(base+'/login')
  await page.fill('#login-username',role)
  await page.fill('#login-password',process.env['AIOPS_'+role.toUpperCase()+'_PASS'])
  await page.click('button[type=submit]')
  await page.waitForURL(base+'/')
  await capture('login')
  if(role==='operator'){
   await page.goto(base+'/applications')
   await page.fill('[placeholder="order-processor"]','carbon-test')
   await page.fill('[placeholder="Order Processor"]','Carbon UI')
   await page.click('form button[type=submit]')
   await capture('onboard')
   await page.reload()
   await capture('reload')
   let id=process.env.UI_INCIDENT
   for(const path of ['incidents','rca','investigation','remediation']){
    await page.goto(base+'/'+path+'/'+id)
    await capture(path+' fixture')
   }
   for(const name of ['Propose Bounded Action','Approve','Reject','Revoke','Run Verifier V2']){
    const button=page.getByRole('button',{name,exact:true})
    if(await button.count()===1 && await button.isEnabled()){
     await Promise.all([page.waitForResponse(r=>r.request().method()==='POST'),button.click()])
     await capture(name)
    }else report.push({role,step:name,controls:await button.count()})
   }
  }
  if(role==='admin'){
   await page.goto(base+'/settings')
   await capture('settings')
   let stop=page.getByRole('button',{name:'Disable automation',exact:true})
   if(await stop.count()) await Promise.all([page.waitForResponse(r=>r.request().method()==='POST'),stop.click()])
   await capture('pause')
   await page.reload()
   await capture('persist')
   await page.getByText('Users & RBAC',{exact:true}).click()
   await capture('users')
   await page.getByText('Immutable audit log',{exact:true}).click()
   await capture('audit')
  }
  if(role==='viewer'){
   for(const route of 'applications applications/carbon-test incidents rca investigation topology infrastructure capacity metrics logs traces remediation history notifications intelligence knowledge evaluation settings'.split(' ')){
    await page.goto(base+'/'+route)
    await capture(route)
   }
   await page.setViewportSize({width:390,height:844})
   for(const route of ['','applications','metrics','settings']){
    await page.goto(base+'/'+route)
    await capture('mobile/'+route)
   }
   await page.route('**/api/v1/applications',async r=>{await new Promise(done=>setTimeout(done,1200));await r.abort()})
   await page.goto(base+'/applications')
   await page.waitForTimeout(500)
   report.push({role,step:'loading',skeleton:await page.locator('.animate-pulse').count()})
   await page.waitForTimeout(1500)
   await capture('offline')
  }
  await page.context().close()
 }
 }finally{await browser.close()}
}
main().catch(e=>{console.error(e);process.exitCode=1})
