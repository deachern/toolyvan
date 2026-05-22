'use strict';

const express = require('express');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const https   = require('https');
const cors    = require('cors');
const fs      = require('fs');
require('dotenv').config();

// ─── CONSTANTS ────────────────────────────────────────────────
const JWT_SECRET         = process.env.JWT_SECRET         || 'toolyvans_dev_secret_2024';
const PAYSTACK_SECRET    = process.env.PAYSTACK_SECRET_KEY || '';
const SUPPORT_SITE_PRICE = 3;
const RECEIPT_PRICE      = 2;
const CRYPTO_RECEIPT_PRICE = 2;

const PLATFORM_NAMES = {
  binance:'Binance', bybit:'Bybit', coinbase:'Coinbase', metamask:'MetaMask',
  trustwallet:'Trust Wallet', robinhood:'Robinhood', phantom:'Phantom',
  kraken:'Kraken', kucoin:'KuCoin', okx:'OKX'
};

// ─── DATABASE ─────────────────────────────────────────────────
const DB_PATH = '/tmp/toolyvans_db.json';
function readDB() {
  try { if (fs.existsSync(DB_PATH)) return JSON.parse(fs.readFileSync(DB_PATH,'utf8')); }
  catch(_){}
  return { users:[], transactions:[], generatedSites:[], generatedReceipts:[], cryptoReceipts:[] };
}
function writeDB(db) {
  try { fs.writeFileSync(DB_PATH, JSON.stringify(db)); } catch(e){ console.error('DB:',e.message); }
}

// ─── PAYSTACK ─────────────────────────────────────────────────
function paystackReq(method, apiPath, body) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : '';
    const req = https.request({
      hostname:'api.paystack.co', path:apiPath, method,
      headers:{ 'Content-Type':'application/json','Content-Length':Buffer.byteLength(payload),'Authorization':`Bearer ${PAYSTACK_SECRET}` }
    }, res => {
      let raw='';
      res.on('data',c=>raw+=c);
      res.on('end',()=>{ try{resolve({status:res.statusCode,data:JSON.parse(raw)})}catch(e){reject(e)} });
    });
    req.on('error',reject);
    if(payload) req.write(payload);
    req.end();
  });
}

// ─── EXPRESS ──────────────────────────────────────────────────
const app = express();
app.use(cors({ origin:'*', methods:['GET','POST','OPTIONS'] }));
app.use(express.json({ limit:'2mb' }));
app.use(express.urlencoded({ extended:true }));

// ─── AUTH MIDDLEWARE ──────────────────────────────────────────
function auth(req, res, next) {
  const raw = req.headers.authorization || '';
  const token = raw.startsWith('Bearer ') ? raw.slice(7) : raw;
  if (!token) return res.status(401).json({ error:'Unauthorized' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch(_){ res.status(401).json({ error:'Invalid or expired token' }); }
}

// ═════════════════════════════════════════════════════════════
// AUTH ROUTES
// ═════════════════════════════════════════════════════════════
app.post('/api/auth/register', async (req,res) => {
  try {
    const { name, email, password } = req.body||{};
    if (!name?.trim()||!email?.trim()||!password) return res.status(400).json({error:'All fields required'});
    if (password.length<6) return res.status(400).json({error:'Password min 6 characters'});
    const db=readDB(), low=email.toLowerCase().trim();
    if (db.users.find(u=>u.email===low)) return res.status(400).json({error:'Email already registered'});
    const user={ id:uuidv4(), name:name.trim(), email:low, password:await bcrypt.hash(password,12), balance:0, createdAt:new Date().toISOString() };
    db.users.push(user); writeDB(db);
    const token=jwt.sign({id:user.id,email:user.email},JWT_SECRET,{expiresIn:'14d'});
    res.status(201).json({token,user:{id:user.id,name:user.name,email:user.email,balance:0}});
  } catch(e){ console.error('register:',e); res.status(500).json({error:'Registration failed'}); }
});

app.post('/api/auth/login', async (req,res) => {
  try {
    const { email, password } = req.body||{};
    if (!email||!password) return res.status(400).json({error:'Email and password required'});
    const db=readDB(), user=db.users.find(u=>u.email===email.toLowerCase().trim());
    if (!user||!(await bcrypt.compare(password,user.password))) return res.status(401).json({error:'Invalid email or password'});
    const token=jwt.sign({id:user.id,email:user.email},JWT_SECRET,{expiresIn:'14d'});
    res.json({token,user:{id:user.id,name:user.name,email:user.email,balance:user.balance}});
  } catch(e){ console.error('login:',e); res.status(500).json({error:'Login failed'}); }
});

app.get('/api/auth/me', auth, (req,res) => {
  const db=readDB(), user=db.users.find(u=>u.id===req.user.id);
  if (!user) return res.status(404).json({error:'User not found'});
  res.json({id:user.id,name:user.name,email:user.email,balance:user.balance});
});

// ═════════════════════════════════════════════════════════════
// DASHBOARD
// ═════════════════════════════════════════════════════════════
app.get('/api/dashboard', auth, (req,res) => {
  const db=readDB(), user=db.users.find(u=>u.id===req.user.id);
  if (!user) return res.status(404).json({error:'User not found'});
  const txs=db.transactions.filter(t=>t.userId===req.user.id).sort((a,b)=>new Date(b.createdAt)-new Date(a.createdAt)).slice(0,50);
  const sites=db.generatedSites.filter(s=>s.userId===req.user.id);
  const receipts=db.generatedReceipts.filter(r=>r.userId===req.user.id);
  const cryptoRecs=( db.cryptoReceipts||[]).filter(r=>r.userId===req.user.id);
  const spent=txs.filter(t=>t.amount<0).reduce((s,t)=>s+Math.abs(t.amount),0);
  res.json({ balance:user.balance, transactions:txs, stats:{ sites:sites.length, receipts:receipts.length+cryptoRecs.length, totalSpent:+spent.toFixed(2) } });
});

// ═════════════════════════════════════════════════════════════
// PAYSTACK
// ═════════════════════════════════════════════════════════════
app.post('/api/payment/initialize', auth, async (req,res) => {
  try {
    const amount=parseFloat(req.body?.amount);
    if (!amount||amount<5) return res.status(400).json({error:'Minimum deposit is $5'});
    const db=readDB(), user=db.users.find(u=>u.id===req.user.id);
    if (!user) return res.status(404).json({error:'User not found'});
    const r=await paystackReq('POST','/transaction/initialize',{
      email:user.email, amount:Math.round(amount*100), currency:'NGN',
      reference:'TV-'+Date.now()+'-'+uuidv4().split('-')[0],
      callback_url:process.env.APP_URL||'https://toolyvans.vercel.app',
      metadata:{userId:user.id,depositAmountUSD:amount}
    });
    if (!r.data?.data) return res.status(500).json({error:r.data?.message||'Paystack init failed'});
    res.json({authorizationUrl:r.data.data.authorization_url,reference:r.data.data.reference});
  } catch(e){ console.error('pay init:',e); res.status(500).json({error:'Payment init failed'}); }
});

app.post('/api/payment/verify', auth, async (req,res) => {
  try {
    const {reference}=req.body||{};
    if (!reference) return res.status(400).json({error:'Reference required'});
    const db=readDB(), user=db.users.find(u=>u.id===req.user.id);
    if (!user) return res.status(404).json({error:'User not found'});
    const dup=db.transactions.find(t=>t.reference===reference&&t.type==='deposit');
    if (dup) return res.json({success:true,balance:user.balance,amount:dup.amount,alreadyProcessed:true});
    const r=await paystackReq('GET',`/transaction/verify/${reference}`,null);
    const pd=r.data?.data;
    if (!pd||pd.status!=='success') return res.status(400).json({error:`Payment not confirmed (${pd?.status||'unknown'})`});
    const amountUSD=+(pd.amount/100).toFixed(2);
    user.balance=+(user.balance+amountUSD).toFixed(2);
    const tx={id:uuidv4(),userId:user.id,type:'deposit',description:'Paystack Deposit',amount:amountUSD,reference,status:'success',icon:'add_task',createdAt:new Date().toISOString()};
    db.transactions.push(tx); writeDB(db);
    res.json({success:true,balance:user.balance,amount:amountUSD,transaction:tx});
  } catch(e){ console.error('pay verify:',e); res.status(500).json({error:'Verification failed'}); }
});

// ═════════════════════════════════════════════════════════════
// TOOL 1 — SUPPORT SITE GENERATOR
// ═════════════════════════════════════════════════════════════
app.post('/api/tools/support-site/generate', auth, async (req,res) => {
  try {
    const {platform,contactMethod,contactValue,chatbotCode,days}=req.body||{};
    if (!platform) return res.status(400).json({error:'Platform required'});
    if (!contactMethod) return res.status(400).json({error:'Contact method required'});
    if (contactMethod!=='chatbot'&&!contactValue?.trim()) return res.status(400).json({error:'Contact value required'});
    if (contactMethod==='chatbot'&&!chatbotCode?.trim()) return res.status(400).json({error:'Chatbot code required'});
    const daysInt=parseInt(days,10);
    if (!daysInt||daysInt<1||daysInt>30) return res.status(400).json({error:'Duration must be 1-30 days'});
    const db=readDB(), user=db.users.find(u=>u.id===req.user.id);
    if (!user) return res.status(404).json({error:'User not found'});
    const cost=+(daysInt*SUPPORT_SITE_PRICE).toFixed(2);
    if (user.balance<cost) return res.status(400).json({error:`Insufficient balance. Need $${cost}, have $${user.balance.toFixed(2)}`});
    user.balance=+(user.balance-cost).toFixed(2);
    const id=uuidv4().replace(/-/g,'').slice(0,10), plt=platform.toLowerCase();
    const slug=`${plt}-support-${id}`;
    const site={id,userId:user.id,type:'support-site',platform:plt,contactMethod,contactValue:contactValue?.trim()||'',chatbotCode:chatbotCode?.trim()||'',days:daysInt,totalCost:cost,slug,expiresAt:new Date(Date.now()+daysInt*86400000).toISOString(),createdAt:new Date().toISOString(),active:true};
    db.generatedSites.push(site);
    db.transactions.push({id:uuidv4(),userId:user.id,type:'billing',description:`Support Site — ${PLATFORM_NAMES[plt]||platform} (${daysInt}d)`,amount:-cost,reference:`SITE-${id}`,status:'success',icon:'support_agent',createdAt:new Date().toISOString()});
    writeDB(db);
    res.json({success:true,siteId:id,slug,viewUrl:`/view/${slug}`,expiresAt:site.expiresAt,newBalance:user.balance,cost});
  } catch(e){ console.error('ss gen:',e); res.status(500).json({error:'Generation failed'}); }
});

app.get('/api/tools/support-site/list', auth, (req,res) => {
  const db=readDB();
  res.json({sites:db.generatedSites.filter(s=>s.userId===req.user.id).sort((a,b)=>new Date(b.createdAt)-new Date(a.createdAt))});
});

// ═════════════════════════════════════════════════════════════
// TOOL 2 — TRADING RECEIPT GENERATOR (original)
// ═════════════════════════════════════════════════════════════
app.post('/api/tools/receipt/generate', auth, async (req,res) => {
  try {
    const {platform,tradeType,asset,amount,price,totalValue,date,txId,walletAddress,fee,days}=req.body||{};
    if (!platform) return res.status(400).json({error:'Platform required'});
    if (!asset?.trim()) return res.status(400).json({error:'Asset required'});
    if (!amount||isNaN(+amount)) return res.status(400).json({error:'Valid amount required'});
    if (!price||isNaN(+price)) return res.status(400).json({error:'Valid price required'});
    if (!date) return res.status(400).json({error:'Trade date required'});
    if (!txId?.trim()) return res.status(400).json({error:'Transaction ID required'});
    const daysInt=parseInt(days,10);
    if (!daysInt||daysInt<1||daysInt>30) return res.status(400).json({error:'Duration must be 1-30 days'});
    const db=readDB(), user=db.users.find(u=>u.id===req.user.id);
    if (!user) return res.status(404).json({error:'User not found'});
    const cost=+(daysInt*RECEIPT_PRICE).toFixed(2);
    if (user.balance<cost) return res.status(400).json({error:`Insufficient balance. Need $${cost}, have $${user.balance.toFixed(2)}`});
    user.balance=+(user.balance-cost).toFixed(2);
    const id=uuidv4().replace(/-/g,'').slice(0,10), plt=platform.toLowerCase();
    const slug=`${plt}-receipt-${id}`;
    const receipt={id,userId:user.id,type:'receipt',platform:plt,tradeType:(tradeType||'BUY').toUpperCase(),asset:asset.trim().toUpperCase(),amount:+(+amount).toFixed(8),price:+(+price).toFixed(2),totalValue:+(totalValue||(+amount*+price)).toFixed(2),date,txId:txId.trim(),walletAddress:walletAddress?.trim()||'',fee:+(+(fee||0)).toFixed(2),days:daysInt,totalCost:cost,slug,expiresAt:new Date(Date.now()+daysInt*86400000).toISOString(),createdAt:new Date().toISOString(),active:true};
    db.generatedReceipts.push(receipt);
    db.transactions.push({id:uuidv4(),userId:user.id,type:'billing',description:`Receipt — ${PLATFORM_NAMES[plt]||platform} ${receipt.tradeType} ${receipt.asset} (${daysInt}d)`,amount:-cost,reference:`RCPT-${id}`,status:'success',icon:'receipt_long',createdAt:new Date().toISOString()});
    writeDB(db);
    res.json({success:true,receiptId:id,slug,viewUrl:`/view/${slug}`,expiresAt:receipt.expiresAt,newBalance:user.balance,cost});
  } catch(e){ console.error('rg gen:',e); res.status(500).json({error:'Generation failed'}); }
});

app.get('/api/tools/receipt/list', auth, (req,res) => {
  const db=readDB();
  res.json({receipts:db.generatedReceipts.filter(r=>r.userId===req.user.id).sort((a,b)=>new Date(b.createdAt)-new Date(a.createdAt))});
});

// ═════════════════════════════════════════════════════════════
// TOOL 3 — CRYPTO RECEIPT GENERATOR (from crypto-receipt repo)
// ═════════════════════════════════════════════════════════════
app.post('/api/tools/crypto-receipt/generate', auth, async (req,res) => {
  try {
    const {brand,receiptType,coin,network,amount,address,txid,status,dateTime,days}=req.body||{};
    if (!brand) return res.status(400).json({error:'Brand required'});
    if (!amount) return res.status(400).json({error:'Amount required'});
    if (!address?.trim()) return res.status(400).json({error:'Address required'});
    const daysInt=parseInt(days,10);
    if (!daysInt||daysInt<1||daysInt>30) return res.status(400).json({error:'Duration must be 1-30 days'});
    const db=readDB(); if (!db.cryptoReceipts) db.cryptoReceipts=[];
    const user=db.users.find(u=>u.id===req.user.id);
    if (!user) return res.status(404).json({error:'User not found'});
    const cost=+(daysInt*CRYPTO_RECEIPT_PRICE).toFixed(2);
    if (user.balance<cost) return res.status(400).json({error:`Insufficient balance. Need $${cost}, have $${user.balance.toFixed(2)}`});
    user.balance=+(user.balance-cost).toFixed(2);
    const id=uuidv4().replace(/-/g,'').slice(0,10);
    const slug=`crypto-${brand.toLowerCase().replace(/\s+/g,'-')}-${id}`;
    const rec={id,userId:user.id,type:'crypto-receipt',brand,receiptType:receiptType||'crypto',coin:coin||'USDT',network:network||'TRC20',amount,address:address.trim(),txid:txid?.trim()||'',status:status||'completed',dateTime,days:daysInt,totalCost:cost,slug,expiresAt:new Date(Date.now()+daysInt*86400000).toISOString(),createdAt:new Date().toISOString()};
    db.cryptoReceipts.push(rec);
    db.transactions.push({id:uuidv4(),userId:user.id,type:'billing',description:`Crypto Receipt — ${brand} (${daysInt}d)`,amount:-cost,reference:`CREC-${id}`,status:'success',icon:'receipt',createdAt:new Date().toISOString()});
    writeDB(db);
    res.json({success:true,receiptId:id,slug,viewUrl:`/view/${slug}`,expiresAt:rec.expiresAt,newBalance:user.balance,cost});
  } catch(e){ console.error('cr gen:',e); res.status(500).json({error:'Generation failed'}); }
});

app.get('/api/tools/crypto-receipt/list', auth, (req,res) => {
  const db=readDB();
  res.json({receipts:(db.cryptoReceipts||[]).filter(r=>r.userId===req.user.id).sort((a,b)=>new Date(b.createdAt)-new Date(a.createdAt))});
});

// ═════════════════════════════════════════════════════════════
// PUBLIC VIEW API
// ═════════════════════════════════════════════════════════════
app.get('/api/view/:slug', (req,res) => {
  const db=readDB(), {slug}=req.params;
  const site=db.generatedSites.find(s=>s.slug===slug);
  if (site) {
    if (new Date()>new Date(site.expiresAt)) return res.status(410).json({error:'expired',message:'This support site has expired.'});
    const {userId:_u,...pub}=site; return res.json({type:'support-site',data:pub});
  }
  const receipt=db.generatedReceipts.find(r=>r.slug===slug);
  if (receipt) {
    if (new Date()>new Date(receipt.expiresAt)) return res.status(410).json({error:'expired',message:'This receipt has expired.'});
    const {userId:_u,...pub}=receipt; return res.json({type:'receipt',data:pub});
  }
  const crec=(db.cryptoReceipts||[]).find(r=>r.slug===slug);
  if (crec) {
    if (new Date()>new Date(crec.expiresAt)) return res.status(410).json({error:'expired',message:'This receipt has expired.'});
    const {userId:_u,...pub}=crec; return res.json({type:'crypto-receipt',data:pub});
  }
  res.status(404).json({error:'not_found',message:'Link not found or removed.'});
});

// ═════════════════════════════════════════════════════════════
// HTML — EMBEDDED AS STRINGS (fixes Vercel file-path 500)
// ═════════════════════════════════════════════════════════════

const DASHBOARD_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Toolyvans — Fintech Solutions</title>
<link rel="preconnect" href="https://fonts.googleapis.com"/>
<link href="https://fonts.googleapis.com/css2?family=Geist:wght@300;400;500;600;700;800&family=Inter:wght@300;400;500;600&display=swap" rel="stylesheet"/>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet"/>
<script src="https://js.paystack.co/v1/inline.js"><\/script>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0b1326;--bg-dim:#060e20;--surface:#171f33;--surface-high:#222a3d;
  --surface-highest:#2d3449;--border:#424754;--border-subtle:#2d3449;
  --primary:#adc6ff;--primary-c:#4d8eff;--on-primary:#002e6a;
  --secondary:#4edea3;--tertiary:#ffb95f;
  --on-surface:#dae2fd;--on-surface-muted:#c2c6d6;--outline:#8c909f;
  --error:#ffb4ab;--radius:8px;--radius-lg:12px;--radius-xl:16px;
  --font-d:'Geist',sans-serif;--font-b:'Inter',sans-serif;
  --sidebar-w:264px;--tr:0.2s cubic-bezier(.4,0,.2,1);
}
html,body{height:100%;background:var(--bg);color:var(--on-surface);font-family:var(--font-b);font-size:14px;line-height:1.6;overflow:hidden}
/* LOADER */
#ldr{position:fixed;inset:0;background:var(--bg);display:flex;flex-direction:column;align-items:center;justify-content:center;z-index:9999;gap:20px;transition:opacity .5s,visibility .5s}
#ldr.gone{opacity:0;visibility:hidden;pointer-events:none}
#ldr .brd{font-family:var(--font-d);font-size:1.4rem;font-weight:800;letter-spacing:-.03em}
#ldr .brd span{color:var(--primary-c)}
.loader{display:flex;align-items:center}
.bar{display:inline-block;width:3px;height:20px;background:rgba(255,255,255,.5);border-radius:10px;animation:su 1s linear infinite}
.bar:nth-child(2){height:35px;margin:0 5px;animation-delay:.25s}
.bar:nth-child(3){animation-delay:.5s}
@keyframes su{20%{background:#fff;transform:scaleY(1.5)}40%{transform:scaleY(1)}}
/* LAYOUT */
#app{display:flex;height:100vh;overflow:hidden}
.pg{display:none;width:100%;height:100%}.pg.active{display:flex}
/* AUTH */
#auth-pg{align-items:center;justify-content:center;background:var(--bg);background-image:radial-gradient(ellipse at 20% 50%,rgba(77,142,255,.08),transparent 50%),radial-gradient(ellipse at 80% 20%,rgba(78,222,163,.06),transparent 50%)}
.acard{background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-xl);padding:40px;width:100%;max-width:420px;box-shadow:0 24px 48px rgba(0,0,0,.4)}
.alogo{display:flex;align-items:center;gap:10px;margin-bottom:28px}
.alogo-icon{width:40px;height:40px;border-radius:10px;background:linear-gradient(135deg,var(--primary-c),var(--on-primary));display:flex;align-items:center;justify-content:center;font-family:var(--font-d);font-weight:800;color:#fff;font-size:18px}
.alogo-name{font-family:var(--font-d);font-weight:700;font-size:1rem;color:var(--on-surface)}
.alogo-sub{font-size:11px;color:var(--outline)}
.atabs{display:flex;background:var(--surface-high);border-radius:var(--radius);padding:4px;margin-bottom:24px}
.atab{flex:1;padding:8px;border-radius:6px;border:none;background:transparent;color:var(--outline);font-size:13px;font-weight:500;cursor:pointer;transition:var(--tr);font-family:var(--font-b)}
.atab.on{background:var(--primary-c);color:#fff}
.fg{margin-bottom:14px}
.fl{display:block;font-size:11px;font-weight:500;color:var(--on-surface-muted);margin-bottom:5px;text-transform:uppercase;letter-spacing:.04em}
.fi{width:100%;background:var(--surface-high);border:1px solid var(--border-subtle);border-radius:var(--radius);padding:11px 14px;color:var(--on-surface);font-size:14px;font-family:var(--font-b);outline:none;transition:border-color var(--tr)}
.fi:focus{border-color:var(--primary-c)}.fi::placeholder{color:var(--outline)}
.ferr{color:var(--error);font-size:12px;margin-top:4px;display:none}
/* CUSTOM BUTTON */
.btn{cursor:pointer;font-size:1rem;border-radius:16px;border:none;padding:2px;background:radial-gradient(circle 80px at 80% -10%,#fff,#181b1b);position:relative;width:100%;display:block;font-family:var(--font-b)}
.btn::after{content:"";position:absolute;width:65%;height:60%;border-radius:120px;top:0;right:0;box-shadow:0 0 20px #ffffff38;z-index:-1}
.blob{position:absolute;width:70px;height:100%;border-radius:16px;bottom:0;left:0;background:radial-gradient(circle 60px at 0% 100%,#3fe9ff,#0000ff80,transparent);box-shadow:-10px 10px 30px #0051ff2d}
.inn{padding:12px 25px;border-radius:14px;color:#fff;z-index:3;position:relative;background:radial-gradient(circle 80px at 80% -50%,#777,#0f1111);font-weight:600;font-size:14px;display:flex;align-items:center;justify-content:center;gap:8px}
.inn::before{content:"";width:100%;height:100%;left:0;top:0;border-radius:14px;background:radial-gradient(circle 60px at 0% 100%,#00e1ff1a,#0000ff11,transparent);position:absolute}
.btn:disabled .inn{opacity:.5}.btn:disabled{cursor:not-allowed}
.btn-sm{cursor:pointer;font-size:.8rem;border-radius:10px;border:none;padding:1.5px;background:radial-gradient(circle 80px at 80% -10%,#fff,#181b1b);position:relative;font-family:var(--font-b);display:inline-block}
.btn-sm::after{content:"";position:absolute;width:65%;height:60%;border-radius:80px;top:0;right:0;box-shadow:0 0 12px #ffffff38;z-index:-1}
.btn-sm .blob{width:40px;border-radius:10px}
.btn-sm .inn{padding:8px 16px;border-radius:8px;font-size:12px;font-weight:600;gap:5px}
.btn-out{background:transparent;border:1px solid var(--border);color:var(--on-surface);border-radius:var(--radius);padding:10px 20px;cursor:pointer;font-size:13px;font-family:var(--font-b);font-weight:500;transition:var(--tr);display:flex;align-items:center;gap:6px}
.btn-out:hover{background:var(--surface-high);border-color:var(--primary-c)}
/* SIDEBAR */
#dash-pg{flex-direction:row}
.sidebar{width:var(--sidebar-w);min-width:var(--sidebar-w);background:var(--bg-dim);border-right:1px solid var(--border-subtle);display:flex;flex-direction:column;height:100vh}
.sb-hdr{padding:18px 16px 14px;border-bottom:1px solid var(--border-subtle)}
.sb-brand{display:flex;align-items:center;gap:10px}
.sb-logo{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--primary-c),var(--on-primary));display:flex;align-items:center;justify-content:center;font-family:var(--font-d);font-weight:800;color:#fff;font-size:15px;flex-shrink:0}
.sb-name{font-family:var(--font-d);font-weight:700;font-size:.9rem;color:var(--on-surface)}
.sb-tag{font-size:10px;color:var(--outline)}
.sb-nav{flex:1;padding:14px 10px;display:flex;flex-direction:column;gap:2px;overflow-y:auto}
.nav-sec{font-size:10px;font-weight:600;color:var(--outline);letter-spacing:.08em;text-transform:uppercase;padding:10px 10px 4px}
.ni{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:var(--radius);cursor:pointer;transition:var(--tr);color:var(--outline);border:none;background:transparent;font-family:var(--font-b);font-size:13px;font-weight:500;width:100%;text-align:left}
.ni:hover{background:var(--surface-high);color:var(--on-surface)}
.ni.on{background:linear-gradient(90deg,rgba(77,142,255,.12),rgba(77,142,255,.02));color:var(--primary);border-left:3px solid var(--primary-c);padding-left:7px}
.ni .ms{font-size:17px;flex-shrink:0}.ni.on .ms{font-variation-settings:'FILL' 1}
.sb-ft{padding:14px 10px;border-top:1px solid var(--border-subtle)}
.ucard{display:flex;align-items:center;gap:10px;padding:10px;background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-lg);margin-bottom:8px}
.uavt{width:30px;height:30px;border-radius:50%;background:var(--primary-c);display:flex;align-items:center;justify-content:center;color:var(--on-primary);font-weight:700;font-size:13px;flex-shrink:0}
.uname{font-size:12px;font-weight:600;color:var(--on-surface)}
.ubal{font-size:11px;color:var(--secondary);font-weight:500}
/* MAIN */
.main{flex:1;display:flex;flex-direction:column;overflow:hidden;background:var(--bg)}
.topbar{height:58px;border-bottom:1px solid var(--border-subtle);padding:0 24px;display:flex;align-items:center;justify-content:space-between;background:rgba(11,19,38,.8);backdrop-filter:blur(12px);flex-shrink:0}
.topbar-title{font-family:var(--font-d);font-size:.95rem;font-weight:700;color:var(--on-surface)}
.ib{width:34px;height:34px;border-radius:var(--radius);background:var(--surface);border:1px solid var(--border-subtle);display:flex;align-items:center;justify-content:center;cursor:pointer;color:var(--outline);transition:var(--tr)}
.ib:hover{background:var(--surface-high);color:var(--on-surface)}
.ib .ms{font-size:18px}
.scroll{flex:1;overflow-y:auto;padding:22px 24px}
.scroll::-webkit-scrollbar{width:4px}
.scroll::-webkit-scrollbar-thumb{background:var(--border);border-radius:4px}
/* PANELS */
.panel{display:none}.panel.on{display:block;animation:fi .2s ease}
@keyframes fi{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
.ph{margin-bottom:20px}
.ph h1{font-family:var(--font-d);font-size:1.5rem;font-weight:700;color:var(--on-surface);margin-bottom:3px;letter-spacing:-.03em}
.ph p{color:var(--outline);font-size:13px}
/* CARDS */
.card{background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-xl)}
.gcard{background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.07);border-radius:var(--radius-xl)}
/* BALANCE CARD */
.bal-card{padding:24px;background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-xl);position:relative;overflow:hidden}
.bal-card::after{content:'';position:absolute;top:-60px;right:-60px;width:180px;height:180px;border-radius:50%;background:rgba(77,142,255,.06);pointer-events:none}
.bal-lbl{font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:var(--outline);margin-bottom:6px}
.bal-amt{font-family:var(--font-d);font-size:2.2rem;font-weight:800;color:var(--on-surface);letter-spacing:-.03em;margin-bottom:4px}
.bal-grow{display:flex;align-items:center;gap:5px;color:var(--secondary);font-size:12px;font-weight:500;margin-bottom:20px}
.bal-acts{display:flex;gap:10px;flex-wrap:wrap}
/* STATS */
.stat{padding:18px;background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-xl);position:relative;overflow:hidden}
.stat::before{content:'';position:absolute;top:-40%;right:-20%;width:100px;height:100px;border-radius:50%;opacity:.06}
.stat.blue::before{background:var(--primary-c)}.stat.green::before{background:var(--secondary)}.stat.amber::before{background:var(--tertiary)}
.stat-ic{width:36px;height:36px;border-radius:10px;display:flex;align-items:center;justify-content:center;margin-bottom:10px}
.stat-ic.blue{background:rgba(77,142,255,.15);color:var(--primary-c)}
.stat-ic.green{background:rgba(78,222,163,.15);color:var(--secondary)}
.stat-ic.amber{background:rgba(255,185,95,.15);color:var(--tertiary)}
.stat-ic .ms{font-size:18px}
.stat-lbl{font-size:10px;font-weight:500;color:var(--outline);text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px}
.stat-val{font-family:var(--font-d);font-size:1.5rem;font-weight:700;color:var(--on-surface);line-height:1}
/* TABLE */
.act-tbl{width:100%;border-collapse:collapse}
.act-tbl th{padding:9px 14px;text-align:left;font-size:10px;font-weight:600;color:var(--outline);text-transform:uppercase;letter-spacing:.06em;background:rgba(255,255,255,.02);border-bottom:1px solid var(--border-subtle)}
.act-tbl th:last-child{text-align:right}
.act-tbl td{padding:11px 14px;border-bottom:1px solid rgba(66,71,84,.3);font-size:13px;color:var(--on-surface)}
.act-tbl tr:last-child td{border-bottom:none}
.act-tbl tr:hover td{background:rgba(255,255,255,.02)}
.act-tbl td:last-child{text-align:right}
.tx-row{display:flex;align-items:center;gap:9px}
.tx-ic{width:30px;height:30px;border-radius:var(--radius);background:var(--surface-high);display:flex;align-items:center;justify-content:center;flex-shrink:0}
.tx-ic .ms{font-size:15px}
.tx-nm{font-size:13px;font-weight:500;color:var(--on-surface)}
.tx-rf{font-size:11px;color:var(--outline)}
.bdg{padding:2px 7px;border-radius:4px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.bdg-billing{background:rgba(255,185,95,.15);color:var(--tertiary)}
.bdg-deposit{background:rgba(78,222,163,.1);color:var(--secondary);border:1px solid rgba(78,222,163,.2)}
.bdg-service{background:rgba(173,198,255,.1);color:var(--primary)}
.pos{color:var(--secondary);font-weight:700}.neg{color:var(--on-surface);font-weight:700}
/* CHART */
.chart-bars{display:flex;align-items:flex-end;gap:6px;height:110px}
.cb-w{flex:1;display:flex;flex-direction:column;align-items:center;gap:5px}
.cb{width:100%;border-radius:4px 4px 0 0;background:rgba(77,142,255,.2);min-height:4px;transition:background var(--tr);cursor:pointer}
.cb:hover{background:rgba(77,142,255,.5)}.cb.now{background:var(--primary-c);box-shadow:0 -4px 12px rgba(77,142,255,.3)}
.cd{font-size:9px;color:var(--outline);font-weight:600;text-transform:uppercase}
/* TOOLS */
.tgrid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:24px}
.tc{background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-xl);padding:20px;transition:var(--tr);cursor:pointer;position:relative;overflow:hidden}
.tc::before{content:'';position:absolute;top:-40px;right:-40px;width:100px;height:100px;border-radius:50%;opacity:.06;transition:var(--tr)}
.tc.blue::before{background:var(--primary-c)}.tc.green::before{background:var(--secondary)}.tc.amber::before{background:var(--tertiary)}
.tc:hover{border-color:var(--primary-c);transform:translateY(-2px);box-shadow:0 0 20px rgba(77,142,255,.15)}
.tc:hover::before{opacity:.12}
.tc-ic{width:44px;height:44px;border-radius:12px;display:flex;align-items:center;justify-content:center;margin-bottom:14px}
.tc-ic.blue{background:rgba(77,142,255,.15);color:var(--primary-c)}
.tc-ic.green{background:rgba(78,222,163,.15);color:var(--secondary)}
.tc-ic.amber{background:rgba(255,185,95,.15);color:var(--tertiary)}
.tc-ic .ms{font-size:22px}
.tc-name{font-family:var(--font-d);font-size:.95rem;font-weight:700;color:var(--on-surface);margin-bottom:5px}
.tc-desc{font-size:12px;color:var(--outline);line-height:1.6;margin-bottom:12px}
.tc-price{font-size:11px;color:var(--on-surface-muted)}.tc-price strong{color:var(--tertiary);font-size:13px;font-weight:700}
/* FORM */
.fcard{background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius-xl);overflow:hidden;max-width:700px}
.fcard-hdr{padding:18px 22px;border-bottom:1px solid var(--border-subtle);display:flex;align-items:center;gap:10px}
.back-btn{width:28px;height:28px;border-radius:var(--radius);background:var(--surface-high);border:1px solid var(--border-subtle);display:flex;align-items:center;justify-content:center;cursor:pointer;color:var(--outline);transition:var(--tr);flex-shrink:0}
.back-btn:hover{color:var(--on-surface)}.back-btn .ms{font-size:18px}
.fcard-body{padding:22px}
.sel-wrap{position:relative}
.sel{width:100%;background:var(--surface-high);border:1px solid var(--border-subtle);border-radius:var(--radius);padding:11px 14px;color:var(--on-surface);font-size:14px;font-family:var(--font-b);outline:none;transition:border-color var(--tr);appearance:none;cursor:pointer}
.sel:focus{border-color:var(--primary-c)}
.sel-arr{position:absolute;right:10px;top:50%;transform:translateY(-50%);color:var(--outline);pointer-events:none}
.sel-arr .ms{font-size:17px}
/* PLATFORM GRID */
.pgrid{display:grid;grid-template-columns:repeat(5,1fr);gap:7px;margin-top:4px}
.popt{border:1px solid var(--border-subtle);border-radius:10px;padding:10px 6px;text-align:center;cursor:pointer;transition:var(--tr);background:var(--surface-high);display:flex;flex-direction:column;align-items:center;gap:5px}
.popt:hover{border-color:var(--primary-c)}
.popt.on{border-color:var(--primary-c);background:rgba(77,142,255,.08)}
.popt .pe{font-size:18px;width:28px;height:28px;border-radius:7px;display:flex;align-items:center;justify-content:center}
.popt .pn{font-size:10px;font-weight:600;color:var(--on-surface-muted)}
.popt.on .pn{color:var(--primary)}
/* BRAND GRID for crypto receipt */
.bgrid{display:grid;grid-template-columns:repeat(6,1fr);gap:7px;margin-top:4px}
.bopt{border:1px solid var(--border-subtle);border-radius:10px;padding:8px 4px;text-align:center;cursor:pointer;transition:var(--tr);background:var(--surface-high);display:flex;flex-direction:column;align-items:center;gap:4px}
.bopt:hover{border-color:var(--primary-c)}.bopt.on{border-color:var(--primary-c);background:rgba(77,142,255,.08)}
.bopt img{width:22px;height:22px;object-fit:contain;border-radius:5px}
.bopt .bn{font-size:9px;font-weight:600;color:var(--on-surface-muted)}
.bopt.on .bn{color:var(--primary)}
/* CONTACT GRID */
.cgrid{display:grid;grid-template-columns:repeat(4,1fr);gap:7px;margin-top:4px}
.copt{border:1px solid var(--border-subtle);border-radius:10px;padding:10px 6px;text-align:center;cursor:pointer;transition:var(--tr);background:var(--surface-high);display:flex;flex-direction:column;align-items:center;gap:5px}
.copt:hover{border-color:var(--primary-c)}.copt.on{border-color:var(--primary-c);background:rgba(77,142,255,.08)}
.copt .ms{font-size:18px;color:var(--outline)}.copt.on .ms{color:var(--primary-c)}
.copt .cl{font-size:10px;font-weight:600;color:var(--outline)}.copt.on .cl{color:var(--primary)}
/* SLIDER */
.sdr-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.sdr-val{background:var(--primary-c);color:var(--on-primary);padding:2px 10px;border-radius:20px;font-size:12px;font-weight:700}
.rng{width:100%;accent-color:var(--primary-c);height:4px;cursor:pointer}
.sdr-lbl{display:flex;justify-content:space-between;margin-top:5px;font-size:10px;color:var(--outline)}
/* COST PREVIEW */
.cost-box{background:var(--surface-high);border:1px solid var(--border-subtle);border-radius:12px;padding:14px;margin:16px 0;display:flex;align-items:center;justify-content:space-between}
.cost-info{font-size:13px;color:var(--outline)}
.cost-info strong{color:var(--on-surface);font-size:13px}
.cost-amt{font-family:var(--font-d);font-size:1.3rem;font-weight:700;color:var(--tertiary)}
/* GEN LIST */
.gen-item{background:var(--surface-high);border:1px solid var(--border-subtle);border-radius:10px;padding:12px 14px;margin-bottom:7px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.gen-nm{font-size:13px;font-weight:600;color:var(--on-surface)}
.gen-mt{font-size:11px;color:var(--outline);margin-top:2px}
.gen-acts{display:flex;gap:7px;align-items:center;flex-shrink:0}
.cpbtn{padding:5px 10px;background:var(--surface);border:1px solid var(--border-subtle);border-radius:var(--radius);font-size:11px;color:var(--on-surface-muted);cursor:pointer;transition:var(--tr);display:flex;align-items:center;gap:3px;font-family:var(--font-b)}
.cpbtn:hover{border-color:var(--primary-c);color:var(--primary)}.cpbtn .ms{font-size:13px}
.vwbtn{padding:5px 10px;background:rgba(77,142,255,.1);border:1px solid var(--primary-c);border-radius:var(--radius);font-size:11px;color:var(--primary-c);cursor:pointer;transition:var(--tr);display:flex;align-items:center;gap:3px;font-family:var(--font-b);font-weight:600;text-decoration:none}
.vwbtn:hover{background:rgba(77,142,255,.2)}.vwbtn .ms{font-size:13px}
.exp-ok{color:var(--secondary);font-size:11px}.exp-no{color:var(--error);font-size:11px}
/* DEPOSIT */
.dchips{display:grid;grid-template-columns:repeat(3,1fr);gap:9px;margin-bottom:14px}
.dchip{padding:11px;text-align:center;border-radius:12px;background:var(--surface-high);border:1px solid var(--border-subtle);cursor:pointer;transition:var(--tr);font-weight:600;font-size:14px;color:var(--on-surface)}
.dchip:hover{border-color:var(--primary-c)}.dchip.on{background:rgba(77,142,255,.1);border-color:var(--primary-c);color:var(--primary)}
/* GRID HELPERS */
.g2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.g3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px}
/* STATUS TOGGLE */
.status-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:7px;margin-top:4px}
.sopt{border:1px solid var(--border-subtle);border-radius:10px;padding:9px 6px;text-align:center;cursor:pointer;transition:var(--tr);background:var(--surface-high);font-size:11px;font-weight:600;color:var(--outline)}
.sopt:hover{border-color:var(--primary-c)}.sopt.on{border-color:var(--primary-c);background:rgba(77,142,255,.08);color:var(--primary)}
.sopt.completed.on{border-color:var(--secondary);background:rgba(78,222,163,.08);color:var(--secondary)}
.sopt.pending.on{border-color:var(--tertiary);background:rgba(255,185,95,.08);color:var(--tertiary)}
.sopt.canceled.on{border-color:var(--error);background:rgba(255,180,171,.08);color:var(--error)}
/* TOAST */
#toast{position:fixed;bottom:22px;right:22px;background:var(--surface-highest);border:1px solid var(--border);border-radius:12px;padding:11px 16px;font-size:13px;color:var(--on-surface);z-index:9999;display:flex;align-items:center;gap:8px;transform:translateY(80px);opacity:0;transition:transform .3s,opacity .3s;max-width:300px;box-shadow:0 8px 24px rgba(0,0,0,.4)}
#toast.show{transform:translateY(0);opacity:1}
#toast.success .tic{color:var(--secondary)}#toast.error .tic{color:var(--error)}
.tic .ms{font-size:17px}
@media(max-width:900px){.tgrid{grid-template-columns:1fr 1fr}.pgrid{grid-template-columns:repeat(3,1fr)}.bgrid{grid-template-columns:repeat(3,1fr)}}
@media(max-width:600px){.sidebar{display:none}.tgrid{grid-template-columns:1fr}.g2,.g3{grid-template-columns:1fr}.scroll{padding:14px}}
</style>
</head>
<body>
<div id="ldr"><div class="brd">Toolyvans <span>Pro</span></div><div class="loader"><div class="bar"></div><div class="bar"></div><div class="bar"></div></div></div>
<div id="toast"><div class="tic"><span class="ms material-symbols-outlined">check_circle</span></div><span id="tmsg">Done!</span></div>
<div id="app">

<!-- AUTH PAGE -->
<div id="auth-pg" class="pg">
  <div class="acard">
    <div class="alogo"><div class="alogo-icon">T</div><div><div class="alogo-name">Toolyvans</div><div class="alogo-sub">Fintech Solutions</div></div></div>
    <div class="atabs"><button class="atab on" onclick="switchTab('login')">Sign In</button><button class="atab" onclick="switchTab('register')">Create Account</button></div>
    <div id="lf">
      <div class="fg"><label class="fl">Email</label><input type="email" class="fi" id="le" placeholder="you@example.com"/></div>
      <div class="fg"><label class="fl">Password</label><input type="password" class="fi" id="lp" placeholder="••••••••"/><div class="ferr" id="lerr"></div></div>
      <button class="btn" onclick="doLogin()" id="lbtn"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:15px">login</span>Sign In to Dashboard</div></button>
    </div>
    <div id="rf" style="display:none">
      <div class="fg"><label class="fl">Full Name</label><input type="text" class="fi" id="rn" placeholder="Alex Johnson"/></div>
      <div class="fg"><label class="fl">Email</label><input type="email" class="fi" id="re" placeholder="you@example.com"/></div>
      <div class="fg"><label class="fl">Password</label><input type="password" class="fi" id="rp" placeholder="Min 6 characters"/><div class="ferr" id="rerr"></div></div>
      <button class="btn" onclick="doReg()" id="rbtn"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:15px">person_add</span>Create Account</div></button>
    </div>
  </div>
</div>

<!-- DASHBOARD PAGE -->
<div id="dash-pg" class="pg">
  <aside class="sidebar">
    <div class="sb-hdr"><div class="sb-brand"><div class="sb-logo">T</div><div><div class="sb-name">Toolyvans</div><div class="sb-tag">Fintech Solutions</div></div></div></div>
    <nav class="sb-nav">
      <div class="nav-sec">Main</div>
      <button class="ni on" data-p="home" onclick="showPanel('home')"><span class="ms material-symbols-outlined">dashboard</span>Dashboard</button>
      <button class="ni" data-p="wallet" onclick="showPanel('wallet')"><span class="ms material-symbols-outlined">account_balance_wallet</span>Wallet</button>
      <div class="nav-sec">Tools</div>
      <button class="ni" data-p="tools" onclick="showPanel('tools')"><span class="ms material-symbols-outlined">precision_manufacturing</span>All Tools</button>
      <button class="ni" data-p="ss" onclick="showPanel('ss')"><span class="ms material-symbols-outlined">support_agent</span>Support Sites</button>
      <button class="ni" data-p="rg" onclick="showPanel('rg')"><span class="ms material-symbols-outlined">receipt_long</span>Receipt Gen</button>
      <button class="ni" data-p="cr" onclick="showPanel('cr')"><span class="ms material-symbols-outlined">receipt</span>Crypto Receipt</button>
      <div class="nav-sec">Account</div>
      <button class="ni" data-p="deposit" onclick="showPanel('deposit')"><span class="ms material-symbols-outlined">add_card</span>Deposit Funds</button>
      <button class="ni" data-p="activity" onclick="showPanel('activity')"><span class="ms material-symbols-outlined">history</span>Activity</button>
    </nav>
    <div class="sb-ft">
      <div class="ucard"><div class="uavt" id="sbavt">A</div><div><div class="uname" id="sbname">Loading…</div><div class="ubal">$<span id="sbbal">0.00</span></div></div></div>
      <button class="btn-out" style="width:100%;justify-content:center" onclick="doLogout()"><span class="material-symbols-outlined ms" style="font-size:15px">logout</span>Sign Out</button>
    </div>
  </aside>

  <div class="main">
    <div class="topbar">
      <div class="topbar-title" id="tbtitle">Dashboard</div>
      <div style="display:flex;gap:8px">
        <div class="ib"><span class="ms material-symbols-outlined">notifications</span></div>
        <div class="ib" onclick="showPanel('wallet')"><span class="ms material-symbols-outlined">account_circle</span></div>
      </div>
    </div>
    <div class="scroll">

      <!-- HOME PANEL -->
      <div class="panel on" id="panel-home">
        <div class="ph"><h1>Good morning, <span id="wname">there</span> 👋</h1><p>Monitor your tool usage and manage your account balance.</p></div>
        <div class="g2" style="margin-bottom:14px">
          <div class="bal-card">
            <div class="bal-lbl">Available Balance</div>
            <div class="bal-amt">$<span id="hbal">0.00</span></div>
            <div class="bal-grow"><span class="material-symbols-outlined ms" style="font-size:15px">trending_up</span>Live wallet balance</div>
            <div class="bal-acts">
              <button class="btn-sm" onclick="showPanel('deposit')"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:13px">add_circle</span>Deposit</div></button>
              <button class="btn-out" onclick="showPanel('wallet')"><span class="material-symbols-outlined ms" style="font-size:15px">history</span>History</button>
            </div>
          </div>
          <div class="card" style="padding:18px">
            <div style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface);margin-bottom:12px">Quick Actions</div>
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:9px">
              <div onclick="showPanel('ss')" style="display:flex;flex-direction:column;align-items:center;gap:7px;padding:14px 10px;border-radius:10px;background:var(--surface-high);border:1px solid var(--border-subtle);cursor:pointer;transition:var(--tr)" onmouseover="this.style.borderColor='var(--primary-c)'" onmouseout="this.style.borderColor='var(--border-subtle)'">
                <div style="width:36px;height:36px;border-radius:50%;background:rgba(77,142,255,.12);display:flex;align-items:center;justify-content:center;color:var(--primary-c)"><span class="material-symbols-outlined ms" style="font-size:17px">support_agent</span></div>
                <span style="font-size:11px;font-weight:600;color:var(--on-surface)">Support Site</span>
              </div>
              <div onclick="showPanel('rg')" style="display:flex;flex-direction:column;align-items:center;gap:7px;padding:14px 10px;border-radius:10px;background:var(--surface-high);border:1px solid var(--border-subtle);cursor:pointer;transition:var(--tr)" onmouseover="this.style.borderColor='var(--primary-c)'" onmouseout="this.style.borderColor='var(--border-subtle)'">
                <div style="width:36px;height:36px;border-radius:50%;background:rgba(78,222,163,.12);display:flex;align-items:center;justify-content:center;color:var(--secondary)"><span class="material-symbols-outlined ms" style="font-size:17px">receipt_long</span></div>
                <span style="font-size:11px;font-weight:600;color:var(--on-surface)">Receipt Gen</span>
              </div>
              <div onclick="showPanel('cr')" style="display:flex;flex-direction:column;align-items:center;gap:7px;padding:14px 10px;border-radius:10px;background:var(--surface-high);border:1px solid var(--border-subtle);cursor:pointer;transition:var(--tr)" onmouseover="this.style.borderColor='var(--primary-c)'" onmouseout="this.style.borderColor='var(--border-subtle)'">
                <div style="width:36px;height:36px;border-radius:50%;background:rgba(255,185,95,.12);display:flex;align-items:center;justify-content:center;color:var(--tertiary)"><span class="material-symbols-outlined ms" style="font-size:17px">receipt</span></div>
                <span style="font-size:11px;font-weight:600;color:var(--on-surface)">Crypto Receipt</span>
              </div>
              <div onclick="showPanel('deposit')" style="display:flex;flex-direction:column;align-items:center;gap:7px;padding:14px 10px;border-radius:10px;background:var(--surface-high);border:1px solid var(--border-subtle);cursor:pointer;transition:var(--tr)" onmouseover="this.style.borderColor='var(--primary-c)'" onmouseout="this.style.borderColor='var(--border-subtle)'">
                <div style="width:36px;height:36px;border-radius:50%;background:rgba(77,142,255,.12);display:flex;align-items:center;justify-content:center;color:var(--primary-c)"><span class="material-symbols-outlined ms" style="font-size:17px">add_card</span></div>
                <span style="font-size:11px;font-weight:600;color:var(--on-surface)">Deposit</span>
              </div>
            </div>
          </div>
        </div>
        <div class="g3" style="margin-bottom:14px">
          <div class="stat blue"><div class="stat-ic blue"><span class="ms material-symbols-outlined">support_agent</span></div><div class="stat-lbl">Support Sites</div><div class="stat-val" id="st-sites">0</div></div>
          <div class="stat green"><div class="stat-ic green"><span class="ms material-symbols-outlined">receipt_long</span></div><div class="stat-lbl">Receipts</div><div class="stat-val" id="st-recs">0</div></div>
          <div class="stat amber"><div class="stat-ic amber"><span class="ms material-symbols-outlined">payments</span></div><div class="stat-lbl">Total Spent</div><div class="stat-val" id="st-spent">$0</div></div>
        </div>
        <div style="display:grid;grid-template-columns:1fr 300px;gap:14px">
          <div class="card" style="overflow:hidden">
            <div style="padding:14px 14px 0;display:flex;justify-content:space-between;align-items:center"><span style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface)">Recent Activity</span><a onclick="showPanel('activity')" style="font-size:12px;color:var(--primary-c);cursor:pointer;font-weight:500">View All</a></div>
            <div style="overflow-x:auto"><table class="act-tbl" style="min-width:480px"><thead><tr><th>Transaction</th><th>Type</th><th>Date</th><th>Amount</th></tr></thead><tbody id="htx"><tr><td colspan="4" style="text-align:center;color:var(--outline);padding:20px">No transactions yet</td></tr></tbody></table></div>
          </div>
          <div class="card" style="padding:18px">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px"><span style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface)">Balance Trend</span><span style="font-size:10px;background:var(--surface-high);border:1px solid var(--border-subtle);padding:2px 7px;border-radius:4px;color:var(--outline);font-weight:600;text-transform:uppercase">7d</span></div>
            <div class="chart-bars" id="chart"></div>
            <div style="display:grid;grid-template-columns:repeat(7,1fr);gap:6px;margin-top:5px;text-align:center">
              <span class="cd">M</span><span class="cd">T</span><span class="cd">W</span><span class="cd">T</span><span class="cd">F</span><span class="cd">S</span><span class="cd" style="color:var(--primary)">S</span>
            </div>
          </div>
        </div>
      </div>

      <!-- WALLET PANEL -->
      <div class="panel" id="panel-wallet">
        <div class="ph"><h1>Wallet</h1><p>Balance and full transaction history.</p></div>
        <div class="bal-card" style="margin-bottom:14px">
          <div class="bal-lbl">Available Balance</div><div class="bal-amt">$<span id="wbal">0.00</span></div>
          <div class="bal-grow"><span class="material-symbols-outlined ms" style="font-size:15px">account_balance_wallet</span>Toolyvans Wallet</div>
          <div class="bal-acts"><button class="btn-sm" onclick="showPanel('deposit')"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:13px">add_circle</span>Deposit</div></button></div>
        </div>
        <div class="card" style="overflow:hidden">
          <div style="padding:14px 14px 0"><span style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface)">All Transactions</span></div>
          <div style="overflow-x:auto"><table class="act-tbl" style="min-width:480px"><thead><tr><th>Transaction</th><th>Type</th><th>Date</th><th>Amount</th></tr></thead><tbody id="wtx"><tr><td colspan="4" style="text-align:center;color:var(--outline);padding:20px">No transactions yet</td></tr></tbody></table></div>
        </div>
      </div>

      <!-- TOOLS PANEL -->
      <div class="panel" id="panel-tools">
        <div class="ph"><h1>Tools Marketplace</h1><p>Professional fintech tools billed from your wallet balance.</p></div>
        <div class="tgrid">
          <div class="tc blue" onclick="showPanel('ss')"><div class="tc-ic blue"><span class="ms material-symbols-outlined">support_agent</span></div><div class="tc-name">Support Site Generator</div><div class="tc-desc">Branded trading-platform support microsites with floating contact buttons, custom themes and shareable URLs.</div><div class="tc-price"><strong>$3</strong>/day · uptime billed on generation</div></div>
          <div class="tc green" onclick="showPanel('rg')"><div class="tc-ic green"><span class="ms material-symbols-outlined">receipt_long</span></div><div class="tc-name">Trading Receipt Generator</div><div class="tc-desc">Fully branded trade receipts for any exchange. Buy/Sell/Deposit/Withdraw with platform styling and shareable links.</div><div class="tc-price"><strong>$2</strong>/day · uptime billed on generation</div></div>
          <div class="tc amber" onclick="showPanel('cr')"><div class="tc-ic amber"><span class="ms material-symbols-outlined">receipt</span></div><div class="tc-name">Crypto Receipt Generator</div><div class="tc-desc">Styled crypto transaction receipts for Binance, Coinbase, OKX, Bybit, KuCoin, Cash App, PayPal and more.</div><div class="tc-price"><strong>$2</strong>/day · uptime billed on generation</div></div>
        </div>
      </div>

      <!-- SUPPORT SITE PANEL -->
      <div class="panel" id="panel-ss">
        <div class="ph"><h1>Support Site Generator</h1><p>$3/day · Billed from wallet balance</p></div>
        <div class="fcard" style="margin-bottom:22px">
          <div class="fcard-hdr"><div class="back-btn" onclick="showPanel('tools')"><span class="ms material-symbols-outlined">arrow_back</span></div><div><div style="font-weight:700;font-size:14px;color:var(--on-surface)">New Support Site</div><div style="font-size:11px;color:var(--outline)">Configure your branded microsite</div></div></div>
          <div class="fcard-body">
            <div class="fg"><label class="fl">Select Platform</label><div class="pgrid" id="ss-pgrid"></div><input type="hidden" id="ss-plt"/></div>
            <div class="fg"><label class="fl">Contact Method</label>
              <div class="cgrid">
                <div class="copt" data-m="email" onclick="selContact('email')"><span class="ms material-symbols-outlined">mail</span><span class="cl">Email</span></div>
                <div class="copt" data-m="whatsapp" onclick="selContact('whatsapp')"><span class="ms material-symbols-outlined">chat</span><span class="cl">WhatsApp</span></div>
                <div class="copt" data-m="telegram" onclick="selContact('telegram')"><span class="ms material-symbols-outlined">send</span><span class="cl">Telegram</span></div>
                <div class="copt" data-m="chatbot" onclick="selContact('chatbot')"><span class="ms material-symbols-outlined">smart_toy</span><span class="cl">Chatbot</span></div>
              </div>
              <input type="hidden" id="ss-cm"/>
            </div>
            <div class="fg" id="ss-cv-g" style="display:none"><label class="fl" id="ss-cv-l">Contact Value</label><input type="text" class="fi" id="ss-cv" placeholder="Enter contact details"/></div>
            <div class="fg" id="ss-cb-g" style="display:none"><label class="fl">Chatbot Embed Code</label><textarea class="fi" id="ss-cb" rows="3" placeholder="Paste chat widget script…"></textarea></div>
            <div class="fg"><label class="fl">Uptime Duration</label>
              <div class="sdr-hdr"><span style="font-size:12px;color:var(--outline)">1–30 days</span><div class="sdr-val"><span id="ss-dd">7</span> days</div></div>
              <input type="range" class="rng" min="1" max="30" value="7" id="ss-ds" oninput="updDays('ss',this.value)"/>
              <div class="sdr-lbl"><span>1 day</span><span>15 days</span><span>30 days</span></div>
            </div>
            <div class="cost-box"><div class="cost-info"><strong>Total Cost</strong><div id="ss-cbd">7 days × $3/day</div></div><div class="cost-amt">$<span id="ss-tc">21.00</span></div></div>
            <button class="btn" onclick="genSS()" id="ss-btn"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:15px">auto_awesome</span>Generate Support Site</div></button>
          </div>
        </div>
        <div style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface);margin-bottom:10px">My Support Sites</div>
        <div id="ss-list"><div style="text-align:center;color:var(--outline);padding:18px;background:var(--surface);border-radius:10px">No support sites yet</div></div>
      </div>

      <!-- RECEIPT GEN PANEL -->
      <div class="panel" id="panel-rg">
        <div class="ph"><h1>Trading Receipt Generator</h1><p>$2/day · Billed from wallet balance</p></div>
        <div class="fcard" style="margin-bottom:22px">
          <div class="fcard-hdr"><div class="back-btn" onclick="showPanel('tools')"><span class="ms material-symbols-outlined">arrow_back</span></div><div><div style="font-weight:700;font-size:14px;color:var(--on-surface)">New Trading Receipt</div><div style="font-size:11px;color:var(--outline)">Generate a branded trade receipt</div></div></div>
          <div class="fcard-body">
            <div class="fg"><label class="fl">Platform</label><div class="pgrid" id="rg-pgrid"></div><input type="hidden" id="rg-plt"/></div>
            <div class="g2">
              <div class="fg"><label class="fl">Trade Type</label><div class="sel-wrap"><select class="sel" id="rg-tt"><option value="BUY">Buy</option><option value="SELL">Sell</option><option value="DEPOSIT">Deposit</option><option value="WITHDRAWAL">Withdrawal</option><option value="TRANSFER">Transfer</option></select><div class="sel-arr"><span class="ms material-symbols-outlined">expand_more</span></div></div></div>
              <div class="fg"><label class="fl">Asset / Coin</label><input type="text" class="fi" id="rg-ast" placeholder="BTC, ETH, USDT…"/></div>
            </div>
            <div class="g3">
              <div class="fg"><label class="fl">Amount</label><input type="number" class="fi" id="rg-amt" placeholder="0.0000"/></div>
              <div class="fg"><label class="fl">Price (USD)</label><input type="number" class="fi" id="rg-prc" placeholder="43500"/></div>
              <div class="fg"><label class="fl">Fee (USD)</label><input type="number" class="fi" id="rg-fee" placeholder="0.00"/></div>
            </div>
            <div class="g2">
              <div class="fg"><label class="fl">Trade Date</label><input type="datetime-local" class="fi" id="rg-dt"/></div>
              <div class="fg"><label class="fl">Transaction ID</label><input type="text" class="fi" id="rg-txid" placeholder="0x1a2b3c…"/></div>
            </div>
            <div class="fg"><label class="fl">Wallet Address (optional)</label><input type="text" class="fi" id="rg-wa" placeholder="0x… or leave blank"/></div>
            <div class="fg"><label class="fl">Display Duration</label>
              <div class="sdr-hdr"><span style="font-size:12px;color:var(--outline)">1–30 days</span><div class="sdr-val"><span id="rg-dd">7</span> days</div></div>
              <input type="range" class="rng" min="1" max="30" value="7" id="rg-ds" oninput="updDays('rg',this.value)"/>
              <div class="sdr-lbl"><span>1 day</span><span>15 days</span><span>30 days</span></div>
            </div>
            <div class="cost-box"><div class="cost-info"><strong>Total Cost</strong><div id="rg-cbd">7 days × $2/day</div></div><div class="cost-amt">$<span id="rg-tc">14.00</span></div></div>
            <button class="btn" onclick="genRG()" id="rg-btn"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:15px">receipt_long</span>Generate Receipt</div></button>
          </div>
        </div>
        <div style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface);margin-bottom:10px">My Generated Receipts</div>
        <div id="rg-list"><div style="text-align:center;color:var(--outline);padding:18px;background:var(--surface);border-radius:10px">No receipts yet</div></div>
      </div>

      <!-- CRYPTO RECEIPT PANEL -->
      <div class="panel" id="panel-cr">
        <div class="ph"><h1>Crypto Receipt Generator</h1><p>$2/day · Billed from wallet balance</p></div>
        <div class="fcard" style="margin-bottom:22px">
          <div class="fcard-hdr"><div class="back-btn" onclick="showPanel('tools')"><span class="ms material-symbols-outlined">arrow_back</span></div><div><div style="font-weight:700;font-size:14px;color:var(--on-surface)">New Crypto Receipt</div><div style="font-size:11px;color:var(--outline)">Styled receipt from crypto-receipt builder</div></div></div>
          <div class="fcard-body">
            <div class="fg"><label class="fl">Select Type</label>
              <div style="display:flex;gap:8px;margin-top:4px">
                <button class="atab on" id="tab-crypto" onclick="setCRType('crypto')" style="flex:1;padding:8px;border-radius:8px">Crypto</button>
                <button class="atab" id="tab-bank" onclick="setCRType('bank')" style="flex:1;padding:8px;border-radius:8px">Bank / App</button>
              </div>
            </div>
            <div class="fg"><label class="fl">Select Brand</label><div class="bgrid" id="cr-bgrid"></div><input type="hidden" id="cr-brand"/></div>
            <div id="cr-crypto-f">
              <div class="g2">
                <div class="fg"><label class="fl">Coin / Token</label><input type="text" class="fi" id="cr-coin" placeholder="USDT"/></div>
                <div class="fg"><label class="fl">Network</label><div class="sel-wrap"><select class="sel" id="cr-net"><option>TRC20</option><option>ERC20</option><option>Bitcoin</option><option>BEP20</option><option>Solana</option><option>Polygon</option></select><div class="sel-arr"><span class="ms material-symbols-outlined">expand_more</span></div></div></div>
              </div>
            </div>
            <div class="fg"><label class="fl">Date & Time</label><input type="datetime-local" class="fi" id="cr-dt"/></div>
            <div class="g2">
              <div class="fg"><label class="fl">Amount</label><input type="text" class="fi" id="cr-amt" placeholder="10,000.00"/></div>
              <div class="fg"><label class="fl" id="cr-addr-l">Address / Account</label><input type="text" class="fi" id="cr-addr" placeholder="0x… / $cashtag"/></div>
            </div>
            <div class="g2">
              <div class="fg"><label class="fl" id="cr-txid-l">TXID / Receipt ID</label><input type="text" class="fi" id="cr-txid" placeholder="Auto or paste"/></div>
              <div class="fg"><label class="fl">Status</label>
                <div class="status-grid">
                  <div class="sopt completed on" onclick="selStatus('completed')">Completed</div>
                  <div class="sopt pending" onclick="selStatus('pending')">Pending</div>
                  <div class="sopt canceled" onclick="selStatus('canceled')">Canceled</div>
                </div>
                <input type="hidden" id="cr-status" value="completed"/>
              </div>
            </div>
            <div class="fg"><label class="fl">Display Duration</label>
              <div class="sdr-hdr"><span style="font-size:12px;color:var(--outline)">1–30 days</span><div class="sdr-val"><span id="cr-dd">7</span> days</div></div>
              <input type="range" class="rng" min="1" max="30" value="7" id="cr-ds" oninput="updDays('cr',this.value)"/>
              <div class="sdr-lbl"><span>1 day</span><span>15 days</span><span>30 days</span></div>
            </div>
            <div class="cost-box"><div class="cost-info"><strong>Total Cost</strong><div id="cr-cbd">7 days × $2/day</div></div><div class="cost-amt">$<span id="cr-tc">14.00</span></div></div>
            <button class="btn" onclick="genCR()" id="cr-btn"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:15px">receipt</span>Generate Crypto Receipt</div></button>
          </div>
        </div>
        <div style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface);margin-bottom:10px">My Crypto Receipts</div>
        <div id="cr-list"><div style="text-align:center;color:var(--outline);padding:18px;background:var(--surface);border-radius:10px">No crypto receipts yet</div></div>
      </div>

      <!-- DEPOSIT PANEL -->
      <div class="panel" id="panel-deposit">
        <div class="ph"><h1>Deposit Funds</h1><p>Add balance to your Toolyvans wallet via Paystack.</p></div>
        <div class="card" style="padding:22px;max-width:480px">
          <div class="fg"><label class="fl">Quick Select</label><div class="dchips"><div class="dchip" onclick="selDep(10)">$10</div><div class="dchip" onclick="selDep(25)">$25</div><div class="dchip" onclick="selDep(50)">$50</div><div class="dchip" onclick="selDep(100)">$100</div><div class="dchip" onclick="selDep(250)">$250</div><div class="dchip" onclick="selDep(500)">$500</div></div></div>
          <div class="fg"><label class="fl">Custom Amount (USD)</label><input type="number" class="fi" id="dep-amt" placeholder="Minimum $5" min="5"/></div>
          <div style="background:var(--surface-high);border-radius:10px;padding:12px;margin-bottom:16px;font-size:12px;color:var(--outline)"><span class="material-symbols-outlined ms" style="font-size:13px;vertical-align:middle;margin-right:5px">info</span>Processed securely via Paystack. Balance updates immediately.</div>
          <button class="btn" onclick="doDeposit()" id="dep-btn"><div class="blob"></div><div class="inn"><span class="material-symbols-outlined ms" style="font-size:15px">payments</span>Pay with Paystack</div></button>
        </div>
      </div>

      <!-- ACTIVITY PANEL -->
      <div class="panel" id="panel-activity">
        <div class="ph"><h1>Activity Log</h1><p>Complete transaction and tool usage history.</p></div>
        <div class="card" style="overflow:hidden">
          <div style="padding:14px 14px 0"><span style="font-family:var(--font-d);font-size:.9rem;font-weight:700;color:var(--on-surface)">All Transactions</span></div>
          <div style="overflow-x:auto"><table class="act-tbl" style="min-width:480px"><thead><tr><th>Transaction</th><th>Type</th><th>Date</th><th>Amount</th></tr></thead><tbody id="atx"><tr><td colspan="4" style="text-align:center;color:var(--outline);padding:20px">No transactions yet</td></tr></tbody></table></div>
        </div>
      </div>

    </div>
  </div>
</div>
</div>

<script>
// ── CONFIG ──────────────────────────────────────────────
const PAYSTACK_KEY='pk_live_69fcc7c11f24d782bb103fddf833dee1daa85e9d';
let CU=null, TOKEN=localStorage.getItem('tv_tok');
const _btnOrig={};

const PLATS=[
  {k:'binance',n:'Binance',e:'🟡'},{k:'bybit',n:'Bybit',e:'🟠'},
  {k:'coinbase',n:'Coinbase',e:'🔵'},{k:'metamask',n:'MetaMask',e:'🦊'},
  {k:'trustwallet',n:'Trust',e:'🔷'},{k:'robinhood',n:'Robin',e:'🟢'},
  {k:'phantom',n:'Phantom',e:'👻'},{k:'kraken',n:'Kraken',e:'🐙'},
  {k:'kucoin',n:'KuCoin',e:'🐢'},{k:'okx',n:'OKX',e:'⚫'}
];

const CR_BRANDS={
  crypto:[
    {k:'Binance',logo:'https://bin.bnbstatic.com/static/images/common/favicon.ico',fb:'BNB'},
    {k:'Coinbase',logo:'https://www.coinbase.com/favicon.ico',fb:'CB'},
    {k:'OKX',logo:'https://static.okx.com/cdn/assets/imgs/221/9E073F600D8C8D77.png',fb:'OKX'},
    {k:'Kraken',logo:'https://www.kraken.com/favicon.ico',fb:'KRK'},
    {k:'Bybit',logo:'https://www.bybit.com/favicon.ico',fb:'BBT'},
    {k:'KuCoin',logo:'https://www.kucoin.com/favicon.ico',fb:'KCS'}
  ],
  bank:[
    {k:'Cash App',logo:'https://cash.app/favicon.ico',fb:'$'},
    {k:'Zelle',logo:'https://www.zellepay.com/favicon.ico',fb:'Z'},
    {k:'PayPal',logo:'https://www.paypal.com/favicon.ico',fb:'PP'},
    {k:'Chase',logo:'https://www.chase.com/favicon.ico',fb:'CH'},
    {k:'Bank of America',logo:'https://www.bankofamerica.com/favicon.ico',fb:'BoA'},
    {k:'Wells Fargo',logo:'https://www.wellsfargo.com/favicon.ico',fb:'WF'}
  ]
};

let crType='crypto';

// ── INIT ────────────────────────────────────────────────
async function init(){
  buildPlatGrids(); buildCRBrands('crypto');
  if(TOKEN){
    try{ CU=await api('GET','/api/auth/me'); showDash(); await loadDash(); }
    catch(_){ localStorage.removeItem('tv_tok'); TOKEN=null; showAuth(); }
  } else { showAuth(); }
  // payment callback
  const ref=new URLSearchParams(location.search).get('reference')||new URLSearchParams(location.search).get('trxref');
  if(ref&&TOKEN){ await verifyPay(ref); history.replaceState({},'','/'); }
  setTimeout(()=>document.getElementById('ldr').classList.add('gone'),700);
}

// ── API ─────────────────────────────────────────────────
async function api(method,path,body){
  const r=await fetch(path,{method,headers:{'Content-Type':'application/json',...(TOKEN?{'Authorization':'Bearer '+TOKEN}:{})},body:body?JSON.stringify(body):undefined});
  const d=await r.json(); if(!r.ok) throw new Error(d.error||'Request failed'); return d;
}

// ── AUTH ────────────────────────────────────────────────
function showAuth(){ document.getElementById('auth-pg').classList.add('active'); document.getElementById('dash-pg').classList.remove('active'); }
function showDash(){ document.getElementById('auth-pg').classList.remove('active'); document.getElementById('dash-pg').classList.add('active'); }

function switchTab(t){
  document.querySelectorAll('.atab').forEach((el,i)=>el.classList.toggle('on',(t==='login'&&i===0)||(t==='register'&&i===1)));
  document.getElementById('lf').style.display=t==='login'?'block':'none';
  document.getElementById('rf').style.display=t==='register'?'block':'none';
}

async function doLogin(){
  const e=g('le').value.trim(),p=g('lp').value,err=g('lerr');
  err.style.display='none';
  if(!e||!p){err.textContent='Please fill all fields';err.style.display='block';return;}
  setLoad('lbtn',true);
  try{ const d=await api('POST','/api/auth/login',{email:e,password:p}); TOKEN=d.token; CU=d.user; localStorage.setItem('tv_tok',TOKEN); showDash(); showPanel('home'); await loadDash(); toast('Welcome back, '+CU.name+'! 👋','success'); }
  catch(ex){ err.textContent=ex.message; err.style.display='block'; }
  setLoad('lbtn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">login</span>Sign In to Dashboard');
}

async function doReg(){
  const n=g('rn').value.trim(),e=g('re').value.trim(),p=g('rp').value,err=g('rerr');
  err.style.display='none';
  if(!n||!e||!p){err.textContent='Please fill all fields';err.style.display='block';return;}
  if(p.length<6){err.textContent='Password min 6 characters';err.style.display='block';return;}
  setLoad('rbtn',true);
  try{ const d=await api('POST','/api/auth/register',{name:n,email:e,password:p}); TOKEN=d.token; CU=d.user; localStorage.setItem('tv_tok',TOKEN); showDash(); showPanel('home'); await loadDash(); toast('Welcome to Toolyvans! 🎉','success'); }
  catch(ex){ err.textContent=ex.message; err.style.display='block'; }
  setLoad('rbtn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">person_add</span>Create Account');
}

function doLogout(){ TOKEN=null; CU=null; localStorage.removeItem('tv_tok'); showAuth(); toast('Signed out','success'); }

// ── NAV ─────────────────────────────────────────────────
const PT={'home':'Dashboard','wallet':'Wallet','tools':'Tools Marketplace','ss':'Support Site Generator','rg':'Trading Receipt Generator','cr':'Crypto Receipt Generator','deposit':'Deposit Funds','activity':'Activity Log'};
function showPanel(n){
  document.querySelectorAll('.ni').forEach(el=>el.classList.toggle('on',el.dataset.p===n));
  document.querySelectorAll('.panel').forEach(el=>el.classList.toggle('on',el.id==='panel-'+n));
  g('tbtitle').textContent=PT[n]||'Dashboard';
  if(n==='ss') loadSSList();
  if(n==='rg') loadRGList();
  if(n==='cr') loadCRList();
  if(n==='wallet'||n==='activity') loadAllTx();
}

// ── DASHBOARD DATA ───────────────────────────────────────
async function loadDash(){
  if(!CU) return;
  try{
    const d=await api('GET','/api/dashboard');
    updUI(d.balance);
    g('st-sites').textContent=d.stats.sites;
    g('st-recs').textContent=d.stats.receipts;
    g('st-spent').textContent='$'+d.stats.totalSpent.toFixed(0);
    renderTx('htx',d.transactions.slice(0,5));
    renderChart(d.balance);
  } catch(e){ console.error(e); }
}
function updUI(bal){
  const b=parseFloat(bal||0).toFixed(2);
  g('sbname').textContent=CU.name;
  g('sbavt').textContent=CU.name.charAt(0).toUpperCase();
  g('sbbal').textContent=b; g('hbal').textContent=b; g('wbal').textContent=b;
  g('wname').textContent=CU.name.split(' ')[0];
}
async function loadAllTx(){
  try{ const d=await api('GET','/api/dashboard'); updUI(d.balance); renderTx('wtx',d.transactions); renderTx('atx',d.transactions); } catch(e){}
}
function renderTx(id,txs){
  const tb=g(id);
  if(!txs||!txs.length){tb.innerHTML='<tr><td colspan="4" style="text-align:center;color:var(--outline);padding:20px">No transactions yet</td></tr>';return;}
  tb.innerHTML=txs.map(t=>{
    const pos=t.amount>0,ic=t.icon||(pos?'add_task':'remove_circle');
    const bc=t.type==='deposit'?'deposit':t.type==='billing'?'billing':'service';
    const dt=new Date(t.createdAt).toLocaleDateString('en-US',{month:'short',day:'numeric',year:'numeric'});
    return \`<tr><td><div class="tx-row"><div class="tx-ic"><span class="ms material-symbols-outlined" style="color:\${pos?'var(--secondary)':'var(--primary)'}">\${ic}</span></div><div><div class="tx-nm">\${t.description}</div><div class="tx-rf">\${t.reference||''}</div></div></div></td><td><span class="bdg bdg-\${bc}">\${t.type}</span></td><td style="color:var(--outline);font-size:12px">\${dt}</td><td class="\${pos?'pos':'neg'}">\${pos?'+':''}\$\${Math.abs(t.amount).toFixed(2)}</td></tr>\`;
  }).join('');
}
function renderChart(bal){
  const hts=[40,60,52,85,70,95,100],max=Math.max(...hts);
  g('chart').innerHTML=hts.map((h,i)=>{
    const p=(h/max*100),v=(bal*p/100).toFixed(0);
    return \`<div class="cb-w"><div class="cb \${i===6?'now':''}" style="height:\${p}%" title="\$\${v}"></div></div>\`;
  }).join('');
}

// ── PLATFORM GRIDS ───────────────────────────────────────
function buildPlatGrids(){
  ['ss','rg'].forEach(px=>{
    g(px+'-pgrid').innerHTML=PLATS.map(p=>\`<div class="popt" data-k="\${p.k}" onclick="selPlat('\${px}','\${p.k}',this)"><div class="pe">\${p.e}</div><div class="pn">\${p.n}</div></div>\`).join('');
  });
}
function selPlat(px,k,el){
  document.querySelectorAll('#'+px+'-pgrid .popt').forEach(e=>e.classList.remove('on'));
  el.classList.add('on'); g(px+'-plt').value=k;
}
function selContact(m){
  document.querySelectorAll('.copt').forEach(el=>el.classList.toggle('on',el.dataset.m===m));
  g('ss-cm').value=m;
  const show=m!=='chatbot',cbShow=m==='chatbot';
  g('ss-cv-g').style.display=show?'block':'none';
  g('ss-cb-g').style.display=cbShow?'block':'none';
  const lm={email:'Email Address',whatsapp:'WhatsApp Number (+country)',telegram:'Telegram Username'};
  const pm={email:'support@example.com',whatsapp:'+2348012345678',telegram:'@username'};
  if(show){g('ss-cv-l').textContent=lm[m]||'Contact Value';g('ss-cv').placeholder=pm[m]||'';}
}
function updDays(px,v){
  const price=px==='ss'?3:2;
  g(px+'-dd').textContent=v; g(px+'-tc').textContent=(v*price).toFixed(2);
  g(px+'-cbd').textContent=v+' days × $'+price+'/day';
}

// ── TOOL 1: SUPPORT SITE ────────────────────────────────
async function genSS(){
  const plt=g('ss-plt').value,cm=g('ss-cm').value,cv=g('ss-cv').value.trim(),cb=g('ss-cb').value.trim(),days=g('ss-ds').value;
  if(!plt){toast('Select a platform','error');return;}
  if(!cm){toast('Select a contact method','error');return;}
  if(cm!=='chatbot'&&!cv){toast('Enter contact details','error');return;}
  if(cm==='chatbot'&&!cb){toast('Paste chatbot code','error');return;}
  setLoad('ss-btn',true);
  try{ const r=await api('POST','/api/tools/support-site/generate',{platform:plt,contactMethod:cm,contactValue:cv,chatbotCode:cb,days}); CU.balance=r.newBalance; updUI(r.newBalance); toast('Support site generated! Cost: $'+r.cost,'success'); loadSSList(); }
  catch(ex){ toast(ex.message,'error'); }
  setLoad('ss-btn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">auto_awesome</span>Generate Support Site');
}
async function loadSSList(){
  try{
    const d=await api('GET','/api/tools/support-site/list');
    const c=g('ss-list');
    if(!d.sites.length){c.innerHTML='<div style="text-align:center;color:var(--outline);padding:18px;background:var(--surface);border-radius:10px">No support sites yet</div>';return;}
    const host=location.origin;
    c.innerHTML=d.sites.map(s=>{
      const p=PLATS.find(pl=>pl.k===s.platform)||{e:'🌐',n:s.platform};
      const exp=new Date()>new Date(s.expiresAt);
      const es=exp?'<span class="exp-no">Expired</span>':'<span class="exp-ok">Active until '+new Date(s.expiresAt).toLocaleDateString()+'</span>';
      const url=host+'/view/'+s.slug;
      return \`<div class="gen-item"><div><div class="gen-nm">\${p.e} \${p.n} Support Site</div><div class="gen-mt">\${es} · \${s.contactMethod} · \${s.days}d · $\${s.totalCost}</div></div><div class="gen-acts"><button class="cpbtn" onclick="cp('\${url}')"><span class="ms material-symbols-outlined">content_copy</span>Copy</button><a class="vwbtn" href="/view/\${s.slug}" target="_blank"><span class="ms material-symbols-outlined">open_in_new</span>View</a></div></div>\`;
    }).join('');
  }catch(e){}
}

// ── TOOL 2: RECEIPT GEN ──────────────────────────────────
async function genRG(){
  const plt=g('rg-plt').value,tt=g('rg-tt').value,ast=g('rg-ast').value.trim(),amt=g('rg-amt').value,prc=g('rg-prc').value,fee=g('rg-fee').value,dt=g('rg-dt').value,txid=g('rg-txid').value.trim(),wa=g('rg-wa').value.trim(),days=g('rg-ds').value;
  if(!plt){toast('Select a platform','error');return;}
  if(!ast){toast('Enter asset name','error');return;}
  if(!amt||!prc){toast('Enter amount and price','error');return;}
  if(!dt){toast('Select trade date','error');return;}
  if(!txid){toast('Enter transaction ID','error');return;}
  const tv=(parseFloat(amt)*parseFloat(prc)).toFixed(2);
  setLoad('rg-btn',true);
  try{ const r=await api('POST','/api/tools/receipt/generate',{platform:plt,tradeType:tt,asset:ast,amount:amt,price:prc,totalValue:tv,date:dt,txId:txid,walletAddress:wa,fee:fee||'0',days}); CU.balance=r.newBalance; updUI(r.newBalance); toast('Receipt generated! Cost: $'+r.cost,'success'); loadRGList(); }
  catch(ex){ toast(ex.message,'error'); }
  setLoad('rg-btn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">receipt_long</span>Generate Receipt');
}
async function loadRGList(){
  try{
    const d=await api('GET','/api/tools/receipt/list');
    const c=g('rg-list');
    if(!d.receipts.length){c.innerHTML='<div style="text-align:center;color:var(--outline);padding:18px;background:var(--surface);border-radius:10px">No receipts yet</div>';return;}
    const host=location.origin;
    c.innerHTML=d.receipts.map(r=>{
      const p=PLATS.find(pl=>pl.k===r.platform)||{e:'🌐',n:r.platform};
      const exp=new Date()>new Date(r.expiresAt);
      const es=exp?'<span class="exp-no">Expired</span>':'<span class="exp-ok">Active until '+new Date(r.expiresAt).toLocaleDateString()+'</span>';
      const url=host+'/view/'+r.slug;
      return \`<div class="gen-item"><div><div class="gen-nm">\${p.e} \${p.n} \${r.tradeType} — \${r.asset}</div><div class="gen-mt">\${es} · \${r.days}d · $\${r.totalCost}</div></div><div class="gen-acts"><button class="cpbtn" onclick="cp('\${url}')"><span class="ms material-symbols-outlined">content_copy</span>Copy</button><a class="vwbtn" href="/view/\${r.slug}" target="_blank"><span class="ms material-symbols-outlined">open_in_new</span>View</a></div></div>\`;
    }).join('');
  }catch(e){}
}

// ── TOOL 3: CRYPTO RECEIPT ───────────────────────────────
function buildCRBrands(type){
  g('cr-bgrid').innerHTML=CR_BRANDS[type].map(b=>\`<div class="bopt" data-k="\${b.k}" onclick="selBrand(this,'\${b.k}')"><img src="\${b.logo}" onerror="this.style.display='none'" alt=""><div class="bn">\${b.k}</div></div>\`).join('');
}
function selBrand(el,k){ document.querySelectorAll('.bopt').forEach(e=>e.classList.remove('on')); el.classList.add('on'); g('cr-brand').value=k; }
function setCRType(t){
  crType=t;
  g('tab-crypto').classList.toggle('on',t==='crypto');
  g('tab-bank').classList.toggle('on',t==='bank');
  g('cr-crypto-f').style.display=t==='crypto'?'block':'none';
  const al=g('cr-addr-l'),tl=g('cr-txid-l');
  if(t==='bank'){al.textContent='Email / Account / $tag';tl.textContent='Receipt / Conf. No.';}
  else{al.textContent='Wallet Address';tl.textContent='TXID / Transaction Hash';}
  buildCRBrands(t); g('cr-brand').value='';
}
function selStatus(s){
  document.querySelectorAll('.sopt').forEach(el=>el.classList.remove('on'));
  document.querySelector('.sopt.'+s).classList.add('on'); g('cr-status').value=s;
}
async function genCR(){
  const brand=g('cr-brand').value,amt=g('cr-amt').value,addr=g('cr-addr').value.trim(),txid=g('cr-txid').value.trim(),status=g('cr-status').value,dt=g('cr-dt').value,coin=g('cr-coin').value,net=g('cr-net').value,days=g('cr-ds').value;
  if(!brand){toast('Select a brand','error');return;}
  if(!amt){toast('Enter amount','error');return;}
  if(!addr){toast('Enter address or account','error');return;}
  setLoad('cr-btn',true);
  try{ const r=await api('POST','/api/tools/crypto-receipt/generate',{brand,receiptType:crType,coin,network:net,amount:amt,address:addr,txid,status,dateTime:dt,days}); CU.balance=r.newBalance; updUI(r.newBalance); toast('Crypto receipt generated! Cost: $'+r.cost,'success'); loadCRList(); }
  catch(ex){ toast(ex.message,'error'); }
  setLoad('cr-btn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">receipt</span>Generate Crypto Receipt');
}
async function loadCRList(){
  try{
    const d=await api('GET','/api/tools/crypto-receipt/list');
    const c=g('cr-list');
    if(!d.receipts.length){c.innerHTML='<div style="text-align:center;color:var(--outline);padding:18px;background:var(--surface);border-radius:10px">No crypto receipts yet</div>';return;}
    const host=location.origin;
    c.innerHTML=d.receipts.map(r=>{
      const exp=new Date()>new Date(r.expiresAt);
      const es=exp?'<span class="exp-no">Expired</span>':'<span class="exp-ok">Active until '+new Date(r.expiresAt).toLocaleDateString()+'</span>';
      const url=host+'/view/'+r.slug;
      return \`<div class="gen-item"><div><div class="gen-nm">\${r.brand} \${r.coin||''} Receipt — \${r.status}</div><div class="gen-mt">\${es} · \${r.days}d · $\${r.totalCost}</div></div><div class="gen-acts"><button class="cpbtn" onclick="cp('\${url}')"><span class="ms material-symbols-outlined">content_copy</span>Copy</button><a class="vwbtn" href="/view/\${r.slug}" target="_blank"><span class="ms material-symbols-outlined">open_in_new</span>View</a></div></div>\`;
    }).join('');
  }catch(e){}
}

// ── DEPOSIT ──────────────────────────────────────────────
function selDep(a){ g('dep-amt').value=a; document.querySelectorAll('.dchip').forEach(c=>c.classList.toggle('on',c.textContent==='$'+a)); }
async function doDeposit(){
  const amount=parseFloat(g('dep-amt').value);
  if(!amount||amount<5){toast('Minimum deposit is $5','error');return;}
  setLoad('dep-btn',true);
  try{
    const handler=PaystackPop.setup({key:PAYSTACK_KEY,email:CU.email,amount:Math.round(amount*100),currency:'NGN',ref:'TV'+Date.now(),metadata:{userId:CU.id,depositAmountUSD:amount},
      onClose:()=>{toast('Payment window closed','error');setLoad('dep-btn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">payments</span>Pay with Paystack');},
      callback:async function(resp){
        try{ const r=await api('POST','/api/payment/verify',{reference:resp.reference}); CU.balance=r.balance; updUI(r.balance); toast('$'+amount+' added to wallet! 🎉','success'); await loadDash(); showPanel('home'); }
        catch(ex){ toast('Verification failed: '+ex.message,'error'); }
        setLoad('dep-btn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">payments</span>Pay with Paystack');
      }
    });
    handler.openIframe();
  } catch(ex){ toast(ex.message,'error'); setLoad('dep-btn',false,'<span class="material-symbols-outlined ms" style="font-size:15px">payments</span>Pay with Paystack'); }
}
async function verifyPay(ref){
  try{ const r=await api('POST','/api/payment/verify',{reference:ref}); CU.balance=r.balance; updUI(r.balance); toast('Payment verified! $'+r.amount+' added','success'); await loadDash(); showPanel('home'); }catch(e){}
}

// ── HELPERS ──────────────────────────────────────────────
function g(id){return document.getElementById(id);}
function toast(msg,type='success'){
  const el=g('toast'),ic=el.querySelector('.ms');
  el.className='show '+type; ic.textContent=type==='success'?'check_circle':'error';
  g('tmsg').textContent=msg; clearTimeout(window._tt);
  window._tt=setTimeout(()=>el.classList.remove('show'),3500);
}
function setLoad(id,loading,restoreHTML){
  const btn=g(id); if(!btn) return;
  const inn=btn.querySelector('.inn'); if(!inn){btn.disabled=loading;return;}
  if(loading){
    if(!_btnOrig[id]) _btnOrig[id]=inn.innerHTML;
    btn.disabled=true;
    inn.innerHTML='<span style="display:flex;align-items:center;gap:3px"><span class="bar" style="height:11px;margin:0 2px"></span><span class="bar" style="height:17px;margin:0 2px;animation-delay:.25s"></span><span class="bar" style="height:11px;margin:0 2px;animation-delay:.5s"></span></span>';
  } else {
    btn.disabled=false;
    inn.innerHTML=restoreHTML||_btnOrig[id]||inn.innerHTML;
  }
}
function cp(t){navigator.clipboard.writeText(t).then(()=>toast('Link copied!','success'));}

document.addEventListener('keydown',e=>{
  if(e.key==='Enter'){
    if(document.getElementById('dash-pg').classList.contains('active')) return;
    if(document.getElementById('lf').style.display!=='none') doLogin();
    else doReg();
  }
});

window.addEventListener('DOMContentLoaded',init);
<\/script>
</body>
</html>`;

// ── VIEW HTML (support sites, receipts, crypto receipts) ──────────────────
const VIEW_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Loading…</title>
<link href="https://fonts.googleapis.com/css2?family=Geist:wght@300;400;500;600;700;800&family=Inter:wght@300;400;500;600&family=IBM+Plex+Mono:wght@400;500;600&display=swap" rel="stylesheet"/>
<link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&display=swap" rel="stylesheet"/>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{--primary:#000;--pt:#fff;--accent:#4d8eff;--bg:#f8f9fa;--sf:#fff;--tx:#0d1117;--txm:#6e7681;--bd:#e1e4e8;--r:12px;--font:'Geist',sans-serif}
body{font-family:var(--font);background:var(--bg);color:var(--tx);min-height:100vh;line-height:1.6}
#vldr{position:fixed;inset:0;background:var(--bg);display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;z-index:999;transition:opacity .4s}
#vldr.gone{opacity:0;pointer-events:none}
.loader{display:flex;align-items:center}.bar{display:inline-block;width:3px;height:20px;background:rgba(0,0,0,.4);border-radius:10px;animation:su 1s linear infinite}
.bar:nth-child(2){height:35px;margin:0 5px;animation-delay:.25s}.bar:nth-child(3){animation-delay:.5s}
@keyframes su{20%{background:#000;transform:scaleY(1.5)}40%{transform:scaleY(1)}}
.err-pg{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:40px;gap:14px;display:none}
.err-ico{font-size:60px}.err-ttl{font-size:1.4rem;font-weight:700}.err-sub{color:#6e7681;font-size:14px;max-width:340px}

/* ── SUPPORT SITE ── */
#sv{display:none}
.s-nav{height:62px;display:flex;align-items:center;justify-content:space-between;padding:0 28px;position:sticky;top:0;z-index:100;background:var(--nav-bg,#fff);border-bottom:1px solid var(--nav-bd,rgba(0,0,0,.08));backdrop-filter:blur(12px)}
.s-brand{display:flex;align-items:center;gap:9px}
.s-logo{font-size:18px;width:30px;height:30px;border-radius:7px;display:flex;align-items:center;justify-content:center}
.s-bname{font-weight:800;font-size:.95rem;letter-spacing:-.02em}
.s-links{display:flex;gap:6px}
.s-link{padding:6px 14px;border-radius:7px;font-size:13px;font-weight:500;text-decoration:none;color:var(--nav-tx,#0d1117);cursor:pointer;transition:background .2s}
.s-link:hover{background:rgba(0,0,0,.06)}
.s-cta{padding:7px 18px;border-radius:7px;font-size:13px;font-weight:700;background:var(--primary);color:var(--pt);border:none;cursor:pointer;font-family:var(--font);transition:opacity .2s}
.s-cta:hover{opacity:.85}
.exp-banner{background:rgba(255,180,0,.12);border-bottom:1px solid rgba(255,180,0,.3);padding:7px 18px;text-align:center;font-size:12px;font-weight:500;color:#b45309;display:none;align-items:center;justify-content:center;gap:5px}
.s-hero{padding:70px 28px;text-align:center;background:var(--hero-bg,linear-gradient(135deg,#f0f7ff,#fff));border-bottom:1px solid var(--bd)}
.s-badge{display:inline-flex;align-items:center;gap:5px;padding:3px 11px;border-radius:20px;font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;margin-bottom:18px;background:var(--badge-bg,rgba(0,82,255,.1));color:var(--badge-tx,#0052ff)}
.s-bdot{width:5px;height:5px;border-radius:50%;background:currentColor;animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}
.s-h1{font-size:2.4rem;font-weight:800;letter-spacing:-.04em;margin-bottom:14px;line-height:1.1}
.s-sub{font-size:.95rem;color:var(--txm);max-width:500px;margin:0 auto 28px}
.s-acts{display:flex;justify-content:center;gap:10px;flex-wrap:wrap}
.s-btnp{padding:11px 26px;border-radius:9px;font-size:14px;font-weight:700;background:var(--primary);color:var(--pt);border:none;cursor:pointer;font-family:var(--font);display:inline-flex;align-items:center;gap:5px;transition:opacity .2s}
.s-btnp:hover{opacity:.85}
.s-btns{padding:11px 26px;border-radius:9px;font-size:14px;font-weight:600;background:transparent;color:var(--tx);border:1.5px solid var(--bd);cursor:pointer;font-family:var(--font);display:inline-flex;align-items:center;gap:5px;transition:background .2s}
.s-btns:hover{background:rgba(0,0,0,.04)}
.s-sec{padding:52px 28px;max-width:1060px;margin:0 auto}
.s-sec-badge{display:inline-flex;align-items:center;gap:5px;background:var(--badge-bg,rgba(0,82,255,.08));color:var(--badge-tx,#0052ff);padding:3px 9px;border-radius:20px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;margin-bottom:10px}
.s-sec-h{font-size:1.5rem;font-weight:800;letter-spacing:-.03em;margin-bottom:7px}
.s-sec-d{color:var(--txm);font-size:14px;margin-bottom:28px}
.feat-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}
.feat-card{padding:20px;border:1px solid var(--bd);border-radius:var(--r);background:var(--sf)}
.feat-ic{width:36px;height:36px;border-radius:9px;background:var(--badge-bg,rgba(0,82,255,.08));display:flex;align-items:center;justify-content:center;margin-bottom:10px}
.feat-nm{font-weight:700;font-size:14px;margin-bottom:3px}.feat-d{font-size:13px;color:var(--txm);line-height:1.6}
.faq-list{display:flex;flex-direction:column;gap:7px;max-width:660px}
.faq-item{border:1px solid var(--bd);border-radius:var(--r);overflow:hidden;transition:border-color .2s}
.faq-item:hover{border-color:var(--primary)}
.faq-q{padding:14px 18px;display:flex;align-items:center;justify-content:space-between;cursor:pointer;font-weight:600;font-size:14px;gap:10px;background:var(--sf)}
.faq-ch{font-size:17px;color:var(--txm);transition:transform .2s;flex-shrink:0}
.faq-a{padding:0 18px;max-height:0;overflow:hidden;transition:max-height .3s,padding .3s;font-size:13px;color:var(--txm);line-height:1.7}
.faq-item.open .faq-a{max-height:200px;padding:0 18px 14px}.faq-item.open .faq-ch{transform:rotate(180deg)}
.float-ct{position:fixed;bottom:24px;right:24px;z-index:1000}
.float-btn{display:flex;align-items:center;gap:7px;padding:13px 20px;border-radius:50px;font-size:14px;font-weight:700;background:var(--primary);color:var(--pt);box-shadow:0 8px 24px rgba(0,0,0,.25);cursor:pointer;border:none;font-family:var(--font);text-decoration:none;transition:transform .2s,box-shadow .2s;animation:flin .5s .3s both}
.float-btn:hover{transform:translateY(-2px);box-shadow:0 12px 32px rgba(0,0,0,.3)}
@keyframes flin{from{transform:translateY(20px);opacity:0}to{transform:translateY(0);opacity:1}}

/* ── TRADING RECEIPT ── */
#rv{display:none}
.r-pg{min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:36px 16px;background:var(--r-bg,#f5f5f5)}
.r-hdr{width:100%;max-width:460px;display:flex;align-items:center;justify-content:space-between;margin-bottom:20px}
.r-brand{display:flex;align-items:center;gap:7px;font-weight:800;font-size:.95rem}
.r-sec{display:flex;align-items:center;gap:4px;font-size:11px;color:#6e7681}
.r-card{width:100%;max-width:460px;background:var(--r-sf,#fff);border-radius:15px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,.12)}
.r-ch{padding:20px;border-bottom:1px solid var(--r-bd,#f0f0f0);display:flex;align-items:center;gap:12px}
.r-plt-ic{width:44px;height:44px;border-radius:11px;display:flex;align-items:center;justify-content:center;font-size:22px;background:var(--primary,#000);flex-shrink:0}
.r-plt-nm{font-weight:800;font-size:1rem;letter-spacing:-.02em}
.r-type-bdg{padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;margin-top:2px;display:inline-block}
.r-cb{padding:20px}
.r-amt-row{text-align:center;padding:18px 0;border-bottom:1px solid var(--r-bd,#f0f0f0);margin-bottom:18px}
.r-amt-lbl{font-size:10px;text-transform:uppercase;letter-spacing:.08em;color:var(--txm,#6e7681);margin-bottom:5px}
.r-amt-val{font-size:2.2rem;font-weight:800;letter-spacing:-.04em}
.r-amt-ast{font-size:13px;color:var(--txm,#6e7681);margin-top:3px}
.r-status{display:flex;align-items:center;gap:5px;padding:10px 14px;border-radius:7px;background:rgba(0,200,5,.08);margin:14px 0}
.r-sdot{width:7px;height:7px;border-radius:50%;background:#00C805;animation:pulse 2s infinite;flex-shrink:0}
.r-stxt{font-size:13px;font-weight:600;color:#00C805}
.r-row{display:flex;align-items:flex-start;justify-content:space-between;padding:9px 0;border-bottom:1px solid var(--r-bd,#f0f0f0);font-size:13px;gap:14px}
.r-row:last-child{border-bottom:none}
.r-rl{color:var(--txm,#6e7681);flex-shrink:0}.r-rv{font-weight:600;text-align:right;word-break:break-all;color:var(--tx,#0d1117)}
.r-rv.mono{font-family:'IBM Plex Mono',monospace;font-size:11px}
.r-ft{padding:14px 20px;background:var(--r-ft,#fafafa);border-top:1px solid var(--r-bd,#f0f0f0);display:flex;align-items:center;justify-content:space-between;font-size:11px;color:var(--txm,#6e7681)}
.r-actions{width:100%;max-width:460px;display:flex;gap:9px;margin-top:14px}
.r-act{flex:1;padding:11px;border-radius:9px;font-size:13px;font-weight:600;cursor:pointer;border:none;font-family:var(--font);display:flex;align-items:center;justify-content:center;gap:5px;transition:opacity .2s}
.r-act.pri{background:var(--primary,#000);color:var(--pt,#fff)}.r-act.sec{background:transparent;border:1.5px solid #e1e4e8;color:#0d1117}
.r-act:hover{opacity:.85}
.r-note{margin-top:13px;font-size:11px;color:#9e9e9e;text-align:center}

/* ── CRYPTO RECEIPT (from crypto-receipt repo) ── */
#crv{display:none}
.cr-pg{min-height:100vh;display:flex;flex-direction:column;align-items:center;padding:36px 16px;background:#07090d}
.cr-card{border-radius:22px;box-shadow:0 32px 80px rgba(0,0,0,.8),0 0 0 1px rgba(255,255,255,.04);max-width:440px;width:100%;position:relative;overflow:hidden}
.cr-ribbon{position:absolute;top:14px;right:-30px;padding:5px 42px;font-size:9px;font-weight:800;letter-spacing:.12em;transform:rotate(45deg);pointer-events:none}
.cr-hdr{display:flex;justify-content:space-between;align-items:center;padding:24px 24px 18px}
.cr-logo-w{width:34px;height:34px;border-radius:10px;display:flex;align-items:center;justify-content:center;overflow:hidden}
.cr-logo-w img{width:26px;height:26px;object-fit:contain}
.cr-bname{font-weight:700;font-size:15px;color:#fff}
.cr-bsub{font-size:10px;color:#6e7681}
.cr-date{font-size:10px;color:#6e7681;font-family:'IBM Plex Mono',monospace}
.cr-divider{border:none;border-top:1px solid #1e2330;margin:0}
.cr-status-wrap{text-align:center;padding:28px 24px}
.cr-status-ic{width:72px;height:72px;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px}
.cr-status-ic.pending{background:rgba(252,213,53,.12);border:1px solid rgba(252,213,53,.3);animation:pulse-soft 2s ease-in-out infinite}
.cr-status-ic.completed{background:rgba(34,197,94,.12);border:1px solid rgba(34,197,94,.3)}
.cr-status-ic.canceled{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.3)}
@keyframes pulse-soft{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.65;transform:scale(1.06)}}
.cr-badge{display:inline-flex;align-items:center;gap:5px;padding:4px 12px;border-radius:999px;font-size:11px;font-weight:600;letter-spacing:.04em}
.cr-badge-dot{width:5px;height:5px;border-radius:50%;display:inline-block}
.cr-status-desc{font-size:12px;color:#6e7681;margin-top:6px}
.cr-amt-box{margin:0 24px 18px;border-radius:16px;padding:16px}
.cr-amt-lbl{font-size:10px;color:#6e7681;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px}
.cr-amt-val{font-size:28px;font-weight:700;color:#fff}
.cr-amt-cur{font-size:13px;color:#6e7681;font-family:'IBM Plex Mono',monospace;margin-top:2px}
.cr-details{margin:0 24px 18px;display:flex;flex-direction:column;gap:14px}
.cr-addr-lbl{font-size:10px;color:#6e7681;text-transform:uppercase;letter-spacing:.08em;margin-bottom:5px}
.cr-addr-val{background:#0f1118;border:1px solid #1a1f2e;border-radius:10px;padding:12px;font-family:'IBM Plex Mono',monospace;font-size:11px;color:#d4d8e2;word-break:break-all;line-height:1.6}
.cr-row{display:flex;justify-content:space-between;font-size:13px}
.cr-rl{color:#6e7681}.cr-rv{color:#d4d8e2;font-weight:500}
.cr-txid-lbl{font-size:10px;color:#6e7681;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px}
.cr-txid-val{font-family:'IBM Plex Mono',monospace;font-size:10px;color:#6e7681;word-break:break-all;line-height:1.6}
.cr-footer{padding:14px 24px;border-top:1px solid #1e2330;background:rgba(0,0,0,.25);display:flex;justify-content:space-between}
.cr-ft-txt{font-size:10px;color:#6e7681;text-align:center;max-width:280px}
.cr-actions{max-width:440px;width:100%;display:flex;gap:9px;margin-top:14px}
.cr-act{flex:1;padding:11px;border-radius:10px;font-size:13px;font-weight:700;cursor:pointer;border:none;font-family:var(--font);display:flex;align-items:center;justify-content:center;gap:5px;transition:opacity .2s}
.cr-act:hover{opacity:.85}
.cr-note{margin-top:12px;font-size:11px;color:#6e7681;text-align:center}

@media(max-width:600px){.s-hero{padding:44px 16px}.s-h1{font-size:1.7rem}.feat-grid{grid-template-columns:1fr}.s-nav{padding:0 14px}}
</style>
</head>
<body>
<div id="vldr"><div style="font-family:'Geist',sans-serif;font-size:1.1rem;font-weight:700;letter-spacing:-.02em">Loading…</div><div class="loader"><div class="bar"></div><div class="bar"></div><div class="bar"></div></div></div>
<div class="err-pg" id="ev"><div class="err-ico" id="eico">🔍</div><div class="err-ttl" id="ettl">Not Found</div><div class="err-sub" id="esub">This link does not exist or has been removed.</div><a href="/" style="margin-top:18px;padding:9px 22px;background:#0d1117;color:#fff;border-radius:8px;text-decoration:none;font-weight:600;font-size:13px">Back to Toolyvans</a></div>

<!-- SUPPORT SITE VIEW -->
<div id="sv">
  <div class="exp-banner" id="expb"><span class="material-symbols-outlined" style="font-size:14px">schedule</span><span id="exptxt">Expires soon</span></div>
  <nav class="s-nav">
    <div class="s-brand"><div class="s-logo" id="snav-ico"></div><span id="snav-nm" style="font-weight:800;font-size:.95rem;letter-spacing:-.02em">Platform</span><span style="font-size:9px;padding:1px 5px;border-radius:3px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;margin-left:3px;background:rgba(0,0,0,.07);color:#555">Support</span></div>
    <div class="s-links"><span class="s-link">Help Center</span><span class="s-link">FAQs</span><span class="s-link">Status</span></div>
    <button class="s-cta" id="snav-cta" onclick="trigContact()">Contact Support</button>
  </nav>
  <div class="s-hero" id="s-hero">
    <div class="s-badge"><span class="s-bdot"></span><span id="s-badge-tx">Support Online</span></div>
    <h1 class="s-h1" id="s-h1">How can we help you?</h1>
    <p class="s-sub" id="s-sub">Our support team is available 24/7 to assist you.</p>
    <div class="s-acts">
      <button class="s-btnp" id="s-cta-btn" onclick="trigContact()"><span class="material-symbols-outlined" style="font-size:15px" id="s-cta-ico">chat</span><span id="s-cta-tx">Contact Support</span></button>
      <button class="s-btns" onclick="document.getElementById('faq-sec').scrollIntoView({behavior:'smooth'})"><span class="material-symbols-outlined" style="font-size:15px">help_outline</span>Browse FAQs</button>
    </div>
  </div>
  <div class="s-sec">
    <div class="s-sec-badge"><span class="material-symbols-outlined" style="font-size:13px">verified</span>Verified Support</div>
    <h2 class="s-sec-h">Official Support Channels</h2>
    <p class="s-sec-d">Get help from our verified team across multiple channels.</p>
    <div class="feat-grid">
      <div class="feat-card"><div class="feat-ic" id="fic1"><span class="material-symbols-outlined" style="font-size:18px">speed</span></div><div class="feat-nm">Fast Response</div><div class="feat-d">Average response time under 2 hours for all inquiries.</div></div>
      <div class="feat-card"><div class="feat-ic" id="fic2"><span class="material-symbols-outlined" style="font-size:18px">lock</span></div><div class="feat-nm">Secure & Verified</div><div class="feat-d">All agents are verified and follow strict security protocols.</div></div>
      <div class="feat-card"><div class="feat-ic" id="fic3"><span class="material-symbols-outlined" style="font-size:18px">schedule</span></div><div class="feat-nm">24/7 Available</div><div class="feat-d">Support available around the clock, every day.</div></div>
    </div>
  </div>
  <div class="s-sec" id="faq-sec" style="background:var(--sf,#fff);border-top:1px solid var(--bd,#e1e4e8);border-bottom:1px solid var(--bd,#e1e4e8)">
    <div class="s-sec-badge"><span class="material-symbols-outlined" style="font-size:13px">quiz</span>FAQs</div>
    <h2 class="s-sec-h">Common Questions</h2>
    <p class="s-sec-d">Quick answers to frequently asked questions.</p>
    <div class="faq-list" id="faq-list"></div>
  </div>
  <div class="s-sec" style="text-align:center">
    <h2 class="s-sec-h" style="max-width:420px;margin:0 auto 10px">Still need help?</h2>
    <p class="s-sec-d" style="margin:0 auto 24px">Our support team is standing by.</p>
    <button class="s-btnp" onclick="trigContact()" style="margin:0 auto;display:inline-flex"><span class="material-symbols-outlined" style="font-size:15px" id="fct-ico">chat</span><span id="fct-tx">Contact Support Now</span></button>
  </div>
  <footer style="background:#f8f9fa;border-top:1px solid #e1e4e8;padding:18px 28px;text-align:center;font-size:11px;color:#6e7681"><span id="sfoo-nm">Platform</span> Support Center · Powered by Toolyvans</footer>
  <div class="float-ct"><a class="float-btn" id="float-btn" onclick="trigContact()"><span class="material-symbols-outlined" id="float-ico" style="font-size:17px">chat</span><span id="float-tx">Get Support</span></a></div>
</div>

<!-- TRADING RECEIPT VIEW -->
<div id="rv">
  <div class="r-pg" id="r-pg">
    <div class="r-hdr"><div class="r-brand"><span id="r-hdr-ico" style="font-size:18px"></span><span id="r-hdr-nm">Platform</span></div><div class="r-sec"><span class="material-symbols-outlined" style="font-size:13px;color:#00C805">verified_user</span>Secured</div></div>
    <div class="r-card">
      <div class="r-ch"><div class="r-plt-ic" id="r-plt-ic"></div><div><div class="r-plt-nm" id="r-plt-nm">Platform</div><span class="r-type-bdg" id="r-type-bdg">BUY</span></div></div>
      <div class="r-cb">
        <div class="r-amt-row"><div class="r-amt-lbl">Total Value</div><div class="r-amt-val" id="r-total">$0.00</div><div class="r-amt-ast" id="r-ast-info">0.00 BTC @ $0.00</div></div>
        <div class="r-status"><div class="r-sdot"></div><div class="r-stxt" id="r-stxt">Transaction Successful</div></div>
        <div class="r-row"><span class="r-rl">Transaction ID</span><span class="r-rv mono" id="r-txid">—</span></div>
        <div class="r-row"><span class="r-rl">Date & Time</span><span class="r-rv" id="r-date">—</span></div>
        <div class="r-row"><span class="r-rl">Asset</span><span class="r-rv" id="r-asset">—</span></div>
        <div class="r-row"><span class="r-rl">Amount</span><span class="r-rv" id="r-amount">—</span></div>
        <div class="r-row"><span class="r-rl">Price per Unit</span><span class="r-rv" id="r-price">—</span></div>
        <div class="r-row"><span class="r-rl">Fee</span><span class="r-rv" id="r-fee">—</span></div>
        <div class="r-row" id="r-wa-row" style="display:none"><span class="r-rl">Wallet Address</span><span class="r-rv mono" id="r-wa">—</span></div>
        <div class="r-row"><span class="r-rl">Platform</span><span class="r-rv" id="r-plt-row">—</span></div>
        <div class="r-row"><span class="r-rl">Status</span><span class="r-rv" style="color:#00C805;font-weight:700">✓ Confirmed</span></div>
      </div>
      <div class="r-ft"><span id="r-ft-plt">Platform Receipt</span><span id="r-ft-date">—</span></div>
    </div>
    <div class="r-actions">
      <button class="r-act pri" id="r-dl-btn" onclick="window.print()"><span class="material-symbols-outlined" style="font-size:15px">download</span>Download</button>
      <button class="r-act sec" onclick="navigator.clipboard.writeText(location.href).then(()=>alert('Link copied!'))"><span class="material-symbols-outlined" style="font-size:15px">share</span>Share</button>
    </div>
    <div class="r-note">Generated by Toolyvans · Valid until <span id="r-exp">—</span></div>
  </div>
</div>

<!-- CRYPTO RECEIPT VIEW (styled like crypto-receipt repo) -->
<div id="crv">
  <div class="cr-pg" id="cr-pg">
    <div class="cr-card" id="cr-card">
      <div class="cr-ribbon" id="cr-ribbon">VERIFIED</div>
      <div class="cr-hdr">
        <div style="display:flex;align-items:center;gap:10px">
          <div class="cr-logo-w" id="cr-logo-w"><img id="cr-logo" src="" alt="" onerror="this.style.display='none'"/></div>
          <div><div class="cr-bname" id="cr-bname">Platform</div><div class="cr-bsub" id="cr-bsub">Exchange</div></div>
        </div>
        <span class="cr-date" id="cr-date">—</span>
      </div>
      <hr class="cr-divider"/>
      <div class="cr-status-wrap">
        <div class="cr-status-ic" id="cr-status-ic">
          <svg id="cr-status-svg" width="40" height="40" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
        </div>
        <div class="cr-badge" id="cr-badge"><span class="cr-badge-dot" id="cr-bdot"></span><span id="cr-btext">Completed</span></div>
        <p class="cr-status-desc" id="cr-sdesc">Transaction successful — funds on the way</p>
      </div>
      <div class="cr-amt-box" id="cr-amt-box">
        <div class="cr-amt-lbl">Amount</div>
        <div class="cr-amt-val" id="cr-amt-val">0.00</div>
        <div class="cr-amt-cur" id="cr-amt-cur">USDT</div>
      </div>
      <hr class="cr-divider"/>
      <div class="cr-details">
        <div><div class="cr-addr-lbl" id="cr-addr-lbl">Address</div><div class="cr-addr-val" id="cr-addr-val">—</div></div>
        <div class="cr-row"><span class="cr-rl">Method</span><span class="cr-rv" id="cr-method">—</span></div>
        <div class="cr-row"><span class="cr-rl">Fee</span><span class="cr-rv" id="cr-fee-val">—</span></div>
      </div>
      <hr class="cr-divider"/>
      <div style="padding:16px 24px">
        <div class="cr-txid-lbl" id="cr-tx-lbl">Transaction Hash</div>
        <div class="cr-txid-val" id="cr-tx-val">—</div>
      </div>
      <div class="cr-footer"><p class="cr-ft-txt">This is a private transaction receipt. Do not share with unauthorized parties.</p></div>
    </div>
    <div class="cr-actions">
      <button class="cr-act" id="cr-dl-btn" onclick="window.print()"><span class="material-symbols-outlined" style="font-size:15px">download</span>Download</button>
      <button class="cr-act" style="background:rgba(255,255,255,.05);color:#d4d8e2;border:1px solid #1e2330" onclick="navigator.clipboard.writeText(location.href).then(()=>alert('Link copied!'))"><span class="material-symbols-outlined" style="font-size:15px">share</span>Share</button>
    </div>
    <div class="cr-note">Generated by Toolyvans · Valid until <span id="cr-exp">—</span></div>
  </div>
</div>

<script>
const PLAT_DATA={
  binance:{n:'Binance',e:'🟡',c:'#F3BA2F',bg:'#181A20',dark:true,faq:[{q:'How do I reset my password?',a:'Visit the Binance login page, click Forgot Password, enter your email and follow the reset link.'},{q:'Why is my withdrawal delayed?',a:'Withdrawals may be delayed due to security reviews or network congestion. Typically resolved within 24 hours.'},{q:'How do I complete KYC?',a:'Go to Account > Identification and upload your ID and selfie. Usually completes within 30 minutes.'},{q:'What are the trading fees?',a:'Spot trading fees start at 0.1%. Use BNB for a 25% discount.'},{q:'How do I enable 2FA?',a:'Go to Security settings and enable Google Authenticator or SMS 2FA.'}]},
  bybit:{n:'Bybit',e:'🟠',c:'#F7A600',bg:'#1C1C1E',dark:true,faq:[{q:'How do I deposit to Bybit?',a:'Navigate to Assets > Deposit, select your coin and copy the deposit address.'},{q:'What leverage is available?',a:'Bybit offers up to 100x leverage on derivatives. Set leverage in the trading interface.'},{q:'How do I withdraw?',a:'Go to Assets > Withdrawal, select coin and network, enter wallet address and confirm.'},{q:'What is the funding rate?',a:'Funding is exchanged between long and short positions every 8 hours.'},{q:'How can I contact support?',a:'Use live chat on this page or submit a ticket through the support center.'}]},
  coinbase:{n:'Coinbase',e:'🔵',c:'#0052FF',bg:'#FFFFFF',dark:false,faq:[{q:'How do I buy crypto?',a:'Click Buy/Sell, select your crypto, choose payment method, enter amount and confirm.'},{q:'How long do deposits take?',a:'Bank transfers take 3-5 business days. Debit card purchases are instant.'},{q:'What is Coinbase One?',a:'Coinbase One is a premium subscription offering zero trading fees and priority support.'},{q:'How do I report unauthorized activity?',a:'Immediately lock your account, change your password, and contact support.'},{q:'Are my funds insured?',a:'USD balances are FDIC insured up to $250,000. Crypto is stored in cold storage.'}]},
  metamask:{n:'MetaMask',e:'🦊',c:'#E8821A',bg:'#FFFFFF',dark:false,faq:[{q:'I forgot my password. What do I do?',a:'Restore your wallet using your 12-word Secret Recovery Phrase. Never share this phrase.'},{q:'Why is my transaction pending?',a:'Low gas fees can cause delays. You can speed up or cancel pending transactions in MetaMask.'},{q:'How do I add a custom network?',a:'Go to Settings > Networks > Add Network and enter the RPC URL and Chain ID.'},{q:'What is a gas fee?',a:'Gas fees are payments to validators for processing transactions. They vary with network congestion.'},{q:'How do I import a wallet?',a:'Click account icon > Import Account and paste your private key or use your recovery phrase.'}]},
  trustwallet:{n:'Trust Wallet',e:'🔷',c:'#3375BB',bg:'#FFFFFF',dark:false,faq:[{q:'How do I backup my wallet?',a:'Go to Settings > Wallets, select your wallet, tap Backup and write down your 12-word phrase.'},{q:'Can I use Trust Wallet on multiple devices?',a:'Yes, import your wallet on the new device using your recovery phrase.'},{q:'Why is my balance not showing?',a:'Try refreshing the app. Check you are on the correct blockchain network.'},{q:'How do I buy crypto?',a:'Tap Buy on the home screen, select your crypto and payment method.'},{q:'Is Trust Wallet safe?',a:'Trust Wallet is non-custodial — only you control your private keys and funds.'}]},
  robinhood:{n:'Robinhood',e:'🟢',c:'#00C805',bg:'#FFFFFF',dark:false,faq:[{q:'How do I transfer funds?',a:'Go to Account > Transfers > Transfer to Robinhood. Bank transfers take 3-5 business days.'},{q:'What crypto can I trade?',a:'Robinhood supports Bitcoin, Ethereum, Dogecoin, Shiba Inu and several other major cryptocurrencies.'},{q:'How do I sell stocks or crypto?',a:'Tap on the asset, select Sell, enter the amount, review and confirm your order.'},{q:'What is Robinhood Gold?',a:'Robinhood Gold offers margin investing, larger instant deposits, and professional market data.'},{q:'How are dividends handled?',a:'Cash dividends are automatically deposited to your account on the payment date.'}]},
  phantom:{n:'Phantom',e:'👻',c:'#9945FF',bg:'#FFFFFF',dark:false,faq:[{q:'How do I create a Phantom wallet?',a:'Download the Phantom extension or app, click Create New Wallet and store your recovery phrase safely.'},{q:'How do I buy SOL?',a:'Tap Buy in your wallet and use MoonPay or another provider to purchase SOL.'},{q:'Why is my NFT not showing?',a:'Try refreshing or switching networks. Some NFTs may need to be added manually.'},{q:'How do I swap tokens?',a:'Open Phantom, tap the Swap icon, select tokens, enter amount, review rate and confirm.'},{q:'What is Solana?',a:'Solana is a high-performance blockchain supporting fast, low-cost transactions.'}]},
  kraken:{n:'Kraken',e:'🐙',c:'#5741D9',bg:'#FFFFFF',dark:false,faq:[{q:'How do I verify my account?',a:'Go to Account Settings > Verification and upload the required documents.'},{q:'What are Kraken trading fees?',a:'Maker fees start at 0.16% and taker fees at 0.26%. Fees decrease with higher volume.'},{q:'How do I enable staking?',a:'Go to the Staking section, select your asset and follow the steps.'},{q:'What is Kraken Pro?',a:'Kraken Pro is the advanced trading interface with charting tools and lower fees.'},{q:'How secure is Kraken?',a:'Kraken uses 95% cold storage, 2FA, master key and PGP email encryption.'}]},
  kucoin:{n:'KuCoin',e:'🐢',c:'#23AF91',bg:'#FFFFFF',dark:false,faq:[{q:'How do I deposit on KuCoin?',a:'Go to Assets > Deposit, select your coin and network, and copy the deposit address.'},{q:'What is KCS?',a:'KCS is KuCoin native token offering fee discounts, daily bonuses and voting rights.'},{q:'How do I trade futures?',a:'Switch to the Futures tab, select your trading pair, set leverage and place your order.'},{q:'What are KuCoin trading fees?',a:'Spot trading fees are 0.1%. Holding 1,000+ KCS gives a 20% fee discount.'},{q:'How does P2P trading work?',a:'P2P lets you buy/sell directly with other users using bank transfers and local payment methods.'}]},
  okx:{n:'OKX',e:'⚫',c:'#FFFFFF',bg:'#000000',dark:true,faq:[{q:'How do I create an OKX account?',a:'Download the OKX app or visit okx.com, click Sign Up and complete registration.'},{q:'What trading options are available?',a:'OKX offers spot, margin, futures, perpetual swaps and options trading.'},{q:'How do I withdraw funds?',a:'Go to Assets > Withdraw, select coin and network, enter wallet address and confirm.'},{q:'What is the OKB token?',a:'OKB is OKX utility token providing trading fee discounts and access to token sales.'},{q:'How do I set up API trading?',a:'Go to Account > API, create an API key with required permissions. Never share your secret key.'}]}
};

const CR_BRAND_DATA={
  'Binance':{logo:'https://bin.bnbstatic.com/static/images/common/favicon.ico',accent:'#FCD535',bg:'rgba(252,213,53,.08)',cardBg:'#181a20',ribbon:'VERIFIED',ribbonBg:'#FCD535',ribbonColor:'#000',sub:'Crypto Exchange',addrLbl:'Wallet Address',txLbl:'Transaction Hash'},
  'Coinbase':{logo:'https://www.coinbase.com/favicon.ico',accent:'#0052FF',bg:'rgba(0,82,255,.08)',cardBg:'#0a0d14',ribbon:'VERIFIED',ribbonBg:'#0052FF',ribbonColor:'#fff',sub:'Crypto Exchange',addrLbl:'Wallet Address',txLbl:'Transaction ID'},
  'OKX':{logo:'https://static.okx.com/cdn/assets/imgs/221/9E073F600D8C8D77.png',accent:'#ffffff',bg:'rgba(255,255,255,.06)',cardBg:'#0d0d0d',ribbon:'VERIFIED',ribbonBg:'#fff',ribbonColor:'#000',sub:'Crypto Exchange',addrLbl:'Wallet Address',txLbl:'Transaction Hash'},
  'Kraken':{logo:'https://www.kraken.com/favicon.ico',accent:'#5741d9',bg:'rgba(87,65,217,.1)',cardBg:'#100f1c',ribbon:'VERIFIED',ribbonBg:'#5741d9',ribbonColor:'#fff',sub:'Crypto Exchange',addrLbl:'Wallet Address',txLbl:'Transaction ID'},
  'Bybit':{logo:'https://www.bybit.com/favicon.ico',accent:'#F7A600',bg:'rgba(247,166,0,.08)',cardBg:'#13110a',ribbon:'VERIFIED',ribbonBg:'#F7A600',ribbonColor:'#000',sub:'Crypto Exchange',addrLbl:'Wallet Address',txLbl:'Transaction Hash'},
  'KuCoin':{logo:'https://www.kucoin.com/favicon.ico',accent:'#23AF91',bg:'rgba(35,175,145,.08)',cardBg:'#091410',ribbon:'VERIFIED',ribbonBg:'#23AF91',ribbonColor:'#fff',sub:'Crypto Exchange',addrLbl:'Wallet Address',txLbl:'Transaction Hash'},
  'Cash App':{logo:'https://cash.app/favicon.ico',accent:'#00D632',bg:'rgba(0,214,50,.08)',cardBg:'#0a1208',ribbon:'SUCCESS',ribbonBg:'#00D632',ribbonColor:'#fff',sub:'Cash App Pay',addrLbl:'Cashtag / $',txLbl:'Web Receipt'},
  'Zelle':{logo:'https://www.zellepay.com/favicon.ico',accent:'#6D1ED4',bg:'rgba(109,30,212,.1)',cardBg:'#0e0814',ribbon:'SENT',ribbonBg:'#6D1ED4',ribbonColor:'#fff',sub:'Zelle Network',addrLbl:'Email / Phone',txLbl:'Reference Number'},
  'PayPal':{logo:'https://www.paypal.com/favicon.ico',accent:'#0070E0',bg:'rgba(0,112,224,.08)',cardBg:'#080d14',ribbon:'SENT',ribbonBg:'#0070E0',ribbonColor:'#fff',sub:'PayPal Transfer',addrLbl:'Email / Account',txLbl:'Transaction ID'},
  'Chase':{logo:'https://www.chase.com/favicon.ico',accent:'#117ACA',bg:'rgba(17,122,202,.08)',cardBg:'#080f16',ribbon:'SENT',ribbonBg:'#117ACA',ribbonColor:'#fff',sub:'J.P. Morgan Chase',addrLbl:'Recipient Account',txLbl:'Confirmation Number'},
  'Bank of America':{logo:'https://www.bankofamerica.com/favicon.ico',accent:'#E31837',bg:'rgba(227,24,55,.08)',cardBg:'#130308',ribbon:'SENT',ribbonBg:'#E31837',ribbonColor:'#fff',sub:'Bank of America',addrLbl:'Recipient Account',txLbl:'Confirmation Number'},
  'Wells Fargo':{logo:'https://www.wellsfargo.com/favicon.ico',accent:'#CC0000',bg:'rgba(204,0,0,.08)',cardBg:'#130000',ribbon:'SENT',ribbonBg:'#CC0000',ribbonColor:'#fff',sub:'Wells Fargo Bank',addrLbl:'Recipient Account',txLbl:'Confirmation Number'}
};

function g(id){return document.getElementById(id);}
function hex2rgba(hex,a){const r=parseInt(hex.slice(1,3),16),gr=parseInt(hex.slice(3,5),16),b=parseInt(hex.slice(5,7),16);if(isNaN(r))return 'rgba(77,142,255,'+a+')';return 'rgba('+r+','+gr+','+b+','+a+')';}

async function init(){
  const slug=location.pathname.replace(/^\/view\//,'').replace(/^\/+|\/+$/g,'');
  if(!slug){showErr('not_found');return;}
  try{
    const r=await fetch('/api/view/'+slug);
    const d=await r.json();
    if(!r.ok){showErr(d.error,d.message);return;}
    if(d.type==='support-site') renderSS(d.data);
    else if(d.type==='receipt') renderReceipt(d.data);
    else if(d.type==='crypto-receipt') renderCR(d.data);
    else showErr('not_found');
  }catch(e){showErr('not_found','Could not load content.');}
  g('vldr').classList.add('gone');
}

function showErr(type,msg){
  g('vldr').classList.add('gone');
  const ev=g('ev'); ev.style.display='flex';
  if(type==='expired'){g('eico').textContent='⏳';g('ettl').textContent='Link Expired';g('esub').textContent=msg||'This content has expired.';}
  else{g('eico').textContent='🔍';g('ettl').textContent='Not Found';g('esub').textContent=msg||'This link does not exist.';}
}

function renderSS(site){
  const p=PLAT_DATA[site.platform]||{n:site.platform,e:'🌐',c:'#4d8eff',bg:'#fff',dark:false,faq:[]};
  const isDark=p.dark;
  document.title=p.n+' Support Center';
  const root=document.documentElement;
  root.style.setProperty('--primary',p.c==='#FFFFFF'?p.bg:p.c);
  root.style.setProperty('--pt',isDark?p.bg:'#000');
  root.style.setProperty('--badge-bg',hex2rgba(p.c,.1));
  root.style.setProperty('--badge-tx',p.c==='#FFFFFF'?'#000':p.c);
  if(isDark){
    root.style.setProperty('--nav-bg',p.bg+'ee');
    root.style.setProperty('--nav-bd','rgba(255,255,255,.1)');
    root.style.setProperty('--nav-tx','#fff');
    root.style.setProperty('--bg','#0d1117');
    root.style.setProperty('--sf','#161b22');
    root.style.setProperty('--bd','rgba(255,255,255,.1)');
    root.style.setProperty('--tx','#f0f6fc');
    root.style.setProperty('--txm','#8b949e');
    root.style.setProperty('--hero-bg','linear-gradient(135deg,'+p.bg+',#0d1117)');
    document.body.style.background='#0d1117';
    document.body.style.color='#f0f6fc';
  } else {
    root.style.setProperty('--hero-bg','linear-gradient(135deg,'+hex2rgba(p.c,.05)+',#ffffff)');
  }
  g('snav-ico').textContent=p.e; g('snav-nm').textContent=p.n;
  g('snav-cta').style.background=p.c; g('snav-cta').style.color=isDark?p.bg:'#000';
  g('s-badge-tx').textContent=p.n+' Support Online';
  g('s-h1').textContent='How can we help you?';
  g('s-sub').textContent='Welcome to '+p.n+' Support Center. Our team is available 24/7 to assist you.';
  const icoMap={email:'mail',whatsapp:'chat',telegram:'send',chatbot:'smart_toy'};
  const txMap={email:'Email Support',whatsapp:'WhatsApp Us',telegram:'Telegram Chat',chatbot:'Live Chat'};
  const ico=icoMap[site.contactMethod]||'chat', ctaTx=txMap[site.contactMethod]||'Contact Support';
  ['s-cta-ico','fct-ico','float-ico'].forEach(id=>g(id).textContent=ico);
  ['s-cta-tx','fct-tx','float-tx'].forEach(id=>g(id).textContent=ctaTx);
  g('s-cta-btn').style.background=p.c; g('s-cta-btn').style.color=isDark?p.bg:'#000';
  g('float-btn').style.background=p.c; g('float-btn').style.color=isDark?p.bg:'#000';
  [g('fic1'),g('fic2'),g('fic3')].forEach(el=>{el.style.background=hex2rgba(p.c,.1);el.querySelector('.material-symbols-outlined').style.color=p.c==='#FFFFFF'?'#000':p.c;});
  window._sc={method:site.contactMethod,value:site.contactValue,chatbot:site.chatbotCode};
  g('faq-list').innerHTML=p.faq.map((f,i)=>\`<div class="faq-item" onclick="togFaq(\${i})"><div class="faq-q"><span>\${f.q}</span><span class="faq-ch material-symbols-outlined">expand_more</span></div><div class="faq-a">\${f.a}</div></div>\`).join('');
  g('sfoo-nm').textContent=p.n;
  const dl=Math.ceil((new Date(site.expiresAt)-new Date())/86400000);
  if(dl<=3&&dl>0){const b=g('expb');b.style.display='flex';g('exptxt').textContent='This site expires in '+dl+' day'+(dl!==1?'s':'');}
  if(site.contactMethod==='chatbot'&&site.chatbotCode){const el=document.createElement('div');el.innerHTML=site.chatbotCode;document.body.appendChild(el);}
  g('sv').style.display='block';
}

function trigContact(){
  const c=window._sc; if(!c) return;
  if(c.method==='email') location.href='mailto:'+c.value;
  else if(c.method==='whatsapp') window.open('https://wa.me/'+c.value.replace(/\\D/g,''),'_blank');
  else if(c.method==='telegram') window.open(c.value.startsWith('http')?c.value:'https://t.me/'+c.value.replace('@',''),'_blank');
  else if(c.method==='chatbot') alert('Live chat is active on this page.');
}
function togFaq(i){document.querySelectorAll('.faq-item')[i].classList.toggle('open');}

function renderReceipt(r){
  const p=PLAT_DATA[r.platform]||{n:r.platform,e:'🌐',c:'#4d8eff',bg:'#fff',dark:false};
  const isDark=p.dark;
  document.title=p.n+' '+r.tradeType+' Receipt — '+r.asset;
  g('r-pg').style.background=isDark?'#0d1117':'#f5f5f5';
  document.documentElement.style.setProperty('--primary',p.c==='#FFFFFF'?'#000':p.c);
  document.documentElement.style.setProperty('--pt','#fff');
  if(isDark){document.body.style.background='#0d1117';document.documentElement.style.setProperty('--tx','#f0f6fc');document.documentElement.style.setProperty('--txm','#8b949e');}
  g('r-hdr-ico').textContent=p.e; g('r-hdr-nm').textContent=p.n;
  g('r-plt-ic').textContent=p.e; g('r-plt-ic').style.background=p.bg; g('r-plt-nm').textContent=p.n;
  const tc={BUY:'#00C805',SELL:'#ff4d4d',DEPOSIT:'#4d8eff',WITHDRAWAL:'#ff9500',TRANSFER:'#9945FF'};
  const bdg=g('r-type-bdg'); bdg.textContent=r.tradeType; bdg.style.background=hex2rgba(tc[r.tradeType]||'#4d8eff',.12); bdg.style.color=tc[r.tradeType]||'#4d8eff';
  g('r-total').textContent='$'+parseFloat(r.totalValue).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:2});
  g('r-total').style.color=isDark?p.c:'#0d1117';
  g('r-ast-info').textContent=parseFloat(r.amount).toFixed(6)+' '+r.asset+' @ $'+parseFloat(r.price).toLocaleString();
  g('r-stxt').textContent=r.tradeType+' Successful';
  g('r-txid').textContent=r.txId;
  const d=new Date(r.date);
  g('r-date').textContent=d.toLocaleDateString('en-US',{weekday:'long',year:'numeric',month:'long',day:'numeric'})+' · '+d.toLocaleTimeString('en-US',{hour:'2-digit',minute:'2-digit'});
  g('r-asset').textContent=r.asset;
  g('r-amount').textContent=parseFloat(r.amount).toFixed(8)+' '+r.asset;
  g('r-price').textContent='$'+parseFloat(r.price).toLocaleString('en-US',{minimumFractionDigits:2});
  g('r-fee').textContent='$'+parseFloat(r.fee||0).toFixed(2);
  g('r-plt-row').textContent=p.n;
  if(r.walletAddress){g('r-wa-row').style.display='flex';g('r-wa').textContent=r.walletAddress;}
  g('r-ft-plt').textContent=p.n+' Receipt'; g('r-ft-date').textContent=new Date(r.createdAt).toLocaleDateString();
  g('r-exp').textContent=new Date(r.expiresAt).toLocaleDateString();
  g('r-dl-btn').style.background=p.c==='#FFFFFF'?'#000':p.c; g('r-dl-btn').style.color='#fff';
  g('rv').style.display='block';
}

function renderCR(r){
  const cfg=CR_BRAND_DATA[r.brand]||{logo:'',accent:'#4d8eff',bg:'rgba(77,142,255,.08)',cardBg:'#0d0f14',ribbon:'VERIFIED',ribbonBg:'#4d8eff',ribbonColor:'#fff',sub:'Exchange',addrLbl:'Address',txLbl:'Transaction Hash'};
  document.title=r.brand+' '+r.coin+' Receipt — '+r.status;
  document.body.style.background='#07090d';
  const card=g('cr-card'); card.style.background=cfg.cardBg;
  const rib=g('cr-ribbon'); rib.textContent=cfg.ribbon; rib.style.background=cfg.ribbonBg; rib.style.color=cfg.ribbonColor;
  g('cr-logo').src=cfg.logo; g('cr-bname').textContent=r.brand; g('cr-bsub').textContent=cfg.sub;
  g('cr-logo-w').style.background=cfg.accent+'22';
  const dt=r.dateTime?new Date(r.dateTime).toLocaleString('en-US',{dateStyle:'medium',timeStyle:'short'}):new Date(r.createdAt).toLocaleString('en-US',{dateStyle:'medium',timeStyle:'short'});
  g('cr-date').textContent=dt;
  const sic=g('cr-status-ic'),svg=g('cr-status-svg'),bdg=g('cr-badge'),bdot=g('cr-bdot'),btxt=g('cr-btext'),sdesc=g('cr-sdesc');
  sic.className='cr-status-ic '+r.status;
  if(r.status==='completed'){const c=cfg.accent;svg.setAttribute('stroke',c);svg.innerHTML='<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/>';bdg.style.background=c+'18';bdg.style.color=c;bdot.style.background=c;btxt.textContent='Completed';sdesc.textContent='Transaction successful — funds on the way';}
  else if(r.status==='canceled'){svg.setAttribute('stroke','#ef4444');svg.innerHTML='<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/>';bdg.style.background='#ef444418';bdg.style.color='#ef4444';bdot.style.background='#ef4444';btxt.textContent='Canceled';sdesc.textContent='Transaction declined or canceled';}
  else{const c=cfg.accent;svg.setAttribute('stroke',c);svg.innerHTML='<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z"/>';bdg.style.background=c+'18';bdg.style.color=c;bdot.style.background=c;btxt.textContent='Pending';sdesc.textContent='Processing request…';}
  const ab=g('cr-amt-box'); ab.style.background=cfg.bg; ab.style.borderColor=cfg.accent+'22';
  g('cr-amt-val').textContent=r.amount; g('cr-amt-cur').textContent=r.coin||(r.receiptType==='bank'?'USD':'USDT');
  g('cr-addr-lbl').textContent=cfg.addrLbl; g('cr-addr-val').textContent=r.address;
  g('cr-method').textContent=r.network||(r.receiptType==='bank'?'Bank Transfer':'TRC20');
  g('cr-fee-val').textContent='—';
  g('cr-tx-lbl').textContent=cfg.txLbl; g('cr-tx-val').textContent=r.txid||'—';
  g('cr-exp').textContent=new Date(r.expiresAt).toLocaleDateString();
  const dlBtn=g('cr-dl-btn'); dlBtn.style.background=cfg.accent; dlBtn.style.color=cfg.ribbonColor;
  g('crv').style.display='block';
}

init();
<\/script>
</body>
</html>`;

// ═════════════════════════════════════════════════════════════
// HTML ROUTES — serve embedded strings (no file I/O)
// ═════════════════════════════════════════════════════════════
app.get('/view/*', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(VIEW_HTML);
});

app.get('*', (_req, res) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(DASHBOARD_HTML);
});

// ═════════════════════════════════════════════════════════════
// START (only locally — Vercel imports the module directly)
// ═════════════════════════════════════════════════════════════
if (!process.env.VERCEL) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`🚀  Toolyvans → http://localhost:${PORT}`));
}

module.exports = app;
