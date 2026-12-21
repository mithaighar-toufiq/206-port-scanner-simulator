'use strict';
/* SIMULATION ONLY. All hosts below are fictional. This file contains no
   network code of any kind: no sockets, no requests, nothing leaves the page. */
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
var SERVICES={
 21:{name:'FTP',proto:'TCP',what:'Old file transfer. Sends passwords in plain text.',risk:'Plain-text credentials can be sniffed.',fix:'Disable it. Use SFTP (port 22) instead.'},
 22:{name:'SSH',proto:'TCP',what:'Encrypted remote shell and file transfer.',risk:'Brute-force target if password login is on.',fix:'Key-only login, disable root login, fail2ban.'},
 23:{name:'Telnet',proto:'TCP',what:'Old remote shell, fully unencrypted.',risk:'Everything including passwords is readable on the wire.',fix:'Turn it off. Use SSH.'},
 25:{name:'SMTP',proto:'TCP',what:'Sending email between servers.',risk:'Open relay can be abused for spam.',fix:'Require auth, publish SPF/DKIM/DMARC.'},
 53:{name:'DNS',proto:'UDP/TCP',what:'Translates domain names to IP addresses.',risk:'Open resolver can be abused in amplification attacks.',fix:'Answer only for your own zones or clients.'},
 80:{name:'HTTP',proto:'TCP',what:'Websites without encryption.',risk:'Traffic can be read or changed in transit.',fix:'Redirect everything to HTTPS (443).'},
 135:{name:'MS-RPC',proto:'TCP',what:'Windows remote procedure calls.',risk:'Historic worm target when exposed.',fix:'Block at the firewall, LAN only.'},
 139:{name:'NetBIOS',proto:'TCP',what:'Old Windows name and session service.',risk:'Leaks machine info, legacy attack surface.',fix:'Disable NetBIOS over TCP/IP where possible.'},
 110:{name:'POP3',proto:'TCP',what:'Old mailbox download protocol.',risk:'Plain-text variant leaks passwords.',fix:'Use POP3S (995) or IMAPS (993).'},
 143:{name:'IMAP',proto:'TCP',what:'Mailbox access, plain variant.',risk:'Plain-text variant leaks passwords.',fix:'Use IMAPS (993).'},
 443:{name:'HTTPS',proto:'TCP',what:'Encrypted websites.',risk:'Low when patched and certificate is valid.',fix:'Keep TLS current, renew certificates on time.'},
 445:{name:'SMB',proto:'TCP',what:'Windows file sharing.',risk:'Historic worm target. Never expose to the internet.',fix:'Block at firewall, allow only inside the LAN/VPN.'},
 3306:{name:'MySQL',proto:'TCP',what:'Database server.',risk:'Direct database exposure invites brute force and exploits.',fix:'Bind to localhost or private network only.'},
 3389:{name:'RDP',proto:'TCP',what:'Windows remote desktop.',risk:'Constant brute-force and ransomware entry point.',fix:'Put behind VPN, enable MFA and account lockout.'},
 5432:{name:'PostgreSQL',proto:'TCP',what:'Database server.',risk:'Direct database exposure invites brute force.',fix:'Private network only, strong auth.'},
 5900:{name:'VNC',proto:'TCP',what:'Remote screen sharing.',risk:'Weak old authentication, often no encryption.',fix:'Tunnel through SSH or VPN, or disable.'},
 8080:{name:'HTTP-Alt',proto:'TCP',what:'Alternate web port, often admin panels or dev servers.',risk:'Forgotten dev/admin panels are easy targets.',fix:'Remove or protect with auth and HTTPS.'},
 8443:{name:'HTTPS-Alt',proto:'TCP',what:'Alternate encrypted web port.',risk:'Same care as 443, often forgotten.',fix:'Patch it like your main site or close it.'}
};
var HOSTS=[
 {id:'web',name:'shop-web-01 (fictional)',ip:'203.0.113.10',desc:'A small fictional online shop server. Mostly hardened, one legacy service left on.',
  ports:{21:'open',22:'open',23:'closed',25:'filtered',53:'closed',80:'open',443:'open',3306:'filtered',8080:'closed',8443:'closed'}},
 {id:'office',name:'office-pc-07 (fictional)',ip:'198.51.100.44',desc:'A fictional office desktop with file sharing and remote desktop exposed.',
  ports:{21:'closed',22:'closed',23:'closed',80:'closed',135:'filtered',139:'filtered',443:'closed',445:'open',3389:'open',5900:'open'}},
 {id:'db',name:'db-server-02 (fictional)',ip:'192.0.2.90',desc:'A fictional database server behind a firewall. Most probes get no answer.',
  ports:{22:'open',80:'filtered',443:'filtered',3306:'filtered',5432:'filtered',8080:'filtered',8443:'closed',23:'filtered'}}
];
var SCAN_TYPES={
 connect:{title:'TCP Connect scan',text:'The scanner completes the full TCP three-way handshake (SYN, SYN-ACK, ACK) like a normal client, then closes. Open ports accept, closed ports refuse. Simple and reliable, but every connection is logged by the target. This simulator only pretends to do this - no packet is sent.'},
 syn:{title:'SYN (half-open) scan',text:'The scanner sends SYN and reads the reply: SYN-ACK means open, RST means closed, silence means filtered. It never completes the handshake, so it is faster and quieter in old logs, though modern firewalls and IDS still see it. Simulated here - nothing is transmitted.'},
 udp:{title:'UDP scan',text:'UDP has no handshake. The scanner sends a UDP packet and waits: an application reply means open, an ICMP port-unreachable means closed, and silence usually means open-or-filtered, which is why UDP results are less certain and slower. Simulated here - nothing is transmitted.'}
};
function svc(port){return SERVICES[port]||{name:'Unknown',proto:'TCP',what:'No well-known service on this port.',risk:'Unknown service - identify it before trusting it.',fix:'Find what runs here. Close it if nobody needs it.'};}
function stateFor(host,port,scanType){
  var s=host.ports[port]||'closed';
  if(scanType==='udp'&&s==='filtered')return 'open|filtered';
  return s;
}
function summarize(host,scanType){
  var counts={open:0,closed:0,filtered:0};
  Object.keys(host.ports).forEach(function(p){
    var s=stateFor(host,Number(p),scanType);
    if(s==='open')counts.open++;else if(s==='closed')counts.closed++;else counts.filtered++;
  });
  return counts;
}
var timer=null,queue=[],currentHost=null;
function $(id){return document.getElementById(id);}
function fillHosts(){
  $('hostSel').innerHTML=HOSTS.map(function(h){return '<option value="'+h.id+'">'+esc(h.name)+' - '+esc(h.ip)+'</option>';}).join('');
  updateHostInfo();updateExplain();
}
function selectedHost(){return HOSTS.filter(function(h){return h.id===$('hostSel').value;})[0]||HOSTS[0];}
function updateHostInfo(){var h=selectedHost();$('hostInfo').textContent=h.desc+' Simulated address: '+h.ip+' (documentation range, not a real machine).';}
function updateExplain(){
  var t=SCAN_TYPES[$('scanSel').value];
  $('scanExplain').innerHTML='<b>'+esc(t.title)+':</b> '+esc(t.text);
}
function setCounts(o,c,f,d){$('cOpen').textContent=o;$('cClosed').textContent=c;$('cFiltered').textContent=f;$('cDone').textContent=d;}
function stopScan(msg){
  if(timer)clearInterval(timer);timer=null;
  $('startBtn').disabled=false;$('stopBtn').disabled=true;
  if(msg)$('status').textContent=msg;
}
function startScan(){
  stopScan();
  currentHost=selectedHost();
  var scanType=$('scanSel').value,speed=Number($('speedSel').value)||160;
  queue=Object.keys(currentHost.ports).map(Number).sort(function(a,b){return a-b;});
  var total=queue.length,done=0,counts={open:0,closed:0,filtered:0};
  $('tbody').innerHTML='';setCounts(0,0,0,0);
  $('progress').style.width='0%';
  $('startBtn').disabled=true;$('stopBtn').disabled=false;
  $('status').textContent='Simulating '+SCAN_TYPES[scanType].title+' against fictional host '+currentHost.name+' ...';
  timer=setInterval(function(){
    if(!queue.length){
      stopScan('Simulated scan complete: '+counts.open+' open, '+counts.closed+' closed, '+counts.filtered+' filtered out of '+total+' ports. Reminder: fictional data, no packets were sent.');
      $('progress').style.width='100%';
      try{localStorage.setItem('portSimLastHost',currentHost.id);}catch(e){}
      return;
    }
    var port=queue.shift(),state=stateFor(currentHost,port,scanType),s=svc(port);
    if(state==='open')counts.open++;else if(state==='closed')counts.closed++;else counts.filtered++;
    done++;
    var cls=state==='open'?'open':(state==='closed'?'closed':'filtered');
    var risk=state==='open'?s.risk:(state==='closed'?'Nothing listening. Low risk.':'Firewall likely dropping probes. Good sign, verify the rule is intended.');
    var fix=state==='open'?s.fix:'No action needed. Keep it that way.';
    $('tbody').insertAdjacentHTML('beforeend','<tr><td><b>'+port+'</b>/'+esc(s.proto)+'</td><td>'+esc(s.name)+'</td><td><span class="state '+cls+'">'+esc(state)+'</span></td><td>'+esc(risk)+'</td><td>'+esc(fix)+'</td></tr>');
    setCounts(counts.open,counts.closed,counts.filtered,done);
    $('progress').style.width=Math.round(done/total*100)+'%';
    $('status').textContent='Probing simulated port '+port+' ('+s.name+') - '+done+' of '+total+' ...';
  },speed);
}
function renderRef(){
  var q=$('refSearch').value.toLowerCase();
  var rows=Object.keys(SERVICES).map(Number).sort(function(a,b){return a-b;}).filter(function(p){
    var s=SERVICES[p];return !q||String(p).indexOf(q)>=0||s.name.toLowerCase().indexOf(q)>=0;
  });
  $('refBody').innerHTML=rows.map(function(p){var s=SERVICES[p];
    return '<tr><td><b>'+p+'</b></td><td>'+esc(s.proto)+'</td><td>'+esc(s.name)+'</td><td>'+esc(s.what)+'</td></tr>';
  }).join('')||'<tr><td colspan="4">No matching port.</td></tr>';
}
fillHosts();renderRef();
$('hostSel').addEventListener('change',updateHostInfo);
$('scanSel').addEventListener('change',updateExplain);
$('startBtn').addEventListener('click',startScan);
$('stopBtn').addEventListener('click',function(){stopScan('Simulation stopped by you. No packets were sent at any point.');});
$('refSearch').addEventListener('input',renderRef);
window.__test={HOSTS:HOSTS,SERVICES:SERVICES,SCAN_TYPES:SCAN_TYPES,stateFor:stateFor,summarize:summarize,svc:svc};
