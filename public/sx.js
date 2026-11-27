/* Shared helpers for every customer page */
(function(){
var SX=window.SX={};
SX.name=function(n){return String(n||"").replace(/(\d+(?:\.\d+)?)\s*(gb|mb|tb)\b/ig,function(_,a,u){return a+" "+u.toUpperCase()}).replace(/^./,function(c){return c.toUpperCase()})};
SX.valid=function(v){var m=/^\s*(\d+)\s*([hdwm])\s*$/i.exec(v||"");if(!m)return String(v||"");var n=+m[1],u=m[2].toLowerCase(),w={h:"hour",d:"day",w:"week",m:"month"}[u];return n+" "+w+(n>1?"s":"")};
SX.speed=function(rl){var p=String(rl||"").split("/"),s=p[1]||p[0]||"";var m=/^(\d+(?:\.\d+)?)\s*([kKmMgG])/.exec(s);if(!m)return s?s+"bps":"";return m[1]+" "+({k:"Kbps",m:"Mbps",g:"Gbps"})[m[2].toLowerCase()]};
SX.devices=function(n){n=+n||1;return n+(n>1?" devices":" device")};
SX.money=function(n){return"\u20A6"+Number(n||0).toLocaleString()};
/* lodges: the customer's lodge comes from ?lodge= (links from the lodge router) and is remembered on this device */
SX.lodge=function(){var q="";try{q=(new URLSearchParams(location.search).get("lodge")||"").toLowerCase()}catch(e){}try{if(q){localStorage.setItem("cp_lodge",q);return q}return localStorage.getItem("cp_lodge")||""}catch(e){return q}};
SX.setLodge=function(v){try{localStorage.setItem("cp_lodge",v||"")}catch(e){}};
SX.api=function(action){var l=SX.lodge();return"/api?action="+action+(l?"&lodge="+encodeURIComponent(l):"")};
SX.lodges=function(){return fetch("/api?action=getLodges").then(function(r){return r.json()}).then(function(d){return d.lodges||[]}).catch(function(){return[]})};
/* adds a "Your lodge" picker into host when more than one lodge exists; calls onPick(id) after a change */
SX.pickLodge=function(host,ls,onPick){if(!host||ls.length<2)return;var cur=SX.lodge();if(!ls.some(function(x){return x.id===cur}))cur=ls[0].id;SX.setLodge(cur);
 host.hidden=false;host.innerHTML='<label for="lgs">Your lodge</label><select id="lgs">'+ls.map(function(x){return'<option value="'+String(x.id).replace(/[<>&"]/g,"")+'"'+(x.id===cur?" selected":"")+'>'+String(x.name).replace(/[<>&"]/g,"")+'</option>'}).join("")+'</select>';
 document.getElementById("lgs").onchange=function(){SX.setLodge(this.value);if(onPick)onPick(this.value)}};

/* cess-plan-card v1 */
/* one plan card, used by the plans page, home, buy page and checkout so a plan always reads the same */
SX.days=function(v){var m=/(\d+)\s*([hdwm])/i.exec(v||"");if(!m)return 0;var n=+m[1],u=m[2].toLowerCase();return n*(u==="h"?1/24:u==="w"?7:u==="m"?30:1)};
SX.bestPlan=function(l){if(l.length<2)return null;var b=null,bv=1e9;l.forEach(function(p){var x=SX.days(p.validity);if(x&&p.price/x<bv){bv=p.price/x;b=p}});return b};
SX.planFacts=function(p){return[SX.valid(p.validity)+" of access","Up to "+SX.speed(p.rate_limit),SX.devices(p.shared_users)]};
SX.perDay=function(p){var x=SX.days(p.validity);return x>=1?"about \u20A6"+Math.round(p.price/x)+" per day":"valid for "+SX.valid(p.validity)};
SX.planCard=function(p,o){o=o||{};var e=function(n){return String(n==null?"":n).replace(/[<>&"']/g,"")};
 return '<div class="c pc'+(o.best?" best":"")+(o.sel?" sel":"")+(o.soldout?" out":"")+'">'+(o.best?'<i class="bdg">Best value</i>':"")+'<h3>'+e(SX.name(p.name))+'</h3><div class="pr">'+SX.money(p.price)+'</div><div class="pd">'+SX.perDay(p)+'</div><ul>'+SX.planFacts(p).map(function(f){return"<li>"+f+"</li>"}).join("")+'</ul>'+(o.action||"")+'</div>'};
SX.planNode=function(p,o){o=o||{};var d=document.createElement("div"),act=o.soldout?'<span class="btn off" aria-disabled="true">Sold out</span>':(o.off?'<span class="btn off" aria-disabled="true">Unavailable</span>':'<button type="button" class="btn'+(o.sel?"":" g")+'">'+(o.sel?"Selected":"Choose plan")+'</button>');
 d.innerHTML=SX.planCard(p,{best:o.best,sel:o.sel,soldout:o.soldout,action:act});var n=d.firstChild;if(!o.off&&!o.soldout&&o.onPick){n.style.cursor="pointer";n.onclick=o.onPick}return n};
/* Plans renderer shared by home + plans pages. Always lists every active plan; when online payment is not ready it shows a notice and disables buying. Never cached. */
SX.renderPlans=function(el,max){
 var h=function(n){return String(n==null?"":n).replace(/[<>&"']/g,"")};
 var dy=function(v){var m=/(\d+)\s*([hdwm])/i.exec(v||"");if(!m)return 0;var n=+m[1],u=m[2].toLowerCase();return n*(u==="h"?1/24:u==="w"?7:u==="m"?30:1)};
 var get=function(a){return fetch(SX.api(a),{cache:"no-store"}).then(function(r){return r.json()})};
 return Promise.all([get("getPlans"),get("getSettings").catch(function(){return{}})]).then(function(a){
  var d=a[0],g=a[1].gateways||{},ready=Object.keys(g).some(function(k){return g[k]&&g[k].ready});
  var l=(d.plans||[]).slice().sort(function(x,y){return(y.is_featured_on_login?1:0)-(x.is_featured_on_login?1:0)||x.price-y.price});if(max)l=l.slice(0,max);
  var sig=JSON.stringify([l,ready]);if(el.__sig===sig)return;el.__sig=sig;
  var note=document.getElementById("pnote");
  if(!ready&&l.length){if(!note){note=document.createElement("div");note.id="pnote";note.className="notice";note.setAttribute("role","status");el.parentNode.insertBefore(note,el)}
   note.innerHTML='<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg><p><b>Buying plans is unavailable at the moment.</b> Online payment will open as soon as the administrator switches it on. You can already see every plan below.</p>'}
  else if(note)note.remove();
  if(!l.length){el.innerHTML="<p>Plans are being set up. Please check back shortly or call support.</p>";return}
  var b=null,bv=1e9;if(l.length>1)l.forEach(function(p){var x=dy(p.validity);if(x&&p.price/x<bv){bv=p.price/x;b=p}});
  var lodge=d.lodge||SX.lodge();
  el.innerHTML=l.map(function(p){
   var act=ready?'<a class="btn" href="/checkout.html?plan='+encodeURIComponent(p.plan_id)+'&l='+encodeURIComponent(window.RL||"")+'&m='+encodeURIComponent(window.RM||"")+'&lodge='+encodeURIComponent(lodge)+'">Select plan</a>':'<span class="btn off" aria-disabled="true">Unavailable</span>';
   return SX.planCard(p,{best:p===b,action:act})}).join("")
 }).catch(function(){if(!el.__sig)el.innerHTML="<p>Could not load plans. Check your connection and refresh.</p>"})};
var I={wifi:"M2 9a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0M12 19.5h.01",plans:"M3 9a2 2 0 0 0 0 6v3a1 1 0 0 0 1 1h16a1 1 0 0 0 1-1v-3a2 2 0 0 1 0-6V6a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1zM13 5v14",order:"M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11",help:"M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"};
SX.icon=function(k){return'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'+I[k]+'"/></svg>'};
SX.tabs=function(active){var q=location.search,t=[["/home.html","wifi","Home"],["/plans.html","plans","Plans"],["/verify.html","order","My order"],["/help.html","help","Help"]];
 var n=document.createElement("nav");n.className="mt";n.setAttribute("aria-label","Main");n.innerHTML=t.map(function(x){return'<a href="'+x[0]+q+'"'+(x[0]===active?' class="on" aria-current="page"':"")+">"+SX.icon(x[1])+x[2]+"</a>"}).join("");document.body.append(n);document.body.classList.add("hasmt")};
})();
