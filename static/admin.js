let csrf="",me=null;const app=document.getElementById("app"),SECS=["enquiries","orders","products","articles","events"];
const el=(t,x,k=[],a={})=>{const e=document.createElement(t);if(x!=null)e.textContent=x;e.append(...k);return Object.assign(e,a)};
async function api(u,b){const r=await fetch(u,b===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json","X-CSRF":csrf},body:JSON.stringify(b)});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||r.status);return j}
const num=(v,min=0)=>el("input",null,[],{type:"number",min,value:v});
const save=(path,get)=>{const b=el("button","Save changes",[],{className:"s"});b.onclick=async()=>{try{await api(path,get());b.textContent="Saved"}catch(x){alert(x.message)}};return b};
const sel=(opts,v)=>el("select",null,opts.map(o=>el("option",o)),{value:v});
const R={
enquiries:r=>el("div",null,[el("b",r.kind+" #"+r.id+" · "+new Date(r.created*1e3).toLocaleString()),...Object.entries(r.data).map(([k,v])=>el("p",k+": "+v))],{className:"c"}),
orders:r=>{const s=sel(["new","confirmed","fulfilled","cancelled"],r.status);return el("div",null,[el("b",r.ref+" · KES "+r.total+" · "+r.name),el("p",r.phone+" · "+r.email+" · "+r.fulfil),el("p",r.items||""),s,save("/api/admin/orders/status",()=>({id:r.id,status:s.value}))],{className:"c"})},
products:r=>{const p=num(r.price),k=num(r.stock),a=sel(["1","0"],String(r.active));return el("div",null,[el("b",r.name+" ("+r.sku+")"),el("label","Price KES",[p]),el("label","Stock",[k]),el("label","Active (1 yes, 0 no)",[a]),save("/api/admin/products",()=>({id:r.id,price:+p.value,stock:+k.value,active:+a.value}))],{className:"c"})},
articles:r=>{const s=sel(["draft","published"],r.status);return el("div",null,[el("b",r.title),el("p","/"+r.slug),s,save("/api/admin/articles",()=>({id:r.id,status:s.value}))],{className:"c"})},
events:r=>{const s=sel(["upcoming","completed","postponed","cancelled"],r.status);return el("div",null,[el("b",r.title),el("p",r.starts+" · "+r.venue),s,save("/api/admin/events",()=>({id:r.id,status:s.value}))],{className:"c"})}};
async function show(s){const v=document.getElementById("v");v.replaceChildren(el("p","Loading"));try{const rows=await api("/api/admin/"+s);v.replaceChildren(...(rows.length?rows.map(R[s]):[el("p","Nothing here yet.")]))}catch(x){v.replaceChildren(el("p",x.message))}}
function home(){const ok=me.perms.includes("*")?SECS:SECS.filter(s=>me.perms.includes(s));
app.replaceChildren(el("h1","Dashboard"),el("p",me.email+" · "+me.role),...ok.map(s=>el("button",s[0].toUpperCase()+s.slice(1),[],{className:"b",onclick:()=>show(s)})),el("button","Sign out",[],{className:"b o",onclick:async()=>{await api("/api/admin/logout",{});location.reload()}}),el("div",null,[],{id:"v"}))}
function login(msg){const e=el("input",null,[],{type:"email",required:true,autocomplete:"username"}),p=el("input",null,[],{type:"password",required:true,autocomplete:"current-password"}),f=el("form",null,[el("label","Email",[e]),el("label","Password",[p]),el("button","Sign in",[],{className:"b"})],{className:"c"});
f.onsubmit=async ev=>{ev.preventDefault();try{me=await api("/api/admin/login",{email:e.value,password:p.value});csrf=me.csrf;home()}catch(x){login(x.message)}};
app.replaceChildren(el("h1","Admin sign-in"),...(msg?[el("p",msg)]:[]),f)}
api("/api/admin/me").then(r=>{me=r;csrf=r.csrf;home()}).catch(()=>login());
