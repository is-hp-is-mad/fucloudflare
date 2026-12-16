// The inbox page of the mail Worker: a sign-in page, the app shell, its CSS
// and its script. The script builds every piece of mail data into the page
// with textContent and DOM nodes, never as HTML; a mail's own HTML is only
// ever shown inside the sandboxed frame that /view serves.

function esc(s) {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

const LOGIN_ERRORS = {
  not_configured: "邮箱还没配置好：缺少 ISSUER、CLIENT_ID 或 MAIL_DB。",
  provider_error: "登录站没有让你登录，再试一次吧。",
  state: "登录过期了，或者是从别的页面跳过来的，再登录一次就好。",
  token: "登录站没有换出令牌，看看 CLIENT_ID、CLIENT_SECRET 和回调地址有没有配对。",
  unreachable: "连不上登录站。",
  userinfo: "读不到你的账户信息。",
  disabled: "这个账户在邮箱里被停用了，找管理员。",
  signup_closed: "邮箱现在不开放注册，找管理员开一下。",
};

export function loginPage({ error, returnTo } = {}) {
  const msg = error ? LOGIN_ERRORS[error] || "登录没成功。" : "";
  const href = "/login" + (returnTo && returnTo !== "/" ? "?return_to=" + encodeURIComponent(returnTo) : "");
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>邮箱 · 登录</title><link rel="stylesheet" href="/app.css"></head>
<body class="login-body"><main class="login-card">
<div class="logo">✉</div><h1>邮箱</h1><p class="sub">用你的账户登录，看看谁给你写信了</p>
${msg ? `<p class="alert">${esc(msg)}</p>` : ""}
<a class="btn primary wide" href="${esc(href)}">登录</a>
</main></body></html>`;
}

export function appPage({ nonce, user }) {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex"><meta name="theme-color" content="#faf9f5" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#262624" media="(prefers-color-scheme: dark)">
<title>邮箱</title><link rel="stylesheet" href="/app.css"></head>
<body><div id="app" data-user="${esc(JSON.stringify(user))}"></div>
<script nonce="${esc(nonce)}" src="/app.js"></script></body></html>`;
}


export const APP_CSS = `
:root{color-scheme:light dark;--bg:#faf9f5;--panel:#fff;--fg:#141413;--sub:#5e5d59;--faint:#87867f;--line:#e8e6dc;--chip:#f0eee6;--hover:#f5f4ee;--sel:#efe9de;--accent:#c96442;--accentfg:#fff;--unread:#141413;--danger:#b3261e;--ok:#2e7d32;--shadow:0 8px 30px rgba(0,0,0,.12)}
@media (prefers-color-scheme:dark){:root{--bg:#262624;--panel:#30302e;--fg:#faf9f5;--sub:#c2c0b6;--faint:#8e8c84;--line:#43423e;--chip:#3a3937;--hover:#383836;--sel:#45403a;--accent:#d97757;--accentfg:#1f1e1d;--unread:#fff;--danger:#f2b8b5;--ok:#8fd19e;--shadow:0 8px 30px rgba(0,0,0,.5)}}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,"PingFang SC","Hiragino Sans GB","Microsoft YaHei",sans-serif;-webkit-text-size-adjust:100%}
button,input,select,textarea{font:inherit;color:inherit}
a{color:var(--accent)}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;border:1px solid var(--line);background:var(--panel);border-radius:8px;padding:6px 12px;cursor:pointer;text-decoration:none;color:var(--fg);white-space:nowrap;min-height:34px}
.btn:hover{background:var(--hover)}.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--accentfg)}.btn.danger{color:var(--danger)}
.btn.icon{padding:6px 9px}.btn.wide{width:100%}.btn:disabled{opacity:.5;cursor:default}
.login-body{display:flex;align-items:center;justify-content:center;padding:24px}
.login-card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:32px 28px;max-width:360px;width:100%;text-align:center}
.login-card h1{margin:8px 0 4px;font-size:22px}.sub{color:var(--sub);margin:0 0 20px}.logo{font-size:34px}
.alert{background:var(--chip);border-radius:8px;padding:10px 12px;text-align:left;color:var(--danger)}
#app{height:100%;display:flex;flex-direction:column}
.top{display:flex;align-items:center;gap:8px;padding:8px 12px;border-bottom:1px solid var(--line);background:var(--bg);padding-top:max(8px,env(safe-area-inset-top))}
.top .title{font-weight:600;font-size:16px;margin-right:4px}
.top .search{flex:1;min-width:0;max-width:520px;border:1px solid var(--line);background:var(--panel);border-radius:8px;padding:6px 10px;height:34px}
.top .grow{flex:1}
.main{flex:1;display:flex;min-height:0}
.side{width:220px;flex:none;border-right:1px solid var(--line);overflow:auto;padding:10px 8px;background:var(--bg)}
.side .box{font-size:12px;color:var(--faint);padding:10px 8px 4px;text-transform:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side select{width:100%;margin:2px 0 8px;border:1px solid var(--line);background:var(--panel);border-radius:8px;padding:6px}
.nav{display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:8px;cursor:pointer;color:var(--fg);text-decoration:none}
.nav:hover{background:var(--hover)}.nav.on{background:var(--sel);font-weight:600}
.nav .n{margin-left:auto;font-size:12px;color:var(--sub)}
.sec{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--faint);padding:10px 8px 4px}
.sec .grow{flex:1}
.sec .btn{min-height:24px;padding:0 8px;font-size:15px;line-height:1;border-radius:7px}
.boxrow{align-items:flex-start}
.boxrow .bx{flex:1;min-width:0}
.boxrow .bn,.boxrow .ba{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.boxrow .ba{font-size:12px;color:var(--faint);font-weight:400}
.side details{margin:2px 0}
.side summary{cursor:pointer;font-size:12px;color:var(--faint);padding:8px 10px;list-style-position:inside}
.side .del{display:block;width:100%;text-align:left;border:0;background:none;color:var(--faint);font-size:12px;padding:8px 10px;cursor:pointer;border-radius:8px}
.side .del:hover{color:var(--danger);background:var(--hover)}
.pick{display:flex;align-items:stretch;border:1px solid var(--line);border-radius:8px;background:var(--bg);overflow:hidden}
.pick input{flex:1;min-width:0;border:0;background:none;padding:8px 10px}
.pick select{border:0;border-left:1px solid var(--line);background:var(--chip);padding:8px 10px;max-width:60%}
.preview{font-size:13px;color:var(--sub);margin:6px 0 12px;word-break:break-all;min-height:20px}
.list{width:380px;flex:none;border-right:1px solid var(--line);display:flex;flex-direction:column;min-height:0;background:var(--panel)}
.listbar{display:flex;align-items:center;gap:6px;padding:6px 10px;border-bottom:1px solid var(--line);min-height:44px;flex-wrap:wrap}
.listbar .count{color:var(--faint);font-size:12px;margin-left:auto}
.items{flex:1;overflow:auto}
.item{display:flex;gap:10px;padding:10px 12px;border-bottom:1px solid var(--line);cursor:pointer;position:relative}
.item:hover{background:var(--hover)}.item.on{background:var(--sel)}
.item input{margin-top:3px;flex:none}
.item .body{flex:1;min-width:0}
.item .row1{display:flex;gap:8px;align-items:baseline}
.item .who{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.item .when{font-size:12px;color:var(--faint);flex:none}
.item .subj{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.item .snip{color:var(--faint);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.item.unread .who,.item.unread .subj{font-weight:650;color:var(--unread)}
.item.unread::before{content:"";position:absolute;left:3px;top:16px;width:6px;height:6px;border-radius:3px;background:var(--accent)}
.flag{color:#d9a400}.clip{color:var(--faint)}
.more{padding:12px;text-align:center}
.empty{color:var(--faint);padding:40px 20px;text-align:center}
.reader{flex:1;min-width:0;overflow:auto;background:var(--panel)}
.reader .inner{max-width:900px;margin:0 auto;padding:16px 20px 40px}
.actions{display:flex;gap:6px;flex-wrap:wrap;padding:8px 12px;border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--panel);z-index:2}
.reader h2{font-size:20px;margin:6px 0 12px;word-break:break-word}
.meta{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;font-size:13px;color:var(--sub);margin-bottom:12px}
.meta b{font-weight:500;color:var(--faint)}
.meta .from{color:var(--fg);font-weight:600}
.addr{word-break:break-all}
.warn{background:var(--chip);border-radius:8px;padding:8px 12px;margin:8px 0;font-size:13px;color:var(--sub)}
.atts{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.att{display:flex;align-items:center;gap:8px;border:1px solid var(--line);border-radius:10px;padding:6px 10px;max-width:100%;text-decoration:none;color:var(--fg)}
.att:hover{background:var(--hover)}.att .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:240px}.att .sz{color:var(--faint);font-size:12px}
.tabs{display:flex;gap:6px;margin:10px 0}
.tabs .btn.on{background:var(--sel)}
iframe.mail{width:100%;border:1px solid var(--line);border-radius:10px;background:#fff;min-height:200px;display:block}
pre.text{white-space:pre-wrap;word-break:break-word;font:14px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,"PingFang SC",monospace;margin:0;padding:4px 0}
.imgbar{display:flex;gap:8px;align-items:center;font-size:13px;color:var(--sub);margin:6px 0}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.35);display:flex;align-items:flex-end;justify-content:center;z-index:20}
@media(min-width:700px){.modal{align-items:center}}
.sheet{background:var(--panel);width:100%;max-width:720px;max-height:92vh;overflow:auto;border-radius:16px 16px 0 0;box-shadow:var(--shadow);padding:16px}
@media(min-width:700px){.sheet{border-radius:16px}}
.sheet h3{margin:0 0 12px}
.field{display:flex;flex-direction:column;gap:4px;margin-bottom:10px}
.field label{font-size:12px;color:var(--faint)}
.field input,.field textarea,.field select{border:1px solid var(--line);background:var(--bg);border-radius:8px;padding:8px 10px;width:100%}
.field textarea{min-height:220px;resize:vertical}
.field input[type=checkbox],.field input[type=radio]{width:auto;padding:0}
.members label{color:var(--fg);font-size:13px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:10px 16px;border-radius:10px;z-index:30;max-width:90vw;box-shadow:var(--shadow)}
.admin{flex:1;overflow:auto;padding:16px}
.admin .inner{max-width:900px;margin:0 auto}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px;margin-bottom:12px}
.card h4{margin:0 0 8px}
.users{width:100%;border-collapse:collapse;font-size:13px}.users td,.users th{text-align:left;padding:6px;border-bottom:1px solid var(--line);vertical-align:top}
.members{display:flex;flex-wrap:wrap;gap:6px 14px;margin:6px 0}
.tag{display:inline-block;font-size:11px;padding:1px 6px;border-radius:6px;background:var(--chip);color:var(--sub)}
.users input.q{width:72px;border:1px solid var(--line);background:var(--bg);border-radius:6px;padding:4px 6px}
.users select{border:1px solid var(--line);background:var(--bg);border-radius:6px;padding:4px 6px;max-width:140px}
.roles{display:flex;flex-direction:column;gap:8px;margin:8px 0}
.roles .row input{border:1px solid var(--line);background:var(--bg);border-radius:8px;padding:6px 8px}
.roles .row input.nm{flex:1;min-width:120px}.roles .row input.q{width:90px}
.checks{display:flex;flex-wrap:wrap;gap:6px 16px;margin:6px 0}
.muted{color:var(--faint)}.small{font-size:12px}
.back{display:none}
.menu-btn{display:none}
@media(max-width:899px){
 .side{position:fixed;left:0;top:0;bottom:0;z-index:15;transform:translateX(-100%);transition:transform .2s;box-shadow:var(--shadow);padding-top:max(10px,env(safe-area-inset-top))}
 .side.open{transform:none}
 .menu-btn{display:inline-flex}
 .list{width:100%;border-right:0}
 .reader{position:fixed;inset:0;z-index:10;display:none}
 .main.reading .reader{display:block}
 .back{display:inline-flex}
 .top .title{display:none}
 .scrim{position:fixed;inset:0;background:rgba(0,0,0,.3);z-index:14}
}
@media(min-width:900px){.scrim{display:none}}
`;

export const APP_JS = `(function(){"use strict";
var USER=JSON.parse(document.getElementById("app").dataset.user||"{}");
var S={me:null,box:null,folder:"inbox",q:"",unread:false,items:[],cursor:null,sel:new Set(),open:null,openMsg:null,loading:false};
var FOLDERS=[["inbox","收件箱"],["flagged","星标"],["archive","归档"],["drafts","草稿"],["sent","已发送"],["spam","垃圾邮件"],["trash","回收站"],["all","全部邮件"]];
var ERR={send_not_implemented:"发送功能还没做好，已经帮你存成草稿了",send_not_configured:"这个邮箱还没接上发信，已经帮你存成草稿了（管理员要给 Worker 加 SEND_EMAIL 发信绑定）",send_failed:"没发出去",no_recipients:"还没填收件人",bad_recipient:"收件人地址看起来不对",bad_from:"发件地址不是这个邮箱的",too_many_recipients:"收件人太多了",address_in_use:"这个地址已经给别的邮箱用了",bad_address:"地址格式不对",name_required:"给邮箱起个名字吧",mailbox_not_empty:"邮箱里还有邮件，先删掉再删邮箱",domain_not_taken:"这个域名不在 MAIL_DOMAINS 里",unknown_user:"这个用户还没登录过邮箱",cannot_disable_yourself:"不能停用你自己",bad_prefix:"前缀只能用小写字母、数字和 . _ -，开头结尾要是字母或数字",domain_not_allowed:"这个域名现在不能选",quota_reached:"你能建的邮箱已经用完了",address_reserved:"这个前缀留着不让用，换一个吧",address_used_before:"这个地址以前收到过别人的信，为了安全不能再给别人用",no_such_role:"没有这个角色",bad_quota:"额度要填 -1 到 1000 的整数，-1 是不限",cannot_delete_default_role:"默认角色不能删",bad_reserved:"保留前缀的格式不对",sign_in_required:"登录过期了，刷新一下重新登录"};
function $(s,r){return (r||document).querySelector(s)}
function h(tag,attrs){var e=document.createElement(tag);if(attrs)for(var k in attrs){var v=attrs[k];if(v==null||v===false)continue;if(k==="class")e.className=v;else if(k==="text")e.textContent=v;else if(k.slice(0,2)==="on")e.addEventListener(k.slice(2),v);else if(k==="checked"||k==="value"||k==="disabled"||k==="selected")e[k]=v;else e.setAttribute(k,v===true?"":v)}for(var i=2;i<arguments.length;i++){var c=arguments[i];if(c==null||c===false)continue;if(Array.isArray(c))c.forEach(function(x){if(x!=null&&x!==false)e.append(x)});else e.append(c)}return e}
function toast(t){var o=$(".toast");if(o)o.remove();var e=h("div",{class:"toast",text:t});document.body.append(e);setTimeout(function(){e.remove()},3500)}
function api(method,path,body){return fetch(path,{method:method,headers:{"content-type":"application/json","x-requested-with":"fucf-mail"},body:body?JSON.stringify(body):undefined,credentials:"same-origin"}).then(function(r){return r.json().catch(function(){return{}}).then(function(j){if(r.status===401){location.href="/login?return_to="+encodeURIComponent(location.pathname)}if(!r.ok){var e=new Error(j.error||("HTTP "+r.status));e.code=j.error;e.data=j;throw e}return j})})}
function errText(e){var t=ERR[e.code]||("出错了："+(e.code||e.message));return e.data&&e.data.detail?t+"："+e.data.detail:t}
function fmtSize(n){if(n<1024)return n+" B";if(n<1048576)return (n/1024).toFixed(n<10240?1:0)+" KB";return (n/1048576).toFixed(1)+" MB"}
function pad(n){return n<10?"0"+n:""+n}
function fmtWhen(t,full){if(!t)return"";var d=new Date(t),n=new Date();if(full)return d.getFullYear()+"-"+pad(d.getMonth()+1)+"-"+pad(d.getDate())+" "+pad(d.getHours())+":"+pad(d.getMinutes());if(d.toDateString()===n.toDateString())return pad(d.getHours())+":"+pad(d.getMinutes());if(d.getFullYear()===n.getFullYear())return (d.getMonth()+1)+"月"+d.getDate()+"日";return d.getFullYear()+"/"+(d.getMonth()+1)+"/"+d.getDate()}
function who(a){return a&&(a.name||a.address)||"(没有发件人)"}
function addrText(a){return a.name?a.name+" <"+a.address+">":a.address}
function boxOf(id){return S.me&&S.me.mailboxes.filter(function(b){return b.id===id})[0]}
function linkify(text){var out=[],re=/\\bhttps?:\\/\\/[^\\s<>"'\\u3000-\\u303f\\uff01-\\uff5e]+/g,last=0,m;while((m=re.exec(text))){var url=m[0].replace(/[).,;:!?\\]]+$/,"");if(m.index>last)out.push(document.createTextNode(text.slice(last,m.index)));out.push(h("a",{href:url,target:"_blank",rel:"noopener noreferrer nofollow",text:url}));last=m.index+url.length;re.lastIndex=last}if(last<text.length)out.push(document.createTextNode(text.slice(last)));return out}

function route(){var p=location.hash.replace(/^#\\/?/,"").split("/").map(decodeURIComponent);if(p[0]==="admin")return{admin:true,section:p[1]||"boxes"};return{box:p[0]||null,folder:p[1]||"inbox",msg:p[2]||null}}
function go(box,folder,msg){var hsh="#/"+encodeURIComponent(box||"")+"/"+encodeURIComponent(folder||"inbox")+(msg?"/"+encodeURIComponent(msg):"");if(location.hash!==hsh)location.hash=hsh;else render()}

function load(){return api("GET","/api/me").then(function(me){S.me=me;render()}).catch(function(e){document.getElementById("app").textContent=errText(e)})}

function render(){var r=route();var app=document.getElementById("app");if(r.admin){if(!USER.admin){location.hash="";return}app.replaceChildren(topbar(true),h("div",{class:"main"},sidebar(),h("div",{class:"admin"},h("div",{class:"inner",id:"admin"},h("p",{class:"muted",text:"加载中…"})))));renderAdmin();return}
 var boxes=S.me.mailboxes;if(!boxes.length){app.replaceChildren(topbar(false),h("div",{class:"empty"},h("p",{text:canCreate()?"你还没有邮箱，自己建一个吧":(USER.admin?"还没有邮箱，先去建一个吧":"管理员还没给你分配邮箱")}),h("div",{class:"row",style:"justify-content:center"},canCreate()?h("button",{class:"btn primary",onclick:newAddress,text:"建一个邮箱地址"}):null,USER.admin?h("a",{class:"btn",href:"#/admin",text:"去管理页"}):null)));return}
 var box=r.box&&boxOf(r.box)?r.box:boxes[0].id;var changed=box!==S.box||r.folder!==S.folder;S.box=box;S.folder=r.folder;
 if(!$(".list")||changed||!$(".side")){app.replaceChildren(topbar(false),h("div",{class:"main"+(r.msg?" reading":"")},sidebar(),h("section",{class:"list"},listbar(),h("div",{class:"items",id:"items"})),h("section",{class:"reader",id:"reader"},emptyReader())));if(changed){S.items=[];S.cursor=null;S.sel.clear()}refresh()}else{$(".main").classList.toggle("reading",!!r.msg);$(".side").replaceWith(sidebar())}
 if(r.msg){if(S.open!==r.msg)openMessage(r.msg)}else{S.open=null;var rd=$("#reader");if(rd)rd.replaceChildren(emptyReader());markSel()}}

function emptyReader(){return h("div",{class:"empty",text:"选一封邮件看看"})}

function topbar(admin){var s=h("input",{class:"search",type:"search",placeholder:"搜索主题、发件人、正文、附件名",value:S.q,onkeydown:function(e){if(e.key==="Enter"){S.q=s.value.trim();S.items=[];S.cursor=null;if(route().admin)go(S.box,"inbox");else refresh()}}});
 return h("header",{class:"top"},h("button",{class:"btn icon menu-btn",title:"菜单","aria-label":"菜单",onclick:function(){$(".side").classList.toggle("open");toggleScrim()},text:"☰"}),h("span",{class:"title",text:"邮箱"}),admin?h("span",{class:"grow"}):s,h("button",{class:"btn primary",onclick:function(){compose({})},text:"写邮件"}),userMenu())}
function toggleScrim(){var open=$(".side")&&$(".side").classList.contains("open");var sc=$(".scrim");if(open&&!sc)document.body.append(h("div",{class:"scrim",onclick:function(){$(".side").classList.remove("open");toggleScrim()}}));if(!open&&sc)sc.remove()}
function userMenu(){var f=h("form",{method:"post",action:"/logout",style:"margin:0"},h("button",{class:"btn",type:"submit",title:USER.email||USER.sub,text:"退出"}));return f}

function canCreate(){var c=S.me&&S.me.create;return !!(c&&c.quota!==0&&c.domains.length)}
function boxRow(b,r){var inbox=b.folders.inbox;var n=inbox&&inbox.unread||0;var extra=b.addresses.length===1&&b.addresses[0]===b.name?"":b.addresses.slice(0,3).join(", ")+(b.addresses.length>3?" …":"");
 return h("a",{class:"nav boxrow"+(!r.admin&&b.id===S.box?" on":""),href:"#/"+encodeURIComponent(b.id)+"/"+(r.admin?"inbox":S.folder),title:b.addresses.join(", "),onclick:closeSide},h("span",{class:"bx"},h("span",{class:"bn",text:b.name}),extra?h("span",{class:"ba",text:extra}):null),n?h("span",{class:"n",text:String(n)}):null)}
function closeSide(){var s=$(".side");if(s)s.classList.remove("open");toggleScrim()}
function sidebar(){var r=route();var boxes=S.me.mailboxes;var cur=boxOf(S.box)||boxes[0];var nav=[];
 var mine=boxes.filter(function(b){return !USER.admin||!b.owner||b.mine});var others=USER.admin?boxes.filter(function(b){return b.owner&&!b.mine}):[];
 nav.push(h("div",{class:"sec"},h("span",{text:"邮箱"}),h("span",{class:"grow"}),canCreate()?h("button",{class:"btn",title:"新建邮箱地址","aria-label":"新建邮箱地址",onclick:newAddress,text:"+"}):null));
 mine.forEach(function(b){nav.push(boxRow(b,r))});
 if(others.length){var open=others.some(function(b){return b.id===S.box});nav.push(h("details",{open:open},h("summary",{text:"大家自己建的（"+others.length+"）"}),others.map(function(b){return boxRow(b,r)})))}
 nav.push(h("div",{class:"sec",text:"文件夹"}));
 FOLDERS.forEach(function(f){var c=cur&&cur.folders[f[0]];var n=f[0]==="inbox"||f[0]==="spam"?(c&&c.unread||0):(f[0]==="drafts"?(c&&c.total||0):0);nav.push(h("a",{class:"nav"+(!r.admin&&S.folder===f[0]?" on":""),href:"#/"+encodeURIComponent(cur?cur.id:"")+"/"+f[0],onclick:closeSide},h("span",{text:f[1]}),n?h("span",{class:"n",text:String(n)}):null))});
 if(cur&&cur.mine&&!r.admin)nav.push(h("button",{class:"del",onclick:function(){deleteOwn(cur)},text:"删除 "+cur.name}));
 if(USER.admin){nav.push(h("div",{class:"sec",text:"管理"}));[["boxes","邮箱和成员"],["users","用户和额度"],["settings","设置"]].forEach(function(x){nav.push(h("a",{class:"nav"+(r.admin&&r.section===x[0]?" on":""),href:"#/admin"+(x[0]==="boxes"?"":"/"+x[0]),onclick:closeSide,text:x[1]}))})}
 return h("nav",{class:"side"},nav)}

function newAddress(){var c=S.me.create;closeSide();
 var pre=h("input",{placeholder:"前缀，比如 hello",autocomplete:"off",autocapitalize:"off",spellcheck:"false","aria-label":"前缀"});
 var dom=h("select",{"aria-label":"域名"},c.domains.map(function(d,i){return h("option",{value:d,selected:i===0,text:"@"+d})}));
 var preview=h("div",{class:"preview"});var upd=function(){var p=pre.value.trim().toLowerCase();preview.textContent=p?"会建成："+p+"@"+dom.value:""};pre.addEventListener("input",upd);dom.addEventListener("change",upd);
 var left=c.quota<0?"你可以建很多个，不限数量":(c.used>=c.quota?"你的 "+c.quota+" 个都用完了，删掉一个才能再建":"还能建 "+(c.quota-c.used)+" 个（一共 "+c.quota+" 个）");
 var close=function(){modal.remove()};
 var create=function(){var p=pre.value.trim().toLowerCase();if(!p){toast("先填个前缀");return}api("POST","/api/mailboxes",{prefix:p,domain:dom.value}).then(function(j){close();toast("建好了："+j.address);return load().then(function(){go(j.id,"inbox")})}).catch(function(e){toast(errText(e))})};
 pre.addEventListener("keydown",function(e){if(e.key==="Enter")create()});
 var modal=h("div",{class:"modal",onclick:function(e){if(e.target===modal)close()}},h("div",{class:"sheet"},h("h3",{text:"新建邮箱地址"}),h("p",{class:"small muted",text:left}),
  h("div",{class:"field"},h("label",{text:"地址"}),h("div",{class:"pick"},pre,dom)),preview,
  h("p",{class:"small muted",text:"前缀用小写字母、数字和 . _ -。建好以后这个地址的信只有你能看到"}),
  h("div",{class:"row"},h("button",{class:"btn primary",text:"建好",onclick:create,disabled:c.quota>=0&&c.used>=c.quota}),h("button",{class:"btn",text:"取消",onclick:close}))));
 document.body.append(modal);pre.focus()}

function deleteOwn(b){if(!confirm("删除邮箱 "+b.name+"？里面的邮件会一起删掉，找不回来"))return;var step=function(){return api("DELETE","/api/mailboxes/"+encodeURIComponent(b.id)).then(function(j){if(j.remaining>0)return step()})};
 step().then(function(){toast("删好了");S.box=null;return load()}).then(function(){go(S.me.mailboxes[0]?S.me.mailboxes[0].id:"","inbox")}).catch(function(e){toast(errText(e))})}

function listbar(){var b=h("div",{class:"listbar",id:"listbar"});fillListbar(b);return b}
function fillListbar(b){b=b||$("#listbar");if(!b)return;var n=S.sel.size;var f=S.folder;var acts=[];
 var all=h("input",{type:"checkbox",title:"全选",checked:n>0&&n===S.items.length,onchange:function(e){S.sel=new Set(e.target.checked?S.items.map(function(m){return m.id}):[]);drawItems();fillListbar()}});acts.push(all);
 if(n){acts.push(h("button",{class:"btn",onclick:function(){bulk("read")},text:"已读"}),h("button",{class:"btn",onclick:function(){bulk("unread")},text:"未读"}));
  if(f==="trash"||f==="spam")acts.push(h("button",{class:"btn",onclick:function(){bulk("restore")},text:"恢复"}),h("button",{class:"btn danger",onclick:function(){if(confirm("彻底删除这 "+n+" 封邮件？删了就找不回来了"))bulk("delete")},text:"彻底删除"}));
  else if(f==="drafts")acts.push(h("button",{class:"btn danger",onclick:function(){if(confirm("删除这 "+n+" 封草稿？"))bulk("delete")},text:"删除"}));
  else{if(f!=="archive")acts.push(h("button",{class:"btn",onclick:function(){bulk("archive")},text:"归档"}));acts.push(h("button",{class:"btn",onclick:function(){bulk("spam")},text:"垃圾"}),h("button",{class:"btn danger",onclick:function(){bulk("trash")},text:"删除"}))}}
 else{acts.push(h("label",{class:"row small muted"},h("input",{type:"checkbox",checked:S.unread,onchange:function(e){S.unread=e.target.checked;S.items=[];S.cursor=null;refresh()}}),"只看未读"));acts.push(h("button",{class:"btn icon",title:"刷新","aria-label":"刷新",onclick:function(){S.items=[];S.cursor=null;load().then(refresh)},text:"↻"}));
  if(f==="trash"||f==="spam")acts.push(h("button",{class:"btn danger",onclick:emptyFolder,text:"清空"}))}
 if(S.q)acts.push(h("span",{class:"count"},"搜索：“"+S.q+"” ",h("a",{href:"#",onclick:function(e){e.preventDefault();S.q="";var s=$(".search");if(s)s.value="";S.items=[];S.cursor=null;refresh()},text:"清除"})));
 b.replaceChildren.apply(b,acts)}

function refresh(append){if(S.loading)return;S.loading=true;var qs="mailbox="+encodeURIComponent(S.box)+"&folder="+encodeURIComponent(S.folder)+(S.q?"&q="+encodeURIComponent(S.q):"")+(S.unread?"&unread=1":"")+(append&&S.cursor?"&cursor="+encodeURIComponent(S.cursor):"");
 return api("GET","/api/messages?"+qs).then(function(j){S.items=append?S.items.concat(j.messages):j.messages;S.cursor=j.cursor;drawItems();fillListbar()}).catch(function(e){toast(errText(e))}).then(function(){S.loading=false})}

function drawItems(){var box=$("#items");if(!box)return;if(!S.items.length){box.replaceChildren(h("div",{class:"empty",text:S.q?"没有搜到":"这里空空的"}));return}
 var draft=S.folder==="drafts";var rows=S.items.map(function(m){var cb=h("input",{type:"checkbox",checked:S.sel.has(m.id),onclick:function(e){e.stopPropagation()},onchange:function(e){if(e.target.checked)S.sel.add(m.id);else S.sel.delete(m.id);fillListbar()}});
  var name=draft?("给 "+((m.to[0]&&m.to[0].address)||"(还没填)")):who(m.from);
  return h("div",{class:"item"+(m.seen?"":" unread")+(S.open===m.id?" on":""),"data-id":m.id,onclick:function(){if(draft){openDraft(m.id);return}go(S.box,S.folder,m.id)}},cb,h("div",{class:"body"},h("div",{class:"row1"},h("span",{class:"who",text:name}),m.flagged?h("span",{class:"flag",text:"★"}):null,m.attachments?h("span",{class:"clip",title:m.attachments+" 个附件",text:"📎"}):null,h("span",{class:"when",text:fmtWhen(m.received_at)})),h("div",{class:"subj",text:m.subject||"(无主题)"}),h("div",{class:"snip",text:m.snippet})))});
 if(S.cursor)rows.push(h("div",{class:"more"},h("button",{class:"btn",onclick:function(){refresh(true)},text:"加载更多"})));box.replaceChildren.apply(box,rows)}
function markSel(){document.querySelectorAll(".item").forEach(function(e){e.classList.toggle("on",e.dataset.id===S.open)})}

function bulk(action){var ids=Array.from(S.sel);api("POST","/api/messages/bulk",{ids:ids,action:action}).then(function(){S.sel.clear();if(S.open&&ids.indexOf(S.open)>=0&&action!=="read"&&action!=="unread")go(S.box,S.folder);return load()}).then(function(){S.items=[];S.cursor=null;refresh()}).catch(function(e){toast(errText(e))})}
function emptyFolder(){if(!confirm("把这里的邮件全部彻底删除？"))return;var step=function(){return api("POST","/api/messages/empty",{mailbox:S.box,folder:S.folder}).then(function(j){if(j.remaining>0&&j.deleted>0)return step()})};step().then(load).then(function(){S.items=[];refresh()}).catch(function(e){toast(errText(e))})}

function openMessage(id){S.open=id;markSel();var rd=$("#reader");rd.replaceChildren(h("div",{class:"empty",text:"加载中…"}));
 api("GET","/api/messages/"+encodeURIComponent(id)).then(function(m){if(S.open!==id)return;S.openMsg=m;drawReader(m);if(!m.seen){api("PATCH","/api/messages/"+encodeURIComponent(id),{seen:true}).then(function(){var it=S.items.filter(function(x){return x.id===id})[0];if(it){it.seen=true;drawItems()}var b=boxOf(S.box);if(b&&b.folders[m.folder]&&b.folders[m.folder].unread>0){b.folders[m.folder].unread--;$(".side").replaceWith(sidebar())}}).catch(function(){})}}).catch(function(e){rd.replaceChildren(h("div",{class:"empty",text:errText(e)}))})}

function act(label,fn,cls){return h("button",{class:"btn"+(cls?" "+cls:""),onclick:fn,text:label})}
function patch(m,body,after){return api("PATCH","/api/messages/"+encodeURIComponent(m.id),body).then(function(){Object.assign(m,body);var it=S.items.filter(function(x){return x.id===m.id})[0];if(it)Object.assign(it,body);if(after)after();else{drawItems();drawReader(m)}return load()}).catch(function(e){toast(errText(e))})}
function moveTo(m,folder){patch(m,{folder:folder},function(){S.items=S.items.filter(function(x){return x.id!==m.id});drawItems();go(S.box,S.folder)})}

function drawReader(m){var rd=$("#reader");var trash=m.folder==="trash"||m.folder==="spam";
 var bar=h("div",{class:"actions"},act("← 返回",function(){go(S.box,S.folder)},"back"),act("回复",function(){reply(m,false)}),m.to.length+m.cc.length>1?act("全部回复",function(){reply(m,true)}):null,act("转发",function(){forward(m)}),act(m.seen?"标为未读":"标为已读",function(){patch(m,{seen:!m.seen})}),act(m.flagged?"取消星标":"星标",function(){patch(m,{flagged:!m.flagged})}),
  trash?act("恢复",function(){moveTo(m,"inbox")}):act(m.folder==="archive"?"移回收件箱":"归档",function(){moveTo(m,m.folder==="archive"?"inbox":"archive")}),
  trash?act("彻底删除",function(){if(confirm("彻底删除这封邮件？"))api("DELETE","/api/messages/"+encodeURIComponent(m.id)).then(function(){S.items=S.items.filter(function(x){return x.id!==m.id});drawItems();go(S.box,S.folder);load()}).catch(function(e){toast(errText(e))})},"danger"):act("删除",function(){moveTo(m,"trash")},"danger"),
  m.folder!=="spam"&&!trash?act("垃圾邮件",function(){moveTo(m,"spam")}):null,
  m.raw_available?h("a",{class:"btn",href:"/api/messages/"+encodeURIComponent(m.id)+"/raw",text:"原始邮件"}):null);
 var meta=h("div",{class:"meta"},h("b",{text:"发件人"}),h("span",{class:"addr"},h("span",{class:"from",text:m.from.name||m.from.address}),m.from.name?" <"+m.from.address+">":""),
  m.to.length?[h("b",{text:"收件人"}),h("span",{class:"addr",text:m.to.map(addrText).join(", ")})]:null,
  m.cc.length?[h("b",{text:"抄送"}),h("span",{class:"addr",text:m.cc.map(addrText).join(", ")})]:null,
  m.reply_to.length?[h("b",{text:"回复到"}),h("span",{class:"addr",text:m.reply_to.map(addrText).join(", ")})]:null,
  h("b",{text:"时间"}),h("span",{title:m.sent_at?"信里写的时间："+fmtWhen(m.sent_at,true):"",text:fmtWhen(m.received_at,true)}),
  m.envelope_to?[h("b",{text:"送达"}),h("span",{class:"addr",text:m.envelope_to})]:null);
 var warn=warnText(m.warnings,m.raw_available);
 var atts=m.attachments.filter(function(a){return !a.inline||!m.has_html});
 var attBox=atts.length?h("div",{class:"atts"},atts.map(function(a){var href="/api/messages/"+encodeURIComponent(m.id)+"/attachments/"+a.index;var img=/^image\\/(png|jpe?g|gif|webp)$/.test(a.content_type);return h("a",{class:"att",href:href+(img?"?inline=1":""),target:img?"_blank":null,rel:"noopener",download:img?null:a.filename,title:a.filename},h("span",{text:"📎"}),h("span",{class:"nm",text:a.filename}),h("span",{class:"sz",text:fmtSize(a.size)}))})):null;
 var content=h("div",{id:"content"});
 var useHtml=!!m.html_url;var tabs=m.html_url&&m.text?h("div",{class:"tabs"},h("button",{class:"btn on",text:"网页版",onclick:function(e){useHtml=true;setTab(e.target)}}),h("button",{class:"btn",text:"纯文本",onclick:function(e){useHtml=false;setTab(e.target)}})):null;
 function setTab(btn){if(tabs)Array.from(tabs.children).forEach(function(b){b.classList.toggle("on",b===btn)});show(false)}
 function show(images){if(useHtml&&m.html_url){var fr=h("iframe",{class:"mail",title:"邮件内容",sandbox:"allow-same-origin allow-popups allow-popups-to-escape-sandbox",referrerpolicy:"no-referrer",src:images?m.html_url_images:m.html_url});var bar=h("div",{class:"imgbar"});
   fr.addEventListener("load",function(){try{var d=fr.contentDocument;var fit=function(){fr.style.height=Math.max(200,d.documentElement.scrollHeight+4)+"px"};fit();setTimeout(fit,300);setTimeout(fit,1500);Array.from(d.images||[]).forEach(function(i){i.addEventListener("load",fit)});if(!images&&d.querySelector("[data-blocked-src],[data-blocked-background]"))bar.replaceChildren(h("span",{text:"为了保护你，外部图片没有加载（可能是追踪像素）"}),h("button",{class:"btn",text:"显示图片",onclick:function(){show(true)}}))}catch(e){fr.style.height="70vh"}});
   content.replaceChildren(bar,fr)}else content.replaceChildren(h("pre",{class:"text"},linkify(m.text||"(没有正文)")))}
 show(false);
 rd.replaceChildren(bar,h("div",{class:"inner"},h("h2",{text:m.subject||"(无主题)"}),meta,warn?h("div",{class:"warn",text:warn}):null,attBox,tabs,content));rd.scrollTop=0}

var WARN={header_truncated:"信头太长，只保留了前一部分",too_many_headers:"信头字段太多，只保留了前一部分",addresses_truncated:"收件人太多，只列了一部分",text_truncated:"正文太长，只保留了前一部分",html_truncated:"网页版正文太长，只保留了前一部分",too_many_parts:"邮件结构太复杂，只解析了一部分",too_deep:"邮件嵌套太深，只解析了一部分",too_many_attachments:"附件太多，只保存了一部分",attachments_too_big:"附件太大，有的没保存",attachment_truncated:"有个附件太大被截断了",attachment_not_stored:"有附件没保存（没绑 KV）",parse_failed:"这封信解析不了，可以下载原始邮件看",raw_too_big:"邮件超过 16MB，原始邮件没有另存"};
function warnText(ws,raw){if(!ws||!ws.length)return"";var out=[];ws.forEach(function(w){if(WARN[w])out.push(WARN[w]);else if(w.indexOf("unknown_charset:")===0)out.push("信里的字符集 "+w.slice(16)+" 不认识，可能有乱码")});return out.length?out.join("；")+(raw?"，原始邮件可以下载完整的":""):""}

function quote(m){var d=fmtWhen(m.sent_at||m.received_at,true);return "\\n\\n"+d+"，"+addrText(m.from)+" 写道：\\n"+(m.text||"").split("\\n").map(function(l){return "> "+l}).join("\\n")}
function myAddress(m){var b=boxOf(S.box);var mine=(b?b.addresses:[]);var cand=[m.envelope_to].concat(m.to.map(function(a){return a.address}),m.cc.map(function(a){return a.address}));for(var i=0;i<cand.length;i++){var c=(cand[i]||"").toLowerCase();if(!c)continue;if(mine.indexOf(c)>=0)return c;var dom=c.split("@")[1];if(mine.indexOf("*@"+dom)>=0||mine.indexOf("*")>=0)return c}return defaultFrom()}
function defaultFrom(){var b=boxOf(S.box);var a=(b?b.addresses:[]).filter(function(x){return x.indexOf("*")<0})[0];if(a)return a;var w=(b?b.addresses:[]).filter(function(x){return x.indexOf("*@")===0})[0];return w?"me@"+w.slice(2):""}
function reply(m,all){var to=(m.reply_to.length?m.reply_to:[m.from]).map(function(a){return a.address});var me=myAddress(m);var cc=all?m.to.concat(m.cc).map(function(a){return a.address}).filter(function(a){return a&&a.toLowerCase()!==me&&to.indexOf(a)<0}):[];compose({from:me,to:to.join(", "),cc:cc.join(", "),subject:/^re:/i.test(m.subject)?m.subject:"Re: "+m.subject,text:quote(m),in_reply_to:m.message_id})}
function forward(m){compose({from:myAddress(m),subject:/^fwd?:/i.test(m.subject)?m.subject:"Fwd: "+m.subject,text:"\\n\\n---------- 转发的邮件 ----------\\n发件人："+addrText(m.from)+"\\n时间："+fmtWhen(m.sent_at||m.received_at,true)+"\\n主题："+m.subject+"\\n收件人："+m.to.map(addrText).join(", ")+"\\n\\n"+(m.text||"")})}
function openDraft(id){api("GET","/api/messages/"+encodeURIComponent(id)).then(function(m){compose({id:m.id,from:m.from.address,to:m.to.map(function(a){return a.address}).join(", "),cc:m.cc.map(function(a){return a.address}).join(", "),subject:m.subject,text:m.text,in_reply_to:m.in_reply_to})}).catch(function(e){toast(errText(e))})}

function compose(d){var b=boxOf(S.box);if(!b){toast("先选一个邮箱");return}var id=d.id||null;
 var f={from:h("input",{value:d.from||defaultFrom(),placeholder:"你的地址",autocomplete:"off"}),to:h("input",{value:d.to||"",placeholder:"多个地址用逗号隔开",inputmode:"email",autocomplete:"off"}),cc:h("input",{value:d.cc||"",placeholder:"可以不填",autocomplete:"off"}),subject:h("input",{value:d.subject||""}),text:h("textarea",{})};f.text.value=d.text||"";
 var payload=function(){return{mailbox:S.box,from:f.from.value,to:f.to.value,cc:f.cc.value,subject:f.subject.value,text:f.text.value,in_reply_to:d.in_reply_to||null}};
 var save=function(quiet){return api(id?"PUT":"POST","/api/drafts"+(id?"/"+encodeURIComponent(id):""),payload()).then(function(j){id=j.id;if(!quiet)toast("草稿存好了");if(S.folder==="drafts"){S.items=[];refresh()}load();return j})};
 var close=function(){modal.remove()};
 var modal=h("div",{class:"modal",onclick:function(e){if(e.target===modal&&confirm("关掉这封还没发的邮件？（内容会存成草稿）")){save(true).then(close,close)}}},h("div",{class:"sheet"},h("h3",{text:id?"编辑草稿":"写邮件"}),
  h("div",{class:"field"},h("label",{text:"发件人"}),f.from),h("div",{class:"field"},h("label",{text:"收件人"}),f.to),h("div",{class:"field"},h("label",{text:"抄送"}),f.cc),h("div",{class:"field"},h("label",{text:"主题"}),f.subject),h("div",{class:"field"},h("label",{text:"正文"}),f.text),
  h("div",{class:"row"},h("button",{class:"btn primary",text:"发送",onclick:function(e){var bt=e.target;bt.disabled=true;var p=payload();p.id=id;api("POST","/api/send",p).then(function(){toast("发出去了");close();S.items=[];refresh();load()}).catch(function(e){bt.disabled=false;if(e.code==="send_not_implemented"||e.code==="send_not_configured"){save(true).then(function(){toast(errText(e));close()}).catch(function(x){toast(errText(x))})}else toast(errText(e))})}}),
   h("button",{class:"btn",text:"存草稿",onclick:function(){save(false).catch(function(e){toast(errText(e))})}}),h("span",{class:"grow",style:"flex:1"}),h("button",{class:"btn",text:"关闭",onclick:function(){close()}}),id?h("button",{class:"btn danger",text:"删除草稿",onclick:function(){if(confirm("删除这封草稿？"))api("DELETE","/api/messages/"+encodeURIComponent(id)).then(function(){close();S.items=[];refresh();load()}).catch(function(e){toast(errText(e))})}}):null)));
 document.body.append(modal);(d.to?f.text:f.to).focus()}

function quotaText(q){return q<0?"不限":(q===0?"不能自己建":q+" 个")}
function renderAdmin(){var root=$("#admin");var sec=route().section;api("GET","/api/admin").then(function(a){var users=a.users;var uname=function(sub){var u=users.filter(function(x){return x.sub===sub})[0];return u?(u.name||u.email||u.sub):sub};
 var cards=[];var again=function(){return load().then(renderAdmin)};var fail=function(e){toast(errText(e)+(e.data&&e.data.address?"："+e.data.address:""))};
 if(sec==="users")cards=usersCards(a,again,fail);else if(sec==="settings")cards=settingsCards(a,again,fail);
 else{cards.push(mailboxCard(null,users,uname));a.mailboxes.forEach(function(b){cards.push(mailboxCard(b,users,uname))})}
 root.replaceChildren.apply(root,cards)}).catch(function(e){root.replaceChildren(h("p",{text:errText(e)}))})}

function usersCards(a,again,fail){var roles=a.roles;
 var roleRow=function(r){var nm=h("input",{class:"nm",value:r?r.name:"",placeholder:"角色名字，比如 VIP"});var q=h("input",{class:"q",type:"number",min:"-1",max:"1000",value:r?String(r.quota):"10","aria-label":"额度"});
  return h("div",{class:"row"},nm,q,h("span",{class:"small muted",text:r?(r.users+" 人"):""}),
   h("button",{class:"btn"+(r?"":" primary"),text:r?"保存":"加角色",onclick:function(){api(r?"PATCH":"POST","/api/admin/roles"+(r?"/"+encodeURIComponent(r.id):""),{name:nm.value,quota:q.value}).then(function(){toast(r?"存好了":"加好了");return again()}).catch(fail)}}),
   r&&r.id!=="user"?h("button",{class:"btn danger",text:"删除",onclick:function(){if(confirm("删除角色「"+r.name+"」？用这个角色的人会回到默认角色"))api("DELETE","/api/admin/roles/"+encodeURIComponent(r.id)).then(again).catch(fail)}}):null)};
 var rc=h("div",{class:"card"},h("h4",{text:"角色和额度"}),h("p",{class:"small muted",text:"额度是每个人最多能自己建几个邮箱：-1 不限，0 不能自己建。没指定角色的人都用第一行的默认角色。管理员一直不限。"}),h("div",{class:"roles"},roles.map(roleRow),roleRow(null)));
 var patchUser=function(u,body){return api("PATCH","/api/admin/users/"+encodeURIComponent(u.sub),body).then(function(){toast("存好了");return again()}).catch(fail)};
 var userRow=function(u){var tags=[u.admin?h("span",{class:"tag",text:"管理员"}):null,u.disabled?h("span",{class:"tag",text:"已停用"}):null];
  var role=u.admin?h("span",{class:"small muted",text:"管理员"}):h("select",{"aria-label":"角色",onchange:function(e){patchUser(u,{role:e.target.value})}},roles.map(function(r){return h("option",{value:r.id,selected:r.id===u.role,text:r.name+"（"+quotaText(r.quota)+"）"})}));
  var q=u.admin?h("span",{class:"small muted",text:"不限"}):h("input",{class:"q",type:"number",min:"-1",max:"1000",value:u.quota==null?"":String(u.quota),placeholder:"跟角色","aria-label":"单独额度",onchange:function(e){patchUser(u,{quota:e.target.value===""?null:e.target.value})}});
  var acts=u.sub===USER.sub?null:h("div",{class:"row"},act(u.disabled?"启用":"停用",function(){patchUser(u,{disabled:!u.disabled})}),act("踢下线",function(){api("PATCH","/api/admin/users/"+encodeURIComponent(u.sub),{sign_out:true}).then(function(){toast("好了，这个人得重新登录")}).catch(fail)}));
  return h("tr",null,h("td",null,(u.name||"")+" ",tags,h("div",{class:"small muted",text:u.email||""})),h("td",null,role),h("td",null,q),h("td",{class:"small",text:String(u.owned)}),h("td",{class:"small",text:fmtWhen(u.last_login,true)}),h("td",null,acts))};
 var table=h("table",{class:"users"},h("tr",null,h("th",{text:"名字"}),h("th",{text:"角色"}),h("th",{text:"单独额度"}),h("th",{text:"已建"}),h("th",{text:"上次登录"}),h("th",null)),a.users.map(userRow));
 var uc=h("div",{class:"card"},h("h4",{text:"登录过的人"}),h("p",{class:"small muted",text:"单独额度空着就跟角色走，填了就只按这个人的来。按账户的 sub 认人，不按自己填的邮箱认。"}),h("div",{style:"overflow:auto"},table));
 return [rc,uc]}

function settingsCards(a,again,fail){var st=a.settings;
 var signup=h("input",{type:"checkbox",checked:st.allow_signup});var dq=h("input",{type:"number",min:"-1",max:"1000",value:String(st.default_quota),style:"max-width:140px","aria-label":"默认额度"});
 var boxes=st.available_domains.map(function(d){return h("label",{class:"row small"},h("input",{type:"checkbox",value:d,checked:st.user_domains.indexOf(d)>=0}),d)});
 var allDom=h("input",{type:"checkbox",checked:st.user_domains_all});
 var res=h("textarea",{style:"min-height:120px",placeholder:"一行一个"});res.value=st.reserved.join("\\n");
 var save=function(){var body={allow_signup:signup.checked,default_quota:dq.value,reserved:res.value.split(/[\\s,;]+/).filter(Boolean)};body.user_domains=allDom.checked?null:boxes.map(function(l){return l.querySelector("input")}).filter(function(c){return c.checked}).map(function(c){return c.value});api("PUT","/api/admin/settings",body).then(function(){toast("存好了");return again()}).catch(fail)};
 var dc=h("div",{class:"card"},h("h4",{text:"注册和自己建邮箱"}),
  h("div",{class:"field"},h("label",{class:"row small",style:"color:var(--fg)"},signup,"允许新用户注册"),h("p",{class:"small muted",style:"margin:0",text:"关掉以后，没登录过邮箱的人就进不来了，已经登录过的人和管理员不受影响"})),
  h("div",{class:"field"},h("label",{text:"默认额度：每人能自己建几个邮箱（-1 不限，0 不让建）"}),dq,h("p",{class:"small muted",style:"margin:0",text:"没单独设过的人都按这个来，管理员一直不限。想给某些人多给一点，去 用户和额度 里加角色或者单独设"})),
  h("div",{class:"field"},h("label",{text:"能选的域名"}),st.available_domains.length?h("div",{class:"checks"},boxes):h("p",{class:"small muted",text:"还没有域名：设置 MAIL_DOMAINS，或者先在管理页给邮箱加个地址"}),h("label",{class:"row small"},allDom,"全部都开放，以后加的域名也自动开放")),
  h("div",{class:"field"},h("label",{text:"保留的前缀（普通用户不能用，管理员可以）"}),res),
  h("p",{class:"small muted",text:"另外，以前收到过信的地址（比如进过 catch-all 的）普通用户也建不了，免得别人收到原本给你的信"}),
  h("div",{class:"row"},h("button",{class:"btn primary",text:"保存",onclick:save})));
 var how=h("div",{class:"card"},h("h4",{text:"怎么收信"}),h("p",{class:"small",text:"在 fucf 面板里，给域名打开 Email Routing，加一条规则：地址填 *（或某个地址），动作选 Worker，Worker 选这个邮箱的脚本。邮件进来后按每个邮箱的地址分进去；*@域名 是这个域名的 catch-all，name+tag@ 会进 name@。"}),a.domains.length?h("p",{class:"small muted",text:"只收这些域名的信："+a.domains.join(", ")}):null);
 return [dc,how]}
function mailboxCard(b,users,uname){var isNew=!b;b=b||{name:"",addresses:[],members:[]};var name=h("input",{value:b.name,placeholder:"比如：我的邮箱"});var addrs=h("textarea",{style:"min-height:70px",placeholder:"一行一个，比如\\nme@example.com\\n*@example.com"});addrs.value=b.addresses.join("\\n");
 var checks=users.map(function(u){var c=h("input",{type:"checkbox",value:u.sub,checked:b.members.indexOf(u.sub)>=0});return h("label",{class:"row small"},c,(u.name||u.email||u.sub)+(u.email&&u.name?" ("+u.email+")":""))});
 var save=function(){var body={name:name.value,addresses:addrs.value.split(/[\\s,;]+/).filter(Boolean),members:checks.map(function(l){return l.querySelector("input")}).filter(function(c){return c.checked}).map(function(c){return c.value})};api(isNew?"POST":"PATCH","/api/admin/mailboxes"+(isNew?"":"/"+encodeURIComponent(b.id)),body).then(function(){toast(isNew?"建好了":"存好了");return load()}).then(renderAdmin).catch(function(e){toast(errText(e)+(e.data&&e.data.address?"："+e.data.address:""))})};
 return h("div",{class:"card"},h("h4",null,isNew?"新建邮箱":b.name,b.owner?" ":null,b.owner?h("span",{class:"tag",text:uname(b.owner)+" 自己建的"}):null),h("div",{class:"field"},h("label",{text:"名字"}),name),h("div",{class:"field"},h("label",{text:"地址"}),addrs),h("div",{class:"field"},h("label",{text:"谁能看（管理员都能看）"}),users.length?h("div",{class:"members"},checks):h("p",{class:"small muted",text:"还没有人登录过"})),
  h("div",{class:"row"},h("button",{class:"btn primary",text:isNew?"新建":"保存",onclick:save}),isNew?null:h("button",{class:"btn danger",text:"删除邮箱",onclick:function(){if(confirm("删除邮箱「"+b.name+"」？里面得先没有邮件"))api("DELETE","/api/admin/mailboxes/"+encodeURIComponent(b.id)).then(function(){return load()}).then(renderAdmin).catch(function(e){toast(errText(e))})}})))}

window.addEventListener("hashchange",function(){if(S.me)render()});
document.addEventListener("visibilitychange",function(){if(!document.hidden&&S.me&&!route().admin){load().then(function(){if(!S.q&&!S.cursor)refresh()})}});
setInterval(function(){if(!document.hidden&&S.me&&!route().admin&&!S.sel.size&&!S.q&&!$(".modal")){load().then(function(){if(!S.cursor)refresh()})}},60000);
load()})();`;
