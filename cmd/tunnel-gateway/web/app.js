'use strict';
const $ = id => document.getElementById(id);
const icons = {
 batch:'M3 6h5m-5 6h5m-5 6h5M12 6h9l-3-3m3 3-3 3m-6 3h9m-9 6h9l-3-3m3 3-3 3',
 route:'M6 8a3 3 0 1 0 0-6 3 3 0 0 0 0 6zm12 14a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM9 5h8a3.5 3.5 0 0 1 0 7H7a3.5 3.5 0 1 0 0 7h8',
 server:'M3 3h18v7H3zM3 14h18v7H3zM7 6.5h1M7 17.5h1',
 book:'M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1v14',
 key:'M14 13a6 6 0 1 0-3-3l-8 8v4h4l1-3 3-1zM17 7h.2',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3m-4 5v2',
 user:'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0M5 21v-1a7 6 0 0 1 14 0v1',
 logout:'M11 4H4v16h7m-1-8h11m-5-5 5 5-5 5',
 arrow:'M4 12h16m-6-6 6 6-6 6',
 eye:'M2 12Q12-3 22 12 12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0',
 search:'M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0zm-2 5 6 6',
 refresh:'M21 10a9 9 0 0 0-15-5L3 8m0-5v5h5m-5 6a9 9 0 0 0 15 5l3-3m0 5v-5h-5',
 plus:'M12 4v16M4 12h16', x:'M6 6l12 12M6 18 18 6',
 copy:'M9 9h12v12H9zM15 6V3H3v12h3',
 delete:'M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15m-8 4v7m4-7v7'
};
const icon = name => '<svg aria-hidden="true" class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.8"><path d="'+icons[name]+'"/></svg>';
document.querySelectorAll('[data-icon]').forEach(el => el.innerHTML = icon(el.dataset.icon));
const esc = v => String(v??'').replace(/[<>&'"]/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;',"'":'&#39;','"':'&quot;'}[c]));
const states = {ready:'运行中',retry:'重试中',error:'异常',connecting:'连接中',stopped:'已停止'};
const titles = {tunnels:'隧道管理',servers:'SSH 服务器',help:'使用说明'};
function parseSetupCode(value){
 const text=value.trim();
 if(!text.includes('#'))return text;
 return new URLSearchParams(text.slice(text.indexOf('#')+1)).get('setup')||''
}
let setupCode=parseSetupCode(location.hash);
if (location.hash) history.replaceState(null,'',location.pathname);
let data, page='tunnels', setup=false, timer, token=sessionStorage.getItem('tg')||'', tick, serverId, tunnelId, nextTunnel=false, sequence=0;
const visible=(id,on)=>$(id).hidden=!on;
const setText=(id,value)=>$(id).textContent=value;
const setTitle=s=>document.title=s+' · 隧道网关';
const timestamp=()=>new Date().toLocaleTimeString('zh-CN',{hour12:false});
function notice(text,bad=false){
 clearTimeout(timer);$('notice').classList.toggle('bad',bad);setText('notice',text);
 timer=setTimeout(()=>setText('notice',''),bad?7000:3200);
}
function logout(){
 sessionStorage.removeItem('tg');token='';clearInterval(tick);
 location.replace(location.pathname);
}
async function api(path,method='GET',body={}){
 const headers={'X-TG-Request':'1'};
 if(token) headers.Authorization='Bearer '+token;
 const options={method,headers,cache:'no-store',credentials:'omit'};
 if(method!=='GET'){headers['Content-Type']='application/json';options.body=JSON.stringify(body)}
 const controller=new AbortController();options.signal=controller.signal;
 const timeout=setTimeout(()=>controller.abort(),35000);
 try{
  const r=await fetch('/api/'+path,options);
  if(r.status===401 && token && path!=='login'){logout();throw new Error('登录已过期')}
  let result={};
  try{result=await r.json()}catch{throw new Error('管理服务未返回有效数据')}
  if(!r.ok)throw Object.assign(new Error(result.error||'操作失败，HTTP '+r.status),{field:result.field,status:r.status});
  return result;
 }catch(e){
  if(e.name==='AbortError') throw new Error('请求超时，请检查网络后刷新');
  if(e instanceof TypeError)throw new Error('无法连接网关，请检查网络或证书');
  throw e;
 }finally{clearTimeout(timeout)}
}
async function busy(button,work){
 if(button.disabled)return;
 button.disabled=true;
 try{await work()}finally{button.disabled=false}
}
async function init(){
 try{
  const s=await api('status');
  setText('ver','v'+s.version);
  if(s.authenticated){await enter();return}
  setup=!s.initialized;
  setText('auth-title',setup?'设置管理员账号':'登录网关');
  setTitle($('auth-title').textContent);
  setText('auth-submit',setup?'完成设置并进入':'登录');
  setText('auth-note',setup?'首次使用，请创建此网关唯一的管理账号。':'使用管理员账号查看服务器和隧道。');
  setText('auth-help',setup?'设置完成后，本次初始化码自动失效。':'忘记密码？在 Linux 终端运行 sudo tunnel-gatewayctl reset-password');
  visible('code-box',setup&&!setupCode);$('code').required=setup&&!setupCode;
  visible('again-box',setup);$('again').required=setup;
  $('pass').autocomplete=setup?'new-password':'current-password';
  if(setup){$('pass').minLength=10;$('pass').placeholder='至少 10 个字符，最多 72 字节'}
  visible('boot',false);visible('gate',true);
 }catch(e){setText('boot',e.message+'，请刷新重试')}
}
$('reveal').addEventListener('click',()=>{
 const reveal=$('pass').type==='password';
 $('pass').type=reveal?'text':'password';$('reveal').setAttribute('aria-pressed',String(reveal))
});
$('account').addEventListener('submit',e=>{
 e.preventDefault();setText('auth-error','');
 if(setup&&$('again').value!==$('pass').value){setText('auth-error','两次输入的密码不一致');$('again').focus();return}
 busy(e.submitter||$('account').querySelector('[type=submit]'),async()=>{
  try{
   const res=await api(setup?'setup':'login','POST',{username:$('name').value.trim(),password:$('pass').value,token:setup?(setupCode||parseSetupCode($('code').value)):''});
   token=res.token;sessionStorage.setItem('tg',token);$('account').reset();await enter()
  }catch(err){
   if(setup && err.status===403){
    setupCode='';visible('code-box',true);
    $('code').required=true;$('code').value='';$('code').focus();
    setText('auth-error','初始化码无效。请在服务器运行 sudo tunnel-gatewayctl info，粘贴最新的首次设置链接或初始化码。')
   }else setText('auth-error',err.message)
  }
 });
});
$('logout').addEventListener('click',async()=>{try{await api('logout','POST')}finally{logout()}});


async function enter(){
 await refresh();
 visible('boot',false);visible('gate',false);
 visible('header',true);visible('console',true);
 go('tunnels');
 clearInterval(tick);
 tick=setInterval(()=>{if(!document.hidden&&!document.querySelector('dialog[open]'))refresh(true).catch(()=>{})},6000);
}
async function refresh(passive=false){
 const n=++sequence;
 try{
  const c=await api('state');
  if(n!==sequence)return;
  data=c;
  setText('offline','');setText('live','网关在线');setText('address',data.gateway);
  setText('version','Tunnel Gateway v'+data.version);setText('user',data.username);
  if(!passive||!$('rows').contains(document.activeElement))render();
  setText('updated','更新于 '+timestamp());
 }catch(e){
  setText('offline',e.message+'，当前数据可能已过期。');setText('live','网关连接中断');
  throw e
 }
}
function go(key){
 page=key;
 setTitle(titles[key]);setText('title',titles[key]);
 document.querySelectorAll('[data-page]').forEach(b=>{if(b.dataset.page===key)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
 visible('listing',key!=='help');visible('help',key==='help');
 $('search').value='';$('filter').value='';
 setText('list-title',key==='tunnels'?'转发列表':'服务器列表');
 setText('add-label',key==='tunnels'?'新增隧道':'新增服务器');
 visible('filter',key==='tunnels');
 render();$('title').focus({preventScroll:true})
}
document.querySelectorAll('[data-page]').forEach(b=>b.addEventListener('click',()=>go(b.dataset.page)));
$('search').addEventListener('input',render);$('filter').addEventListener('change',render);
$('refresh').addEventListener('click',e=>busy(e.currentTarget,async()=>{try{await refresh();notice('列表已更新')}catch(err){notice(err.message,true)}}));
const serverFor=id=>data.servers.find(s=>s.id===id);
function serverPath(id){
 const path=[],seen=new Set();
 while(id&&!seen.has(id)){
  const s=serverFor(id);
  if(!s)break;
  seen.add(id);path.unshift(s);id=s.jumpServerId
 }
 return path
}
const pathLabel=id=>serverPath(id).map(s=>s.name).join(' → ');
const sshLabel=s=>s.name+' · '+s.host+':'+s.port+(s.jumpServerId?'（经 '+pathLabel(s.jumpServerId)+'）':'');
const serverOptions=()=>data.servers.map(s=>new Option(sshLabel(s),s.id));
const tunnelFor=id=>data.tunnels.find(t=>t.id===id);
const entry=t=>t.listenHost+':'+t.listenPort;
const target=t=>t.targetHost+':'+t.targetPort;
const button=(r,action,label,cls='',html='')=>'<button type="button" data-id="'+esc(r.id)+'" data-action="'+action+'" class="'+cls+'" aria-label="'+esc(label+' '+r.name)+'">'+(html||label)+'</button>';
const sub=text=>'<small>'+esc(text)+'</small>';
const cell=(title,html)=>'<td data-label="'+title+'">'+html+'</td>';
const mono=v=>'<span class="mono">'+esc(v)+'</span>';
const operations=html=>cell('操作','<div class="ops">'+html+'</div>');
const remove=r=>button(r,'delete','删除','icon remove',icon('delete'));
function tunnelRow(t){
 const from=entry(t),to=target(t);
 return '<tr><th scope="row">'+button(t,'inspect','查看','link',esc(t.name))+sub('单端口映射')+'</th>'+
  cell('网关入口',mono(from)+button(t,'copy','复制入口','copy',icon('copy'))+sub('TCP'))+
  cell('目标主机',mono(to)+sub(pathLabel(t.serverId)))+
  cell('状态','<span class="pill '+esc(t.state)+'">'+esc(states[t.state])+'</span>'+(t.message?'<small class="warning">'+esc(t.message)+'</small>':''))+
  cell('当前连接',mono(t.connections))+
  operations((t.enabled?button(t,'stop','停止'):button(t,'start','启动'))+(t.enabled?button(t,'restart','重连'):'')+button(t,'edit','编辑')+remove(t))+'</tr>';
}
function serverRow(s){
 const attached=data.tunnels.filter(t=>t.serverId===s.id).length;
 return '<tr><th scope="row">'+esc(s.name)+sub(s.username)+'</th>'+
  cell('SSH 地址',mono(s.host+':'+s.port)+sub(s.jumpServerId?'经 '+pathLabel(s.jumpServerId):'网关直连'))+
  cell('认证方式',s.authType==='password'?'密码':'私钥')+
  cell('主机指纹',button(s,'finger','查看指纹','link',mono(s.fingerprint.slice(0,15)+'…')))+
  cell('关联隧道',String(attached))+
  operations(button(s,'test','测试')+button(s,'new','建隧道')+button(s,'edit','编辑')+remove(s))+'</tr>';
}
function render(){
 if(!data)return;
 const tunnels=data.tunnels;
 visible('batch-open',page==='tunnels'&&data.servers.length>0);
 const metrics=[['SSH 服务器',data.servers.length],['隧道总数',tunnels.length],['运行中',tunnels.filter(t=>t.state==='ready').length],['当前连接',tunnels.reduce((acc,t)=>acc+t.connections,0)]];
 $('metrics').innerHTML=metrics.map(([name,n])=>'<div><dt>'+name+'</dt><dd>'+n+'</dd></div>').join('');
 if(page==='help')return;
 const isT=page==='tunnels',items=data[page],q=$('search').value.trim().toLowerCase(),status=$('filter').value;
 const filtered=items.filter(i=>(!status||i.state===status)&&(isT?[i.name,entry(i),target(i),pathLabel(i.serverId),i.sources]:[i.name,i.host,i.port,i.username,pathLabel(i.jumpServerId)]).join(' ').toLowerCase().includes(q));
 const labels=isT?['隧道名称','网关入口','目标 / SSH 服务器','状态','当前连接','操作']:['服务器 / 用户名','SSH 地址','认证方式','主机指纹','关联隧道','操作'];
 setText('caption',isT?'隧道转发列表':'SSH 服务器列表');
 $('thead').innerHTML='<tr>'+labels.map(t=>'<th scope="col">'+t+'</th>').join('')+'</tr>';
 const markup=filtered.map(isT?tunnelRow:serverRow).join('');
 if($('rows').innerHTML!==markup)$('rows').innerHTML=markup;
 visible('empty',!filtered.length);
 setText('count',(items.length!==filtered.length?filtered.length+' / ':'')+'共 '+items.length+(isT?' 条隧道':' 台服务器'));
 if(!filtered.length){
  const has=items.length>0,need=!data.servers.length;
  $('empty-icon').innerHTML=icon(has?'search':need?'server':'route');
  $('empty').querySelector('h3').textContent=has?'没有匹配的结果':isT?'还没有隧道':'还没有 SSH 服务器';
  $('empty').querySelector('p').textContent=has?'请尝试其他关键词或筛选条件。':need?'添加 SSH 服务器后，就可以为内网电脑创建转发入口。':'选择一台 SSH 服务器，连接目标主机。';
  setText('first',has?'清除筛选':need?'添加第一台服务器':'创建第一条隧道')
 }
}


function confirmAction(title,desc,label){
 const d=$('confirm');
 setText('question',title);setText('detail',desc);setText('accept',label);
 d.returnValue='';
 return new Promise(resolve=>{
  d.addEventListener('close',()=>{const accepted=d.returnValue==='yes';d.returnValue='';resolve(accepted)},{once:true});
  d.showModal()
 })
}
function inspect(title,rows){
 setText('inspect-title',title);
 $('inspect-list').innerHTML=rows.map(([k,v])=>'<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>').join('');
 $('inspect').showModal()
}
const size=n=>n<1024?n+' B':n<1024**2?(n/1024).toFixed(1)+' KiB':(n/(1024**2)).toFixed(2)+' MiB';
function details(t){
 const rows=[['网关入口',entry(t)],['SSH 路径',pathLabel(t.serverId)],['目标主机',target(t)],['允许来源',t.sources],['当前状态',states[t.state]],['当前连接',t.connections],['重试次数',t.retries],['本次上传',size(t.uploaded)],['本次下载',size(t.downloaded)]];
 if(t.message)rows.push(['最近提示',t.message]);
 inspect(t.name,rows)
}
$('rows').addEventListener('click',ev=>{
 const b=ev.target.closest('[data-action]');
 if(!b)return;
 const {id,action}=b.dataset,isT=page==='tunnels',item=isT?tunnelFor(id):serverFor(id);
 if(!item)return;
 if(action==='inspect')return details(item);
 if(action==='finger')return inspect(item.name,[['SSH 路径',pathLabel(item.id)],['SSH 地址',item.host+':'+item.port],['主机指纹',item.fingerprint]]);
 if(action==='edit')return isT?editTunnel(item):editServer(item);
 if(action==='new')return editTunnel(null,id);
 if(action==='copy'){
  const value=entry(item);
  if(!navigator.clipboard)return inspect('网关入口',[['连接地址',value]]);
  return navigator.clipboard.writeText(value).then(()=>notice('已复制 '+value)).catch(()=>inspect('网关入口',[['连接地址',value]]))
 }
 const path=page+'/'+encodeURIComponent(id);
 (async()=>{
  if(action==='delete'&&!await confirmAction('删除「'+item.name+'」？',isT?'已建立的连接将立即断开，转发配置也会被移除。':'此服务器保存的登录凭据将一并删除。','删除'))return;
  if((action==='stop'||action==='restart')&&!await confirmAction(action==='stop'?'停止「'+item.name+'」？':'重连「'+item.name+'」？',action==='stop'?'现有连接将关闭，重启网关后也会保持停用。':'现有业务连接将断开，需要客户端重新连接。',action==='stop'?'停止':'重连'))return;
  await busy(b,async()=>{
   try{
    if(action==='delete')await api(path,'DELETE');
    else await api(path+'/'+action,'POST');
    notice(({test:'SSH 连接成功',delete:'已删除',start:'已启动，等待连接',stop:'已停止',restart:'正在重新连接'})[action]);
    await refresh()
   }catch(e){notice(e.message,true)}
  })
 })()
});
function add(){
 if(page==='servers')editServer();
 else if(!data.servers.length)editServer(null,true);
 else editTunnel()
}
$('add').addEventListener('click',add);
$('first').addEventListener('click',()=>{
 if(data[page].length){$('search').value='';$('filter').value='';render()}
 else add()
});
document.querySelectorAll('[data-close]').forEach(b=>b.addEventListener('click',()=>b.closest('dialog').close()));
const dialogError=(form,text)=>form.querySelector('.error').textContent=text;
function fields(form,record,keys){
 for(const k of keys)form.elements.namedItem(k).value=record[k]??''
}
function showFingerprint(){
 const value=$('s-fp').value.trim();
 setText('fingerprint-full',value);visible('fingerprint-full',!!value)
}
function keyMode(){
 const key=$('s-type').value==='privateKey';
 visible('s-keybox',key);visible('s-secret',!key);
 $('s-key').required=key&&!serverId;
 $('s-pass').required=!key&&!serverId
}
let probeRevision=0;
function jumpNote(){
 const jump=serverFor($('s-jump').value);
 visible('jump-note',!!jump);
 setText('jump-note',jump?'由「'+jump.name+'」连接下方 SSH 地址，127.0.0.1 指这台跳板机。请填写下一级服务器的凭据并核对它的指纹。':'')
}
function editServer(s=null,thenTunnel=false){
 nextTunnel=thenTunnel;
 serverId=s?.id||'';
 const f=$('server-form');
 f.reset();dialogError(f,'');
 setText('server-title',s?'编辑 SSH 服务器':thenTunnel?'先添加 SSH 服务器':'新增 SSH 服务器');
 const parents=data.servers.filter(p=>!serverId||!serverPath(p.id).some(hop=>hop.id===serverId));
 $('s-jump').replaceChildren(new Option('无（网关直连）',''),...parents.map(p=>new Option(sshLabel(p),p.id)));
 if(s)fields(f,s,['name','host','port','username','authType','fingerprint','jumpServerId']);
 jumpNote();
 visible('s-keep',!!s);
 $('s-trust').checked=!!s;
 showFingerprint();keyMode();$('server').showModal()
}
$('server').addEventListener('close',()=>{probeRevision++;$('server-form').reset()});
$('s-type').addEventListener('change',keyMode);
function invalidateFingerprint(clear){
 probeRevision++;
 dialogError($('server-form'),'');
 $('s-trust').checked=false;
 if(clear)$('s-fp').value='';
 showFingerprint()
}
for(const id of ['s-host','s-port','s-fp'])$(id).addEventListener('input',()=>invalidateFingerprint(id!=='s-fp'));
$('s-jump').addEventListener('change',()=>{invalidateFingerprint(true);jumpNote()});
$('probe').addEventListener('click',e=>busy(e.currentTarget,async()=>{
 const f=$('server-form'),host=$('s-host').value.trim(),port=+$('s-port').value,jumpServerId=$('s-jump').value;
 if(!$('s-host').reportValidity()||!$('s-port').reportValidity())return;
 invalidateFingerprint(true);
 const revision=probeRevision;
 setText('probe','读取中…');
 try{
  const res=await api('fingerprint','POST',{host,port,jumpServerId});
  if($('server').open&&revision===probeRevision){
   $('s-fp').value=res.fingerprint;showFingerprint();
   $('s-fp').focus();$('s-fp').select()
  }
 }catch(err){if(revision===probeRevision)dialogError(f,err.message)}finally{setText('probe','读取指纹')}
}));


async function submit(form,id,section,values,callback){
 dialogError(form,'');
 await busy(form.querySelector('.primary'),async()=>{
  try{
   const path=section+(id?'/'+encodeURIComponent(id):'');
   const res=await api(path,id?'PUT':'POST',values);
   form.closest('dialog').close();
   notice(section==='servers'?'服务器已保存':'隧道已保存');
   await refresh();
   callback(res.id)
  }catch(err){
   if(form.closest('dialog').open)dialogError(form,err.message);
   else notice(err.message,true)
  }
 })
}
$('server-form').addEventListener('submit',ev=>{
 ev.preventDefault();
 const f=ev.currentTarget,values=Object.fromEntries(new FormData(f));
 values.port=Number(values.port);
 if(values.authType==='password'){delete values.privateKey;delete values.passphrase}else delete values.password;
 const then=nextTunnel;
 submit(f,serverId,'servers',values,id=>{if(then)editTunnel(null,id)})
});
function editTunnel(t=null,id=''){
 tunnelId=t?.id||'';
 const f=$('tunnel-form');f.reset();dialogError(f,'');
 setText('tunnel-title',t?'编辑隧道':'新增隧道');
 $('t-server').replaceChildren(...serverOptions());
 $('t-ip').replaceChildren(...data.hosts.map(ip=>new Option(ip+(ip.startsWith('127.')?'（仅本机）':''),ip)));
 $('t-ip').value=data.gateway;
 $('t-sources').value=data.source;
 setText('source-note',!data.source?'当前通过公网管理。请填写业务客户端的内网 IP 或网段，仅供网关本机使用时填写 127.0.0.1。':data.source.startsWith('127.')?'当前通过本机管理。共享给其他电脑时，请选择内网网关 IP，并在这里填入授权电脑的内网 IP。':'默认仅当前电脑。可填写 10.80.0.0/24 或多个内网 IP，用逗号分隔。');
 if(id)$('t-server').value=id;
 if(t){
  fields(f,t,['name','serverId','listenHost','targetHost','sources','listenPort','targetPort']);
  $('t-enabled').checked=t.enabled
 }
 preview();$('tunnel').showModal()
}
function preview(){
 const src=$('t-port').value||'入口端口',dest=$('t-dest').value||'目标端口';
 const server=serverFor($('t-server').value);
 const path=server?.jumpServerId?'SSH 路径  '+pathLabel(server.id)+'\n':'';
 setText('preview',path+$('t-ip').value+':'+src+'  →  '+($('t-target').value.trim()||'目标主机')+':'+dest)
}
$('tunnel-form').addEventListener('input',preview);
$('tunnel-form').addEventListener('submit',e=>{
 e.preventDefault();
 const f=e.currentTarget,v=Object.fromEntries(new FormData(f));
 v.enabled=$('t-enabled').checked;
 v.listenPort=Number(v.listenPort||0);v.targetPort=Number(v.targetPort||0);
 submit(f,tunnelId,'tunnels',v,()=>go('tunnels'))
});

// Preview the exact normalized pairs that the server will validate again at commit.
const batchDialog=$('batch'), batchForm=$('batch-form');
let batchDraft=null, batchSession=0;
function batchClear(){
 setText('b-error','');
 for(const [id,note] of [['b-rows','b-rows-note'],['b-sources','b-source-note']]){
  $(id).setAttribute('aria-invalid','false');
  $(id).setAttribute('aria-describedby',note);
 }
}
function batchEdit(){
 batchDraft=null;
 batchClear();
 visible('b-fields',true);$('b-fields').disabled=false;
 visible('b-review',false);visible('b-back',false);visible('b-cancel',true);
 setText('b-apply','检查映射');
}
function batchError(err){
 batchEdit();
 const field=err.field==='sources'?$('b-sources'):err.field==='rows'?$('b-rows'):null;
 setText('b-error',err.message);
 if(field){
  field.setAttribute('aria-invalid','true');
  field.setAttribute('aria-describedby',field.getAttribute('aria-describedby')+' b-error');
  field.focus();
  const line=err.message.match(/^第 (\d+) 行/);
  if(field===$('b-rows')&&line){
   const lines=field.value.split('\n'),i=Number(line[1])-1;
   const start=lines.slice(0,i).reduce((n,s)=>n+s.length+1,0);
   field.setSelectionRange(start,start+(lines[i]||'').length);
  }
 }else $('b-error').focus();
}
function batchReview(draft,rules){
 batchDraft=draft;
 visible('b-fields',false);$('b-fields').disabled=true;
 visible('b-back',true);visible('b-cancel',false);visible('b-review',true);
 setText('b-heading','核对 '+rules.length+' 条单端口映射');
 setText('b-overview','经 '+pathLabel(draft.serverId)+' 转发，允许来源为 '+draft.sources+'。');
 $('b-list').replaceChildren(...rules.map(rule=>{
  const li=document.createElement('li');
  const src=document.createElement('code'),dest=document.createElement('code');
  src.textContent=entry(rule);dest.textContent=target(rule);
  li.append(src,' → ',dest);
  return li
 }));
 setText('b-result',draft.enabled?'网关入口检查通过。保存后将启动隧道，目标服务需由业务客户端验证。':'这些规则会保持停用。启用时再检查本机端口占用。');
 setText('b-apply',draft.enabled?'保存并启用 '+rules.length+' 条':'保存 '+rules.length+' 条');
 $('b-heading').focus();
}
$('batch-open').addEventListener('click',()=>{
 if(!data.servers.length||$('b-apply').disabled)return;
 batchSession++;
 batchForm.reset();batchEdit();
 $('b-server').replaceChildren(...serverOptions());
 $('b-host').replaceChildren(new Option('使用左列中的 IP',''),...data.hosts.map(ip=>new Option(ip+(ip.startsWith('127.')?'（仅本机）':''),ip)));
 $('b-sources').value=data.source.startsWith('127.')?'':data.source;
 batchDialog.showModal();
});
batchForm.addEventListener('input',batchClear);
batchForm.addEventListener('invalid',e=>{
 if(e.target!==$('b-rows')&&e.target!==$('b-sources'))return;
 const field=batchForm.querySelector(':invalid:not(fieldset)');
 if(field===e.target)batchError(Object.assign(new Error(field===$('b-rows')?'请填写至少一行映射。':'请填写实际允许访问的电脑 IP 或内网网段。'),{field:field.name}));
},true);
$('b-back').addEventListener('click',()=>{batchEdit();$('b-rows').focus()});
batchForm.addEventListener('submit',e=>{
 e.preventDefault();
 const session=batchSession,commit=!!batchDraft;
 const draft=batchDraft||{serverId:$('b-server').value,listenHost:$('b-host').value,
  sources:$('b-sources').value.trim(),rows:$('b-rows').value,enabled:$('b-enabled').checked};
 busy($('b-apply'),async()=>{
  batchClear();
  $('b-fields').disabled=true;$('b-back').disabled=true;
  try{
   const result=await api('tunnels/batch','POST',{...draft,commit});
   if(result.saved){
    if(session===batchSession&&batchDialog.open)batchDialog.close();
    notice('已保存 '+result.rules.length+' 条映射');
    await refresh();go('tunnels')
   }else if(session===batchSession&&batchDialog.open)batchReview(draft,result.rules);
  }catch(err){
   if(session===batchSession&&batchDialog.open)batchError(err);
   else if(commit)notice(err.message,true)
  }finally{
   $('b-back').disabled=false;
   $('b-fields').disabled=!!batchDraft
  }
 })
});
init();
