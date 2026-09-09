/* Navigation shell around the existing provisioning screens. No build step. */
const workspace = {
  routing:false, dirty:false, pending:0, pods:[], page:'overview', currentHash:'',
  names:{overview:'Overview',sw:'Switches',anom:'Anomalies',rz:'Routing Zones',vn:'Virtual Networks',ct:'Connectivity Templates',settings:'System Settings',microseg:'MicroSegmentation',cfg:'Applied Configlets',bulk:'Bulk Import',review:'Review & Commit',presets:'Configlet Presets',backup:'Backup / Restore','add-port':'Add Port'},
  slugs:{sw:'switches',anom:'anomalies',rz:'routing-zones',vn:'virtual-networks',ct:'connectivity-templates',settings:'system-settings',microseg:'microsegmentation',cfg:'applied-configlets',bulk:'bulk-import',review:'review',presets:'configlet-presets','add-port':'add-port'},
  init(){
    const rail=document.createElement('nav'); rail.className='workspace-rail'; rail.setAttribute('aria-label','Primary');
    const groups=[['MONITORING',[['sw','server'],['anom','triangle-exclamation']]],['CONFIGURATION',[['rz','shield-halved'],['vn','network-wired'],['ct','diagram-project'],['settings','sliders'],['microseg','table-cells']]],['ADVANCED',[['cfg','code']]],['CHANGES',[['bulk','file-csv'],['review','code-compare']]],['POD TOOLS',[['presets','boxes-stacked']]],['TOOLS',[['backup','database']]]];
    const link=(p,icon)=>`<a class="rail-link" data-page="${p}" href="#"><i class="fas fa-${icon}" aria-hidden="true"></i>${this.names[p]}${p==='anom'?'<span class="badge bg-danger" id="railAnomalies" hidden></span>':''}</a>`;
    rail.innerHTML=`<a class="rail-brand" href="#/overview"><i class="fas fa-network-wired"></i><span>Apstra Lab Monitor<small>Fabric operations</small></span></a>${link('overview','gauge-high')}<div class="rail-context"><label for="podSelector">POD</label><select id="podSelector"><option value="">Choose POD</option></select><label for="blueprintSelector">Blueprint</label><select id="blueprintSelector" disabled><option value="">Choose Blueprint</option></select></div>${groups.map(([title,items])=>`<div class="rail-section">${title}</div>${items.map(([p,i])=>link(p,i)).join('')}`).join('')}<div class="rail-foot">REST API operations<br>Draft → Preview → Stage → Commit</div>`;
    document.body.prepend(rail);
    const main=document.createElement('main');main.className='workspace-main';main.id='workspaceMain';
    main.innerHTML=`<header class="context-header"><button class="btn-xs menu-toggle" aria-label="Toggle navigation" onclick="workspace.toggleMenu()"><i class="fas fa-bars"></i></button><span id="activeContext">All PODs</span><span class="pending-badge" id="pendingBadge">Pending changes</span><button class="btn-xs" onclick="openClusterModal()"><i class="fas fa-plus me-1"></i>Add Apstra Cluster</button><button class="btn-xs" onclick="workspace.refreshPage()"><i class="fas fa-arrows-rotate"></i> Refresh</button></header><div class="page-head"><div><h1 id="pageTitle">Overview</h1><p id="pageSubtitle">Health and blueprints across your Apstra labs</p></div></div>`;
    document.body.insertBefore(main,rail.nextSibling);
    const overview=document.createElement('section');overview.id='overviewPage';
    ['.rstrip','.sbar','.main'].forEach(s=>overview.append(document.querySelector(s)));
    main.append(overview);
    const detail=document.getElementById('detailModal'); detail.className='workspace-detail';main.append(detail);detail.hidden=true;
    const wrapper=document.getElementById('paneWrapper');
    ['settings','microseg','review','presets'].forEach(p=>{const el=document.createElement('section');el.className='mpane';el.id='pane-'+p;wrapper.insertBefore(el,document.getElementById('detailDrawer'));});
    // Presets are POD catalog operations; the final table remains blueprint-only.
    const cfg=document.getElementById('pane-cfg');const presets=document.getElementById('pane-presets');
    while(cfg.firstElementChild && !cfg.firstElementChild.contains(document.getElementById('tbody-cfg')))presets.append(cfg.firstElementChild);
    const backupPage=document.createElement('section');backupPage.id='backupPage';backupPage.hidden=true;
    const backupBody=document.querySelector('#dbBackupModal .modal-body');backupBody.removeAttribute('style');backupPage.append(backupBody);main.append(backupPage);
    const commit=document.querySelector('#commitBar button[onclick="showDiff()"]');commit.setAttribute('onclick',"workspace.navigate('review')");commit.textContent='Review & Commit';
    // Long tables retain horizontal scrolling; search acts only on the current data.
    ['sw','rz','vn','ct','cfg'].forEach(p=>{
      const pane=document.getElementById('pane-'+p);let toolbar=pane.querySelector('.actionbar');
      if(!toolbar){toolbar=document.createElement('div');toolbar.className='actionbar';pane.prepend(toolbar);}
      const search=document.createElement('input');search.type='search';search.className='form-control table-search';search.placeholder='Search '+this.names[p];search.setAttribute('aria-label',search.placeholder);search.dataset.search=p;toolbar.prepend(search);
      search.addEventListener('input',()=>this.filterTable(p,search.value));
    });
    document.getElementById('podSelector').addEventListener('change',e=>{const pod=e.target.value;if(!this.canLeave()){this.updateSelectors();return;}this.navigate('overview',pod,'');});
    document.getElementById('blueprintSelector').addEventListener('change',e=>this.navigate(e.target.value?'sw':'overview',currentPodId,e.target.value));
    rail.addEventListener('click',e=>{const a=e.target.closest('[data-page]');if(a){e.preventDefault();if(a.getAttribute('aria-disabled')!=='true')this.navigate(a.dataset.page);}});
    document.addEventListener('input',e=>{if(e.target.matches('input,select,textarea')&&!e.target.matches('[type=search],[data-search]')&&!e.target.closest('.rail-context')&&e.target.closest('#detailModal,#rzFormModal,#vnFormModal,#backupPage'))this.dirty=true;});
    window.addEventListener('beforeunload',e=>{if(this.dirty||this.pending){e.preventDefault();e.returnValue='';}});
    window.addEventListener('hashchange',()=>this.route());
    window.addEventListener('popstate',()=>{if(location.hash===this.currentHash)this.route();});
    document.addEventListener('keydown',e=>{if(e.key==='Escape'){rail.classList.remove('is-open');closeDrawer();}});
    this.route(true);
  },
  toggleMenu(){document.querySelector('.workspace-rail').classList.toggle('is-open');},
  canLeave(){
    if(this.pending){toast('An operation is running. Wait for its result before navigating.','error');return false;}
    if(this.dirty&&!confirm('Discard unsaved form changes? Changes already staged in Apstra are kept.'))return false;
    this.dirty=false;return true;
  },
  hash(page,pod,bp){
    if(page==='backup')return '#/backup';
    if(!pod)return '#/overview';
    const base='#/pods/'+encodeURIComponent(pod);
    if(page==='presets')return base+'/configlet-presets';
    if(!bp||page==='overview')return base;
    return base+'/blueprints/'+encodeURIComponent(bp)+'/'+(this.slugs[page]||'switches');
  },
  navigate(page,pod=currentPodId,bp=currentBpId){
    if(!this.canLeave())return;
    const hash=this.hash(page,pod,bp);
    if(location.hash===hash)this.route(true);else location.hash=hash;
  },
  route(initial=false){
    if(!initial&&location.hash!==this.currentHash&&!this.canLeave()){history.replaceState(null,'',this.currentHash||'#/overview');return;}
    this.currentHash=location.hash||'#/overview';
    let bits;
    try{bits=this.currentHash.slice(2).split('?')[0].split('/').map(decodeURIComponent);}catch(e){bits=[];}
    const pod=bits[0]==='pods'?bits[1]:null;
    const bp=bits[2]==='blueprints'?bits[3]:null;
    let page=bits[0]==='backup'?'backup':'overview';
    if(pod&&bits[2]==='configlet-presets')page='presets';
    if(bp)page=Object.keys(this.slugs).find(k=>this.slugs[k]===bits[4])||'sw';
    contextEpoch++;this.routing=true;
    const changed=currentPodId!==pod||currentBpId!==bp;
    currentPodId=pod;currentBpId=bp;this.page=page;
    if(changed){
      tabLoaded={};currentSWData=[];currentRZData=[];currentVNData=[];currentCTData=[];currentIpPools=[];currentVNBindTargets=[];
      for(const key of actionObjects.keys())if(!key.startsWith('bp-'))actionObjects.delete(key);
      document.querySelectorAll('[data-search]').forEach(i=>i.value='');
      document.getElementById('bulkResults').innerHTML='';
      document.querySelectorAll('#detailModal input[type=file]').forEach(i=>i.value='');
      document.getElementById('cfgPresetResults').innerHTML='';
      setCommitBar(false);
    }
    document.getElementById('overviewPage').hidden=page!=='overview';
    document.getElementById('detailModal').hidden=['overview','backup'].includes(page);
    document.getElementById('backupPage').hidden=page!=='backup';
    document.getElementById('pageTitle').textContent=this.names[page];
    document.getElementById('pageSubtitle').textContent=({overview:'Health and blueprints across your Apstra labs',settings:'Reusable service settings for this Blueprint. Apply stages changes; Commit deploys them.',microseg:'Static VXLAN GBP intent. Prepare and policy are separate deployments.',presets:'POD catalog only. Sync does not assign Configlets to a Blueprint.',review:'Review all staged changes in this Blueprint before deployment.',backup:'Apstra database operations against the explicitly selected SSH host.'})[page]||'';
    document.getElementById('commitBar').hidden=!bp;
    closeDrawer(true);
    if(!['overview','backup'].includes(page)){
      switchTab(page,true);tabLoaded[page]=false;
      if(page==='add-port')initAddPort();else loadTab(page);
    }
    if(page==='backup')refreshDbBackups();
    if(bp)refreshDiffStatus();
    this.routing=false;this.updateSelectors();
    document.querySelector('.workspace-rail').classList.remove('is-open');
    window.scrollTo(0,0);
  },
  setPods(pods){this.pods=pods;this.updateSelectors();},
  updateSelectors(){
    const pod=this.pods.find(p=>p.id===currentPodId);const bp=(pod?.blueprints||[]).find(b=>b.id===currentBpId);
    const podOptions=[...this.pods];if(currentPodId&&!pod)podOptions.push({id:currentPodId,name:currentPodId});
    document.getElementById('podSelector').innerHTML='<option value="">All PODs</option>'+podOptions.map(p=>`<option value="${esc(p.id)}" ${p.id===currentPodId?'selected':''}>${esc(p.name)}</option>`).join('');
    const blueprints=[...(pod?.blueprints||[])];if(currentBpId&&!bp)blueprints.push({id:currentBpId,label:currentBpId});
    document.getElementById('blueprintSelector').innerHTML='<option value="">Choose Blueprint</option>'+blueprints.map(b=>`<option value="${esc(b.id)}" ${b.id===currentBpId?'selected':''}>${esc(b.label)}</option>`).join('');
    document.getElementById('blueprintSelector').disabled=!currentPodId;
    document.getElementById('activeContext').innerHTML=currentPodId?`<strong>${esc(pod?.name||currentPodId)}</strong>${currentBpId?` <span aria-hidden="true">/</span> ${esc(bp?.label||currentBpId)} <code>${esc(currentBpId)}</code>`:' / POD tools'}`:'All PODs';
    document.querySelectorAll('[data-page]').forEach(a=>{const p=a.dataset.page;const enabled=['overview','backup'].includes(p)||(p==='presets'?!!currentPodId:!!currentBpId);a.setAttribute('aria-disabled',!enabled);a.classList.toggle('active',p===this.page||(p==='sw'&&this.page==='add-port'));a.href=this.hash(p,currentPodId,currentBpId);a.setAttribute('aria-current',p===this.page?'page':'false');});
    const badge=document.getElementById('railAnomalies');badge.hidden=!(bp?.anomaly_count>0);badge.textContent=bp?.anomaly_count||'';
  },
  filterTable(page,value){document.querySelectorAll('#tbody-'+page+' tr').forEach(r=>r.hidden=!r.textContent.toLowerCase().includes(value.toLowerCase()));},
  refreshPage(){refreshAll();if(currentBpId){tabLoaded[this.page]=false;loadTab(this.page);refreshDiffStatus();}else if(this.page==='presets')this.loadPresets();else if(this.page==='backup')refreshDbBackups();},
  async loadPresets(){try{const d=await apiJson(`/api/pods/${encodeURIComponent(currentPodId)}/configlet-presets`);renderCfgPresets(d.presets||[]);}catch(e){document.getElementById('tbody-cfg-presets').innerHTML=emptyRow(5,e.message);}},
  async loadReview(){
    const container=document.getElementById('pane-review');container.innerHTML='<div class="loading-msg">Loading review…</div>';
    try{
      const d=await apiJson(this.base()+'/review');const v=d.validation;this.review=d;
      container.innerHTML=`<div class="settings-actions"><button class="btn-xs" onclick="workspace.check()">Run commit-check</button><button class="btn-xs btn-primary-ui" id="reviewCommit" onclick="commitBlueprint()">Commit all staged changes</button><button class="btn-xs btn-danger-ui" onclick="revertBlueprint()">Revert all staged changes</button></div><div class="ui-row"><section class="ui-panel"><h2>Blueprint validation</h2><div class="ui-panel-body">${esc(v.errors_count)} errors · ${esc(v.warnings_count)} warnings<p class="ui-note">Staging ${esc(d.status.staging_version)} · Deployed ${esc(d.status.deployed_version??'unknown')}</p></div></section><section class="ui-panel"><h2>Commit check</h2><div class="ui-panel-body" id="checkResult">Not checked in this session. Commit runs a fresh check.</div></section></div><div class="ui-alert">Commit and Revert include all staged changes in this Blueprint, including changes made outside this app.</div><section class="ui-panel"><h2>Staged diff</h2><pre class="ui-code">${esc(JSON.stringify(d.diff,null,2))}</pre></section>${v.errors_count||v.warnings_count?`<section class="ui-panel"><h2>Validation details</h2><pre class="ui-code">${esc(JSON.stringify(v,null,2))}</pre></section>`:''}`;
      const digest=d.diff.digest;
      const hasChanges=digest&&['node','relationship'].some(k=>['added','changed','removed'].some(c=>(digest[k]?.[c]||0)>0));
      document.getElementById('reviewCommit').disabled=v.errors_count!==0||v.warnings_count!==0||!hasChanges;
      if(!hasChanges)setText('checkResult','No logical staged changes to commit. Version counters may differ after staging and cleanup.');
    }catch(e){container.innerHTML=`<div class="ui-alert ui-error">${esc(e.message)}</div>`;}
  },
  base(){return `/api/pods/${encodeURIComponent(currentPodId)}/blueprints/${encodeURIComponent(currentBpId)}`;},
  async check(throwOnError=false){
    const base=this.base();const epoch=contextEpoch;
    this.pending++;
    try{
      const start=await apiJson(base+'/commit-check',{method:'POST'});
      for(let i=0;i<90;i++){
        if(epoch!==contextEpoch)throw new Error('Context changed');
        setText('checkResult','Checking device configuration…');
        await new Promise(r=>setTimeout(r,1200));
        const d=await apiJson(base+'/commit-check');const b=d.blueprint||{};
        if(b.state==='pending'||b.blueprint_version!==start.version||b.validity!=='fresh')continue;
        if(b.state!=='success'||!Object.keys(d.systems||{}).length||Object.values(d.systems).some(s=>s.state!=='success'))throw new Error('Commit-check failed: '+JSON.stringify(d));
        setText('checkResult','Passed for staging version '+start.version);return true;
      }
      throw new Error('Commit-check still pending. Refresh review before retrying.');
    }catch(e){setText('checkResult',e.message);toast(e.message,'error');if(throwOnError)throw e;return false;}
    finally{this.pending--;}
  },
  async commit(){
    if(this.pending)return toast('Wait for the current operation','error');
    if(!confirm('Commit ALL staged changes in this Blueprint after validation and commit-check?'))return;
    const base=this.base();
    this.pending++;
    try{
      await this.check(true);
      await apiJson(base+'/commit',{method:'PUT',body:JSON.stringify({description:'Apstra Lab Monitor — reviewed changes'})});
      toast('Deployment requested. Waiting for Apstra…');
      for(let i=0;i<120;i++){
        await new Promise(r=>setTimeout(r,1500));
        const s=await apiJson(base+'/diff-status');
        if(['failure','failed'].includes((s.deploy_status||'').toLowerCase()))throw new Error('Apstra deployment failed');
        const d=await apiJson(base+'/diff');const g=d.digest;
        const zero=g&&['node','relationship'].every(k=>['added','changed','removed'].every(c=>(g[k]?.[c]||0)===0));
        if(s.staging_version!=null&&s.staging_version===s.deployed_version&&zero){setCommitBar(false);toast('Deployment verified; staging and deployed versions match.');await this.loadReview();return;}
      }
      throw new Error('Deployment is still processing; check Review before retrying.');
    }catch(e){toast(e.message,'error');}finally{this.pending--;}
  }
};
