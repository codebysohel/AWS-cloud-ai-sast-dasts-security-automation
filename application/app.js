// app.js -- talks to the local Flask backend
const API = "http://localhost:5000";
const apiOrigin = location.port === "8091" ? location.origin : API;

const $ = (id) => document.getElementById(id);
const BUCKET_RE = /^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$/;

function creds() {
  return {
    accessKeyId: $("accessKeyId").value.trim(),
    secretAccessKey: $("secretAccessKey").value.trim(),
    region: $("region").value.trim(),
  };
}

function setErr(field, msg) {
  const el = document.querySelector(`.err[data-for="${field}"]`);
  if (el) el.textContent = msg || "";
}

function clearErrs() {
  document.querySelectorAll(".err").forEach((e) => (e.textContent = ""));
}

function toast(msg, ok = true) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast " + (ok ? "ok" : "bad");
  setTimeout(() => (t.className = "toast hidden"), 4000);
}

function loading(btn, on, label) {
  btn.disabled = on;
  if (on) {
    btn.dataset.text = btn.textContent;
    btn.textContent = label || "Working";
    btn.classList.add("loading");
  } else {
    btn.textContent = btn.dataset.text || btn.textContent;
    btn.classList.remove("loading");
  }
}

// ---- validation -----------------------------------------------------------
function validateConnFields() {
  clearErrs();
  const c = creds();
  let ok = true;
  if (!c.accessKeyId) { setErr("accessKeyId", "Required"); ok = false; }
  if (!c.secretAccessKey) { setErr("secretAccessKey", "Required"); ok = false; }
  if (!c.region) { setErr("region", "Required"); ok = false; }
  return ok;
}

function validateAll() {
  if (!validateConnFields()) return false;
  const bucket = $("bucketName").value.trim();
  if (!bucket) { setErr("bucketName", "Required"); return false; }
  if (!BUCKET_RE.test(bucket)) {
    setErr("bucketName", "3-63 chars: a-z, 0-9, dot, hyphen; start/end alphanumeric");
    return false;
  }
  return true;
}

async function postJSON(path, body) {
  const res = await fetch(apiOrigin + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return res.json();
}

// ---- actions --------------------------------------------------------------
$("btnValidate").addEventListener("click", async () => {
  if (!validateConnFields()) return;
  const btn = $("btnValidate");
  loading(btn, true, "Validating");
  $("identity").textContent = "";
  try {
    const r = await postJSON("/api/validate", creds());
    if (r.success) {
      $("identity").textContent = "\u2714 " + r.message;
      status("connection","Connected","ok");
      toast("Credentials valid");
    } else {
      status("connection","Validation failed","bad");
      $("identity").textContent = "";
      toast(r.message, false);
    }
  } catch (e) {
    toast("Cannot reach backend at "+ apiOrigin +" - is it running?", false);
  } finally {
    loading(btn, false);
  }
});

$("mainForm").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  if (!validateAll()) { revealInvalid(); return; }
  const btn = $("btnApply");
  loading(btn, true, "Applying");
  try {
    const body = {
      ...creds(),
      bucketName: $("bucketName").value.trim(),
      iamUser: $("iamUser").value.trim(),
      existingKeyArn: $("existingKeyArn").value.trim(),
      createUserIfMissing: $("createUserIfMissing").checked,
    };
    const r = await postJSON("/api/apply", body);
    renderResult(r);
    status("encryption",r.success?"Applied":"Check result",r.success?"ok":"bad");
    presentResult();
    if (r.keyArn) $("existingKeyArn").value = r.keyArn; // reuse on re-run/upload
    toast(r.success ? "Encryption applied" : "Applied with errors", r.success);
  } catch (e) {
    toast("Cannot reach backend at "+ apiOrigin +" - is it running?", false);
  } finally {
    loading(btn, false);
  }
});

$("btnVerify").addEventListener("click", async () => {
  if (!validateAll()) { revealInvalid(); return; }
  const btn = $("btnVerify");
  loading(btn, true, "Verifying");
  try {
    const body = { ...creds(), bucketName: $("bucketName").value.trim() };
    const r = await postJSON("/api/verify", body);
    if (r.message && !r.checks) { toast(r.message, false); return; }
    renderChecks(r);
    for(const [key,card] of [["encryption","encryption"],["policy","policy"]]){const c=r.checks?.[key];status(card,c?(c.ok?"Verified":"Check failed"):"Unverified",c?(c.ok?"ok":"bad"):"");}
    presentResult();
    toast(r.success ? "All checks passed" : "Some checks failed", r.success);
  } catch (e) {
    toast("Cannot reach backend at "+ apiOrigin +" - is it running?", false);
  } finally {
    loading(btn, false);
  }
});

$("btnUpload").addEventListener("click", async () => {
  if (!validateAll()) { revealInvalid(); return; }
  const file = $("fileInput").files[0];
  if (!file) { toast("Choose a file first", false); return; }
  const btn = $("btnUpload");
  loading(btn, true, "Uploading");
  try {
    const fd = new FormData();
    const c = creds();
    fd.append("accessKeyId", c.accessKeyId);
    fd.append("secretAccessKey", c.secretAccessKey);
    fd.append("region", c.region);
    fd.append("bucketName", $("bucketName").value.trim());
    fd.append("keyArn", $("existingKeyArn").value.trim());
    fd.append("file", file);
    const res = await fetch(apiOrigin + "/api/upload", { method: "POST", body: fd });
    const r = await res.json();
    const out = $("uploadOut");
    if (r.result) {
      out.textContent =
        "key:                 " + r.result.key + "\n" +
        "size (bytes):        " + r.result.size + "\n" +
        "serverSideEncryption:" + r.result.serverSideEncryption + "\n" +
        "kmsKeyId:            " + (r.result.kmsKeyId || "-") + "\n" +
        "encryptedAtRest:     " + r.result.encryptedAtRest;
    } else {
      out.textContent = r.message || "Upload failed.";
    }
    status("upload",r.success?"Upload verified":"Upload failed",r.success?"ok":"bad");
    toast(r.success ? "Uploaded & encrypted at rest" : (r.message || "Upload failed"), r.success);
  } catch (e) {
    toast("Cannot reach backend at "+ apiOrigin +" - is it running?", false);
  } finally {
    loading(btn, false);
  }
});

// ---- rendering ------------------------------------------------------------
function renderResult(r) {
  $("results").classList.remove("hidden");
  const msg = $("resultMsg");
  msg.className = "result-msg " + (r.success ? "ok" : "bad");
  msg.textContent = r.message || (r.success ? "Success" : "Failed");
  const list = $("stepList");
  list.innerHTML = "";
  (r.steps || []).forEach((s) => {
    const li = document.createElement("li");
    const ok = s.status === "success";
    li.innerHTML =
      `<span class="badge ${ok ? "ok" : "bad"}">${ok ? "PASS" : "FAIL"}</span>` +
      `<span><b>${escapeHtml(s.name)}</b> - ${escapeHtml(s.detail || "")}</span>`;
    list.appendChild(li);
  });
  $("keyOut").textContent = r.keyArn
    ? `account: ${r.account}\nregion:  ${r.region}\nbucket:  ${r.bucket}\nkeyArn:  ${r.keyArn}`
    : "";
}

function renderChecks(r) {
  $("results").classList.remove("hidden");
  const msg = $("resultMsg");
  msg.className = "result-msg " + (r.success ? "ok" : "bad");
  msg.textContent = r.success ? "Verification passed" : "Verification found issues";
  const list = $("stepList");
  list.innerHTML = "";
  Object.entries(r.checks || {}).forEach(([name, c]) => {
    const li = document.createElement("li");
    li.innerHTML =
      `<span class="badge ${c.ok ? "ok" : "bad"}">${c.ok ? "PASS" : "FAIL"}</span>` +
      `<span><b>${escapeHtml(name)}</b> - ${escapeHtml(c.detail || "")}</span>`;
    list.appendChild(li);
  });
  $("keyOut").textContent = `region: ${r.region}\nbucket: ${r.bucket}`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

// Property cards share the existing form, so switching panels preserves the user's inputs.
const titles = {connection:'AWS connection',bucket:'Target bucket',policy:'Bucket policy',encryption:'Default encryption',upload:'Encrypted uploads'};
const dialog = $('settings');
let currentPane = '';
function openPane(name) {
  currentPane = name;
  $('dialog-title').textContent = titles[name];
  dialog.querySelectorAll('[data-pane]').forEach(p => p.hidden = p.dataset.pane !== name);
  $('apply-target').textContent = $('bucketName').value.trim() || 'your target bucket';
  dialog.append($('toast'));
  if (!dialog.open) dialog.showModal();
  dialog.querySelector('[data-pane]:not([hidden]) input, [data-pane]:not([hidden]) button')?.focus();
}
dialog.addEventListener('close', () => { document.body.append($('toast')); currentPane=''; });
$('close').onclick = () => dialog.close();
document.querySelectorAll('[data-open]').forEach(b => b.onclick = () => openPane(b.dataset.open));
const tabs = [...document.querySelectorAll('[role=tab]')];
function selectTab(name) {
  tabs.forEach(b => {const active=b.id==='tab-'+name;b.setAttribute('aria-selected',String(active));b.tabIndex=active?0:-1;});
  $('workspace').setAttribute('aria-labelledby','tab-'+name);
  document.querySelectorAll('.property').forEach(c => {
    c.hidden = !(name==='properties' || (name==='permissions' && ['card-bucket','card-policy'].includes(c.id)) || (name==='uploads' && c.id==='card-upload'));
  });
  $('overview').hidden = name!=='overview';
  $('verification').hidden = name!=='verification';
  $('results').hidden = name!=='verification';
  refreshTarget();
}
tabs.forEach((b,i) => {
  b.onclick = () => selectTab(b.id.slice(4));
  b.onkeydown = e => {
    const next={ArrowLeft:(i+4)%5,ArrowRight:(i+1)%5,Home:0,End:4}[e.key];
    if(next!==undefined){e.preventDefault();tabs[next].click();tabs[next].focus();}
  };
});
$('home-link').onclick = () => selectTab('overview');
$('view-checks').onclick = () => { dialog.close();selectTab('verification');$('btnVerify').focus(); };
function status(name,text,state='') {
  const n=$('status-'+name);n.textContent=text;n.parentElement.dataset.state=state;
}
function refreshTarget() {
  const bucket=$('bucketName').value.trim(),region=$('region').value.trim();
  $('bucket-title').textContent=bucket||'Bucket configuration';
  $('header-region').textContent=region||'Region unset';
  $('overview-region').textContent=region||'Unset';
  $('overview-bucket').textContent=bucket||'No bucket selected';
  $('overview-encryption').textContent=$('status-encryption').textContent;
}
function clearObservations(){
  $('results').classList.add('hidden');$('uploadOut').textContent='';
  status('policy','Unverified');status('encryption','Unverified');status('upload','No upload yet');
}
for(const id of ['region','accessKeyId','secretAccessKey','bucketName']){
  $(id).addEventListener('input',()=>{
    clearObservations();
    if(id!=='bucketName'){status('connection','Disconnected');$('identity').textContent='';}
    const b=$('bucketName').value.trim();status('bucket',BUCKET_RE.test(b)?'Target selected':'No bucket selected');
    refreshTarget();
  });
}
$('save-target').onclick=()=>{
  const b=$('bucketName').value.trim();
  if(!BUCKET_RE.test(b)){setErr('bucketName','Enter a valid bucket name');$('bucketName').focus();return;}
  setErr('bucketName','');status('bucket','Target selected');refreshTarget();dialog.close();
};
$('mainForm').addEventListener('keydown',e=>{
  if(e.key!=='Enter'||e.target.tagName!=='INPUT'||currentPane==='encryption')return;
  e.preventDefault();
  if(currentPane==='connection')$('btnValidate').click();
  if(currentPane==='bucket')$('save-target').click();
});
function presentResult(){
  if(dialog.open)dialog.close();
  selectTab('verification');
  $('results').hidden=false;$('results').scrollIntoView({block:'nearest'});
}
function revealInvalid(){
  const field=document.querySelector('.err:not(:empty)')?.dataset.for;
  if(field){openPane(field==='bucketName'?'bucket':'connection');$(field).focus();}
}
selectTab('properties');

// The local preview reads the stylesheet changed by the dashboard's existing theme endpoint.
if(location.port==='8091'){
  let checking=false;
  async function refreshAccent(){
    if(checking||document.hidden)return;
    checking=true;
    try{
      const r=await fetch('styles.css',{cache:'no-store'});
      if(!r.ok)return;
      const brand=(await r.text()).match(/--brand:\s*(#[0-9a-f]{6})/i)?.[1];
      if(brand && getComputedStyle(document.documentElement).getPropertyValue('--brand').trim()!==brand){
        document.querySelector('link[rel=stylesheet]').href='styles.css?t='+Date.now();
      }
    }catch{}finally{checking=false;}
  }
  window.addEventListener('focus',refreshAccent);
  document.addEventListener('visibilitychange',refreshAccent);
  setInterval(refreshAccent,3000);
}

