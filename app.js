'use strict';
const $ = (id) => document.getElementById(id);
const SEV_AR = {critical:'خطير جدًا', high:'خطير', medium:'متوسط', low:'منخفض', info:'ملاحظة'};
const SEV_CLS = {critical:'crit', high:'high', medium:'med', low:'low', info:'info'};

function hostOf(v){
  try{
    let s = (v || '').trim();
    if(!/^https?:\/\//i.test(s)) s = 'https://' + s;
    return new URL(s).hostname.replace(/^www\./i, '').toLowerCase();
  }catch(e){ return ''; }
}

/* ---------- القفل على مستوى التطبيق ---------- */
(function(){
  const c = $('code');
  if (c){
    const l = document.querySelector('label[for="code"]');
    if (l) l.style.display = 'none';
    c.style.display = 'none';
  }
})();

/* ---------- تثبيت التطبيق ---------- */
let installEvent = null;
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  installEvent = e;
  $('installBtn').hidden = false;
});
$('installBtn').addEventListener('click', async () => {
  if (!installEvent) return;
  installEvent.prompt();
  await installEvent.userChoice.catch(() => {});
  installEvent = null;
  $('installBtn').hidden = true;
});

/* ---------- تعبئة النطاق تلقائيًا ---------- */
$('url').addEventListener('input', () => {
  const h = hostOf($('url').value);
  if (h && !$('confirm').dataset.touched) $('confirm').value = h;
});
$('confirm').addEventListener('input', () => { $('confirm').dataset.touched = '1'; });

/* ---------- خطوات التقدم ---------- */
const STEPS = ['بيبدأ الاتصال بالموقع','بيفحص الشهادة والتشفير','بيفحص ترويسات الحماية والكوكيز',
  'بينفذ طلبات GET فعلية لاختبار إتاحة بيانات API دون تسجيل دخول','بيدور على ملفات ومسارات مكشوفة','بيفحص سجلات البريد والدومين','بيجهز التقرير'];
let stepTimer = null;
function startSteps(){
  let i = 0;
  $('busyStep').textContent = STEPS[0];
  stepTimer = setInterval(() => { i = Math.min(i + 1, STEPS.length - 1); $('busyStep').textContent = STEPS[i]; }, 4500);
}
function stopSteps(){ if (stepTimer) clearInterval(stepTimer); stepTimer = null; }

/* ---------- الفحص ---------- */
$('go').addEventListener('click', run);
$('url').addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); });

async function run(){
  const url = $('url').value.trim();
  const confirm = $('confirm').value.trim();
  const own = $('own').checked;
  clearError();

  if (!url) return showError('اكتب عنوان الموقع الأول.');
  if (!own) return showError('لازم تأكد إن الموقع بتاعك أو معاك تصريح بفحصه.');
  if (!confirm) return showError('اكتب اسم النطاق في خانة التأكيد.');
  if (hostOf(confirm) !== hostOf(url)) return showError('اسم النطاق في خانة التأكيد مش مطابق للعنوان اللي فوق.');

  $('go').disabled = true;
  $('result').hidden = true;
  $('busy').hidden = false;
  startSteps();

  try{
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        url: url, confirm: confirm,
        label: $('label').value.trim()
      })
    });
    const data = await res.json().catch(() => ({ok:false, error:'رد غير مفهوم من السيرفر.'}));
    if (!res.ok || !data.ok){
      if (data && data.needs_verification) showProof(data);
      throw new Error(data.error || ('خطأ ' + res.status));
    }
    render(data);
    try{ localStorage.setItem('lastReport', JSON.stringify({url, at: Date.now(), id: data.report_id})); }catch(e){}
  }catch(err){
    showError(err.message || 'حصلت مشكلة أثناء الفحص.');
  }finally{
    stopSteps();
    $('busy').hidden = true;
    $('go').disabled = false;
  }
}

/* ---------- إثبات ملكية النطاق بسجل DNS ---------- */
$('verifyBtn').addEventListener('click', verifyOwnership);

async function verifyOwnership(){
  const url = $('url').value.trim();
  clearError();
  if (!url) return showError('اكتب عنوان الموقع الأول.');
  const btn = $('verifyBtn');
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = 'بيدور على السجل…';
  try{
    const res = await fetch('/api/verify', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url: url})
    });
    const d = await res.json().catch(() => ({ok:false, error:'رد غير مفهوم من السيرفر.'}));
    if (!res.ok || !d.ok) throw new Error(d.error || ('خطأ ' + res.status));
    showProof(d);
  }catch(err){
    showError(err.message || 'مش عارف أجيب سجل DNS دلوقتي. جرّب تاني.');
  }finally{
    btn.disabled = false;
    btn.textContent = old;
  }
}

function showProof(d){
  if (!d || !d.record_name) return;
  $('recName').textContent = d.record_name;
  $('recVal').textContent = d.record_value;
  $('proofOut').hidden = false;
  const st = $('proofState');
  if (d.verified){
    st.textContent = '✔ السجل موجود ومطابق — ملكية النطاق ' + d.domain + ' متأكدة. تقدر تبدأ الفحص.';
    st.className = 'hint okmsg';
  } else {
    st.textContent = 'لسه مش لاقي السجل' + (d.dns_error ? ' (خطأ في قراءة DNS: ' + d.dns_error + ')' : '') +
      '. ضيفه عند مزود الدومين، واستنى من دقيقة لخمسة لحد ما ينتشر، وبعدها اضغط الزرار تاني.';
    st.className = 'hint warnmsg';
  }
  try{ $('proofOut').scrollIntoView({behavior:'smooth', block:'nearest'}); }catch(e){}
}

function showError(msg){
  let box = $('formCard').querySelector('.err');
  if (!box){ box = document.createElement('div'); box.className = 'err'; $('formCard').appendChild(box); }
  box.textContent = msg;
  box.scrollIntoView({behavior:'smooth', block:'center'});
}
function clearError(){
  const box = $('formCard').querySelector('.err');
  if (box) box.remove();
}

function render(d){
  $('result').hidden = false;
  $('formCard').hidden = true;
  $('score').textContent = d.score;
  const gc = d.score < 40 ? '#b3261e' : d.score < 60 ? '#d9480f' : d.score < 75 ? '#b45309' : d.score < 90 ? '#0b7285' : '#2f9e44';
  $('gauge').style.setProperty('--p', d.score);
  $('gauge').style.setProperty('--gc', gc);
  $('grade').textContent = 'التقدير: ' + d.grade;
  let c = d.counts;
  if (!c || !Object.keys(c).length){
    c = {critical:0, high:0, medium:0, low:0, info:0};
    (d.findings || []).forEach((f) => { if (c[f.severity] !== undefined) c[f.severity]++; });
  }
  $('verdict').textContent = c.critical ? 'في مشاكل خطيرة محتاجة تدخل فورًا.'
    : (c.high ? 'في مشاكل مهمة لازم تتصلح.' : ((c.medium || c.low) ? 'الوضع كويس، وفي تحسينات بسيطة.' : 'مفيش مشاكل ملحوظة.'));
  $('scanned').textContent = (d.meta && d.meta.label ? d.meta.label + ' — ' : '') +
    'عدد الطلبات: ' + ((d.meta && d.meta.requests) || 0);

  const chips = $('chips');
  chips.innerHTML = '';
  ['critical','high','medium','low','info'].forEach((s) => {
    if (c[s]) chips.insertAdjacentHTML('beforeend',
      `<span class="chip ${SEV_CLS[s]}">${SEV_AR[s]}: ${c[s]}</span>`);
  });
  if (d.passes && d.passes.length) chips.insertAdjacentHTML('beforeend',
    `<span class="chip ok">نقاط سليمة: ${d.passes.length}</span>`);

  if (d.report_html){
    try{
      const blob = new Blob([d.report_html], {type:'text/html;charset=utf-8'});
      $('fullReport').href = URL.createObjectURL(blob);
      $('fullReport').setAttribute('download', 'report-' + (d.meta && d.meta.host ? d.meta.host : 'site') + '.html');
    }catch(e){ $('fullReport').href = d.report_url || '#'; }
  } else {
    $('fullReport').href = d.report_url || '#';
  }

  const box = $('findings');
  box.innerHTML = '';
  (d.findings || []).forEach((f, i) => {
    const el = document.createElement('article');
    el.className = 'f ' + SEV_CLS[f.severity];
    el.innerHTML = `
      <div class="head"><h3>${i+1}. ${esc(f.title)}</h3>
        <span class="tag ${SEV_CLS[f.severity]}">${SEV_AR[f.severity]}</span></div>
      <details><summary>ليه ده مهم وإزاي يتصلح</summary>
        <p><b>ليه:</b> ${esc(f.why)}</p>
        <p><b>إزاي تتصلح:</b></p><pre>${esc(f.fix)}</pre>
        <details><summary>اللي لقيناه بالظبط</summary><pre>${esc(f.evidence)}</pre></details>
      </details>`;
    box.appendChild(el);
  });
  $('findTitle').textContent = 'الملاحظات (' + (d.findings || []).length + ')';
  $('findTitle').hidden = !(d.findings || []).length;

  const pbox = $('passes');
  pbox.innerHTML = '';
  (d.passes || []).forEach((p) => {
    const li = document.createElement('li');
    li.innerHTML = `<b>${esc(p.title)} ✔</b><span>${esc(p.detail)}</span>`;
    pbox.appendChild(li);
  });
  if (!(d.passes || []).length) pbox.innerHTML = '<p class="hint">مفيش نقاط سليمة تتسجل في الفحص ده.</p>';
  pbox.classList.add('passList');

  $('result').scrollIntoView({behavior:'smooth', block:'start'});
}

$('again').addEventListener('click', () => {
  $('result').hidden = true;
  $('formCard').hidden = false;
  $('url').value = '';
  $('confirm').value = '';
  $('confirm').dataset.touched = '';
  $('own').checked = false;
  $('proofOut').hidden = true;
  $('formCard').scrollIntoView({behavior:'smooth', block:'start'});
});

function esc(s){
  return String(s == null ? '' : s).replace(/[&<>"']/g, (m) =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

/* ---------- service worker ---------- */
if ('serviceWorker' in navigator){
  window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
}
