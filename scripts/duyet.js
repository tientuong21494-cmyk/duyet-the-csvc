// Tự duyệt thẻ "Chờ duyệt" trong Base báo hỏng CSVC theo luật (không dùng AI).
// Đạt luật → "Duyệt_Team nội bộ" + hỏi NV CSVC ai sửa. Chỉ có video → Không duyệt + nhắn SM lên lại thẻ có ảnh. Thiếu thông tin → báo Tường.
// Env: LARK_APP_ID, LARK_APP_SECRET, STATE_KEY, DUYET_CFG (JSON), tùy chọn SEED_REFRESH_TOKEN (lần đầu), DRY=1.
// Không in nội dung thẻ ra log (repo công khai).
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const LARK = 'https://open.larksuite.com/open-apis';
const DIR = path.join(__dirname, '..', '.duyet'), STATE = path.join(DIR, 'state.enc');
const DRY = process.env.DRY === '1';
const env = k => { const v = process.env[k]; if (!v) throw new Error('Thiếu biến ' + k); return v; };
const CFG = JSON.parse(env('DUYET_CFG')); // gồm mã Base thẻ (the.app, the.table), người nhận, bảng lưu tin – để trong secret
const APP = CFG.the.app, TBL = CFG.the.table;

// ---------- trạng thái (refresh token + thẻ đã xử lý), mã hóa ----------
const key = () => crypto.createHash('sha256').update(env('STATE_KEY')).digest();
function loadState() {
  if (!fs.existsSync(STATE)) return {};
  const j = JSON.parse(fs.readFileSync(STATE, 'utf8')), d = crypto.createDecipheriv('aes-256-gcm', key(), Buffer.from(j.iv, 'base64'));
  d.setAuthTag(Buffer.from(j.tag, 'base64'));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(j.ct, 'base64')), d.final()]).toString());
}
function saveState(s) {
  if (DRY) return;
  fs.mkdirSync(DIR, { recursive: true });
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const ct = Buffer.concat([c.update(JSON.stringify(s)), c.final()]);
  fs.writeFileSync(STATE, JSON.stringify({ iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), ct: ct.toString('base64') }));
}

async function post(url, body, tok) {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json; charset=utf-8', ...(tok ? { Authorization: 'Bearer ' + tok } : {}) }, body: JSON.stringify(body) });
  return r.json();
}
async function call(tok, p, opt = {}) {
  const r = await fetch(LARK + p, { ...opt, headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json; charset=utf-8' } });
  const j = await r.json(); if (j.code) throw new Error(p.split('?')[0] + ' → ' + j.code + ' ' + j.msg); return j.data;
}

// ---------- luật kiểm tra ----------
const txt = v => v == null ? '' : Array.isArray(v) ? v.map(txt).join('') : typeof v === 'object' ? (v.value !== undefined ? txt(v.value) : v.text || v.name || '') : String(v);
const BAT_BUOC = ['Salon', 'Nhóm thiết bị', 'Tên thiết bị', 'Tầng', 'Khu vực', 'Mô tả sơ bộ', '(A) Mức độ ảnh hưởng'];
function moTaThat(s) { // bỏ phần mẫu của form, còn lại phải có nội dung
  return String(s || '').normalize('NFC').replace(/\(bắt buộc\)/gi, ' ').replace(/số lượng|đơn vị|yêu cầu của sm/gi, ' ')
    .replace(/[-:.,()\s\d]+/g, ' ').trim();
}
function kiemTra(f) {
  const thieu = BAT_BUOC.filter(k => !txt(f[k]).trim());
  const mt = moTaThat(txt(f['Mô tả chi tiết']));
  if (mt.replace(/\s/g, '').length < 3) thieu.push('Mô tả chi tiết (chỉ có mẫu, chưa ghi yêu cầu)');
  const tep = f['Ảnh chụp thiết bị lỗi'] || [];
  const anh = tep.filter(a => /^image\//.test(a.type || '')), vid = tep.filter(a => /^video\//.test(a.type || ''));
  if (!anh.length && vid.length) return { kq: 'video' };
  if (!anh.length) thieu.push('Ảnh thiết bị lỗi');
  return thieu.length ? { kq: 'thieu', thieu } : { kq: 'dat' };
}

(async () => {
  const S = loadState(); S.da = S.da || {};
  // token người dùng (Base thuộc tổ chức ngoài → chỉ user token đọc/ghi được)
  const app = await post(LARK + '/auth/v3/app_access_token/internal', { app_id: env('LARK_APP_ID'), app_secret: env('LARK_APP_SECRET') });
  let U = process.env.USER_TOKEN; // chỉ dùng khi thử ở máy (không xoay vòng refresh token)
  if (!U) {
    const rt = S.refresh_token || process.env.SEED_REFRESH_TOKEN; // seed chỉ dùng lần đầu
    if (!rt) throw new Error('Chưa có refresh token – đặt SEED_REFRESH_TOKEN');
    const j = await post(LARK + '/authen/v1/oidc/refresh_access_token', { grant_type: 'refresh_token', refresh_token: rt }, app.app_access_token);
    if (j.code) throw new Error('Làm mới token: ' + j.code + ' ' + j.msg);
    S.refresh_token = j.data.refresh_token; saveState(S);
    U = j.data.access_token;
  }
  const tt = await post(LARK + '/auth/v3/tenant_access_token/internal', { app_id: env('LARK_APP_ID'), app_secret: env('LARK_APP_SECRET') });
  const T = tt.tenant_access_token;
  // lên thẻ hộ (Tường yêu cầu qua Claude, đồng ý 04/12/2026): tạo bản ghi với các trường trong LEN_THE; không in nội dung ra log
  if (process.env.LEN_THE && process.env.LEN_THE.trim()) {
    const fields = JSON.parse(process.env.LEN_THE), N = s => String(s).normalize('NFC').trim().toLowerCase();
    // khớp giá trị ô chọn với đúng tên lựa chọn trong Base (khác dạng Unicode / khoảng trắng → Base báo SingleSelectFieldConvFail)
    const fl = await call(U, `/bitable/v1/apps/${APP}/tables/${TBL}/fields?page_size=100`);
    for (const k of Object.keys(fields)) if (!(fl.items || []).some(f => f.field_name === k)) {
      const f = (fl.items || []).find(x => N(x.field_name) === N(k)); if (!f) throw new Error('Lên thẻ hộ: không có trường "' + k + '"'); fields[f.field_name] = fields[k]; delete fields[k];
    }
    for (const f of fl.items || []) if (f.type === 3 && fields[f.field_name] !== undefined) {
      const o = ((f.property || {}).options || []).find(x => N(x.name) === N(fields[f.field_name]));
      if (!o) throw new Error('Lên thẻ hộ: không có lựa chọn phù hợp ở trường "' + f.field_name + '"');
      fields[f.field_name] = o.name;
    }
    if (!DRY) {
      // tạo thẻ với các trường chữ trước, rồi ghi từng ô chọn riêng → ô nào Base không nhận thì bỏ qua và báo tên trường (không in giá trị)
      const R = `/bitable/v1/apps/${APP}/tables/${TBL}/records`, loai = {}; (fl.items || []).forEach(f => { loai[f.field_name] = f.type; });
      const dau = {}, sau = [];
      for (const k of Object.keys(fields)) if (loai[k] === 3) sau.push(k); else dau[k] = fields[k];
      const d = await call(U, R, { method: 'POST', body: JSON.stringify({ fields: dau }) }), rid = d.record && d.record.record_id;
      console.log('Lên thẻ hộ: đã tạo bản ghi', rid);
      for (const k of sau) {
        try { await call(U, R + '/' + rid, { method: 'PUT', body: JSON.stringify({ fields: { [k]: fields[k] } }) }); console.log('  ghi', k, ': ok'); }
        catch (e) { console.log('  ghi', k, ': LỖI', String(e.message).replace(/\/apps\/[^/]+/, '/apps/…').split('→').pop().trim()); }
      }
    }
  }

  async function nhan(to, text, ma) {
    if (DRY) { console.log('[DRY] nhắn', (CFG.people[to] || {}).ten || 'SM', '|', ma); return true; }
    let loi = '';
    try { await call(T, '/im/v1/messages?receive_id_type=open_id', { method: 'POST', body: JSON.stringify({ receive_id: to, msg_type: 'text', content: JSON.stringify({ text }) }) }); }
    catch (e) { loi = e.message; }
    if (CFG.log) { try { await call(T, `/bitable/v1/apps/${CFG.log.app}/tables/${CFG.log.table}/records`, { method: 'POST', body: JSON.stringify({ fields: { 'Nội dung': text, 'Thời gian': Date.now(), 'Người nhận': (CFG.people[to] || {}).ten || to, 'Mã sự cố': ma, 'Kết quả': loi ? 'Lỗi: ' + loi : 'Đã gửi' } }) }); } catch (e) { console.log('Không lưu được tin:', e.message); } }
    if (loi) console.log('Lỗi gửi tin:', loi.slice(0, 120));
    return !loi;
  }

  const items = [];
  let pt = '';
  do {
    const d = await call(U, `/bitable/v1/apps/${APP}/tables/${TBL}/records/search?page_size=100${pt ? '&page_token=' + pt : ''}`, { method: 'POST', body: JSON.stringify({ filter: { conjunction: 'and', conditions: [{ field_name: 'Trạng thái duyệt', operator: 'is', value: ['Chờ duyệt'] }] } }) });
    items.push(...(d.items || [])); pt = d.has_more ? d.page_token : '';
  } while (pt);

  const hoiNV = {}, baoToi = [];
  let nDuyet = 0, nVideo = 0, nThieu = 0;
  for (const it of items) {
    const f = it.fields, id = it.record_id, ma = txt(f['Mã phiếu']);
    const ck = kiemTra(f), nv = (f['Nhân viên CSVC'] && (f['Nhân viên CSVC'].value || f['Nhân viên CSVC'])) || [], nvId = nv[0] && nv[0].id;
    const sm = (f['SM'] && (f['SM'].value || f['SM'])) || [], smId = sm[0] && sm[0].id;
    const dong = `${ma} – ${txt(f['Salon'])} – ${txt(f['Nhóm thiết bị'])}/${txt(f['Tên thiết bị'])} – ${txt(f['Khu vực'])}, ${txt(f['Tầng'])}: ${moTaThat(txt(f['Mô tả chi tiết'])).slice(0, 80)}`;
    if (ck.kq === 'dat') {
      if (!DRY) await call(U, `/bitable/v1/apps/${APP}/tables/${TBL}/records/${id}`, { method: 'PUT', body: JSON.stringify({ fields: { 'Trạng thái duyệt': 'Duyệt_Team nội bộ' } }) });
      nDuyet++; S.da[id] = { kq: 'duyet', t: Date.now() };
      if (nvId) (hoiNV[nvId] = hoiNV[nvId] || []).push(dong); else baoToi.push(dong + ' (thẻ chưa có NV CSVC)');
    } else if (ck.kq === 'video') {
      nVideo++;
      if (!DRY) await call(U, `/bitable/v1/apps/${APP}/tables/${TBL}/records/${id}`, { method: 'PUT', body: JSON.stringify({ fields: { 'Trạng thái duyệt': 'Không duyệt' } }) });
      const text = `Chào bạn, thẻ CSVC ${dong} chỉ đính kèm video ở mục "Ảnh chụp thiết bị lỗi" nên CSVC chuyển sang KHÔNG DUYỆT. Bạn lên lại thẻ mới, đính kèm ẢNH chụp thiết bị lỗi (không dùng video) để CSVC duyệt và xử lý nhé. Cảm ơn bạn!`;
      const ok = smId ? await nhan(smId, text, ma) : false;
      S.da[id] = { kq: 'video', t: Date.now() };
      if (!ok) baoToi.push(dong + ' – chỉ có video, đã KHÔNG DUYỆT nhưng KHÔNG nhắn được SM (cần thêm SM vào phạm vi dùng app)');
    } else {
      nThieu++;
      const k = 'thieu:' + ck.thieu.join(',');
      if (S.da[id] && S.da[id].kq === k) continue;
      S.da[id] = { kq: k, t: Date.now() };
      baoToi.push(dong + ' – thiếu: ' + ck.thieu.join(', '));
    }
  }
  for (const nvId in hoiNV) {
    const p = CFG.people[nvId] || { xung: 'ban' }, em = p.xung === 'em';
    const ds = hoiNV[nvId].map(x => '- ' + x).join('\n');
    const text = em
      ? `Em ơi, anh vừa duyệt nội bộ ${hoiNV[nvId].length} thẻ:\n${ds}\nEm cho anh biết thẻ nào em tự sửa, thẻ nào thuê thợ ngoài, phương án và chi phí dự kiến nhé.`
      : `Chào bạn, mình vừa duyệt nội bộ ${hoiNV[nvId].length} thẻ:\n${ds}\nBạn cho mình biết thẻ nào bạn tự sửa, thẻ nào thuê thợ ngoài, phương án và chi phí dự kiến nhé.`;
    await nhan(nvId, text, hoiNV[nvId].map(x => x.split(' – ')[0]).join(', '));
  }
  if (baoToi.length && CFG.owner) await nhan(CFG.owner, 'Thẻ chưa tự duyệt được, cần anh xem:\n' + baoToi.map(x => '- ' + x).join('\n'), '');
  // dọn thẻ đã xử lý quá 60 ngày
  for (const id in S.da) if (Date.now() - S.da[id].t > 60 * 864e5) delete S.da[id];
  saveState(S);
  console.log(`Xong: chờ duyệt ${items.length} | đã duyệt ${nDuyet} | chỉ có video ${nVideo} | thiếu thông tin ${nThieu}`);
})().catch(e => { console.error('LỖI', String(e.message).replace(/\/apps\/[^/]+/g, '/apps/…').replace(/\/tables\/[^/]+/g, '/tables/…')); process.exit(1); });
