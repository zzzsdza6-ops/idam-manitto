const { onCall, HttpsError } = require('firebase-functions/v2/https');
const { setGlobalOptions } = require('firebase-functions/v2');
const admin = require('firebase-admin');
const crypto = require('crypto');

admin.initializeApp();
setGlobalOptions({ region: 'asia-northeast3', maxInstances: 10 });
const db = admin.firestore();
const auth = admin.auth();
const PEOPLE = ['성준호','양이준','한여운','류건하','석시원','표건','강도윤','백해인','강유현','장조은','한겨울'];
const stateRef = db.collection('private').doc('drawState');
const accountRef = name => db.collection('privateAccounts').doc(Buffer.from(name,'utf8').toString('base64url'));
const inboxRef = name => db.collection('privateInbox').doc(Buffer.from(name,'utf8').toString('base64url')).collection('messages');
function fail(code, message) { throw new HttpsError(code, message); }
function validName(name) { return typeof name === 'string' && PEOPLE.includes(name); }
function validPin(pin) { return typeof pin === 'string' && /^\d{4}$/.test(pin); }
function hashPin(pin, salt) { return crypto.scryptSync(pin, salt, 64).toString('hex'); }
function uidFor(name) { return 'manitto_' + crypto.createHash('sha256').update(name).digest('hex').slice(0,32); }
function requireUser(request) { if (!request.auth || !validName(request.auth.token.name)) fail('unauthenticated','로그인이 필요합니다.'); return request.auth.token.name; }
function canComplete(givers, recipients) {
  const matched = new Map();
  function visit(giver, seen) {
    for (const recipient of recipients) {
      if (recipient === giver || seen.has(recipient)) continue;
      seen.add(recipient);
      if (!matched.has(recipient) || visit(matched.get(recipient), seen)) { matched.set(recipient, giver); return true; }
    }
    return false;
  }
  return givers.every(g => visit(g, new Set()));
}

exports.registerAccount = onCall(async request => {
  const { name, pin } = request.data || {};
  if (!validName(name) || !validPin(pin)) fail('invalid-argument','이름과 숫자 4자리 비밀번호를 확인해 주세요.');
  const ref = accountRef(name), salt = crypto.randomBytes(16).toString('hex');
  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);
    if (snap.exists) fail('already-exists','이미 등록된 이름입니다.');
    tx.create(ref, { name, salt, pinHash: hashPin(pin,salt), createdAt: admin.firestore.FieldValue.serverTimestamp() });
  });
  const uid = uidFor(name);
  try { await auth.getUser(uid); } catch (_) { await auth.createUser({ uid, displayName: name }); }
  const token = await auth.createCustomToken(uid, { name });
  return { token };
});

exports.loginAccount = onCall(async request => {
  const { name, pin } = request.data || {};
  if (!validName(name) || !validPin(pin)) fail('invalid-argument','이름과 숫자 4자리를 확인해 주세요.');
  const snap = await accountRef(name).get();
  if (!snap.exists) fail('not-found','등록된 계정을 찾을 수 없습니다.');
  const data = snap.data();
  const actual = Buffer.from(hashPin(pin,data.salt),'hex');
  const expected = Buffer.from(data.pinHash,'hex');
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual,expected)) fail('permission-denied','비밀번호가 올바르지 않습니다.');
  const token = await auth.createCustomToken(uidFor(name), { name });
  return { token };
});

exports.drawManitto = onCall(async request => {
  const name = requireUser(request);
  await db.runTransaction(async tx => {
    const snap = await tx.get(stateRef);
    const state = snap.exists ? snap.data() : { assignments: {}, startedAt: null };
    const assignments = state.assignments || {};
    if (assignments[name]) fail('already-exists','이미 추첨을 완료했습니다.');
    const used = new Set(Object.values(assignments));
    const givers = PEOPLE.filter(p => p !== name && !assignments[p]);
    const recipients = PEOPLE.filter(p => p !== name && !used.has(p));
    const candidates = recipients.filter(candidate => {
      const nextGivers = givers.filter(p => p !== name);
      const nextRecipients = recipients.filter(p => p !== candidate);
      return canComplete(nextGivers,nextRecipients);
    });
    if (!candidates.length) fail('failed-precondition','추첨 가능한 대상이 없습니다. 운영자에게 문의해 주세요.');
    const target = candidates[crypto.randomInt(candidates.length)];
    assignments[name] = target;
    tx.set(stateRef,{ assignments, startedAt: state.startedAt || admin.firestore.Timestamp.now() });
  });
  return { ok: true };
});

exports.getDashboard = onCall(async request => {
  const name = requireUser(request);
  const snap = await stateRef.get();
  const state = snap.exists ? snap.data() : { assignments: {}, startedAt: null };
  const assignments = state.assignments || {};
  const startedAt = state.startedAt;
  const elapsed = startedAt ? Date.now() - startedAt.toMillis() : -1;
  const missionFinished = elapsed >= 72*60*60*1000;
  const missionDay = elapsed < 0 || missionFinished ? 0 : Math.floor(elapsed/(24*60*60*1000))+1;
  const allDrawn = Object.keys(assignments).length === PEOPLE.length;
  const target = assignments[name] || null;
  let incoming = null;
  if (missionFinished && allDrawn) incoming = Object.keys(assignments).find(giver => assignments[giver] === name) || null;
  const messagesSnap = await inboxRef(name).orderBy('createdAt','asc').get();
  const messages = messagesSnap.docs.map(doc => ({ id: doc.id, body: doc.data().body || '', createdAt: doc.data().createdAt ? doc.data().createdAt.toMillis() : null }));
  let missionSent = false;
  if (missionDay && target) { const sent = await inboxRef(target).where('senderUid','==',request.auth.uid).where('missionDay','==',missionDay).limit(1).get(); missionSent = !sent.empty; }
  return { name, target, incoming, allDrawn, revealAt: startedAt ? startedAt.toMillis()+72*60*60*1000 : null, missionFinished, messages, missionDay, missionSent };
});

exports.sendMessage = onCall(async request => {
  const name = requireUser(request); const body = String((request.data||{}).body||'').trim();
  if (!body || body.length > 200) fail('invalid-argument','메시지는 1~200자로 작성해 주세요.');
  const snap = await stateRef.get(); const target = snap.exists ? (snap.data().assignments||{})[name] : null;
  if (!target) fail('failed-precondition','먼저 마니또를 추첨해 주세요.');
  await inboxRef(target).add({ body, senderUid: request.auth.uid, createdAt: admin.firestore.FieldValue.serverTimestamp(), type:'message' });
  return { ok:true };
});

exports.sendMission = onCall(async request => {
  const name = requireUser(request); const body = String((request.data||{}).body||'').trim();
  if (body.length < 20 || body.length > 500) fail('invalid-argument','미션은 20~500자로 작성해 주세요.');
  const snap = await stateRef.get(); const state = snap.exists ? snap.data() : {};
  const target = (state.assignments||{})[name];
  if (!target || !state.startedAt) fail('failed-precondition','먼저 마니또를 추첨해 주세요.');
  const day = Math.floor((Date.now()-state.startedAt.toMillis())/(24*60*60*1000))+1;
  if (day < 1 || day > 3) fail('failed-precondition','미션 기간이 종료되었습니다.');
  const ref = inboxRef(target); const existing = await ref.where('senderUid','==',request.auth.uid).where('missionDay','==',day).limit(1).get();
  if (!existing.empty) fail('already-exists','오늘의 미션은 이미 제출했습니다.');
  await ref.add({ body, senderUid: request.auth.uid, missionDay:day, createdAt:admin.firestore.FieldValue.serverTimestamp(), type:'mission' });
  return { ok:true };
});
