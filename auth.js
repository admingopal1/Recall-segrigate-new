import { initializeApp } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-app.js";
import { getAuth, onAuthStateChanged, signInWithEmailAndPassword, createUserWithEmailAndPassword, signOut, sendPasswordResetEmail, sendEmailVerification, RecaptchaVerifier, signInWithPhoneNumber } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-auth.js";
import { getFirestore, doc, getDoc, setDoc, updateDoc, writeBatch, collection, getDocs } from "https://www.gstatic.com/firebasejs/10.8.0/firebase-firestore.js";

const cfg = {
  apiKey: "AIzaSyBOWKaefSM270yIHR0CD20PwYuovEZF-GI", authDomain: "docketscanner.firebaseapp.com",
  projectId: "docketscanner", storageBucket: "docketscanner.firebasestorage.app",
  messagingSenderId: "867116333853", appId: "1:867116333853:web:e2e068020da5180af87ff4"
};
export const app = initializeApp(cfg);
export const auth = getAuth(app);
export const db = getFirestore(app);
export { onAuthStateChanged, doc, getDoc };

export const login = (email, pw) => signInWithEmailAndPassword(auth, email, pw);
export const resetPw = email => sendPasswordResetEmail(auth, email);
export const logout = async () => { await signOut(auth); location.href = 'login.html'; };
export const makeVerifier = () => new RecaptchaVerifier(auth, 'recaptcha', { size: 'invisible' });
export const sendOtp = (num, v) => signInWithPhoneNumber(auth, num, v);
export const signupEmail = async (email, pw) => { const c = await createUserWithEmailAndPassword(auth, email, pw); await sendEmailVerification(c.user); await signOut(auth); };
export const createAccount = (email, pw) => createUserWithEmailAndPassword(auth, email, pw);
export const bootstrapDone = async () => (await getDoc(doc(db, 'meta', 'bootstrap'))).exists();

// Loads the user profile; the very first account ever becomes admin.
async function loadProfile(u) {
  const ref = doc(db, 'users', u.uid), snap = await getDoc(ref);
  if (snap.exists()) return snap.data();
  if (await bootstrapDone()) {
    // self sign-up: only after phone OTP or verified email; waits for admin approval
    if (!u.phoneNumber && !u.emailVerified) return { unverified: true };
    const sp = { email: u.email || '', phone: u.phoneNumber || '', name: localStorage.getItem('signupName') || (u.email || u.phoneNumber).split('@')[0], role: 'operator', active: false };
    await setDoc(ref, sp); localStorage.removeItem('signupName'); return sp;
  }
  const p = { email: u.email || '', phone: u.phoneNumber || '', name: (u.email || u.phoneNumber || 'admin').split('@')[0], role: 'admin', active: true };
  const b = writeBatch(db); b.set(ref, p); b.set(doc(db, 'meta', 'bootstrap'), { by: u.uid }); await b.commit();
  return p;
}

// Every protected page calls this. Redirects to login.html if not allowed.
export function guard() {
  return new Promise(resolve => {
    const off = onAuthStateChanged(auth, async u => {
      off();
      if (!u) return location.replace('login.html');
      let p = null; try { p = await loadProfile(u); } catch (e) { console.error(e); }
      if (!p || !p.active) { await signOut(auth); return location.replace('login.html?err=' + (!p ? 'noaccess' : p.unverified ? 'verify' : 'pending')); }
      resolve({ user: u, profile: p });
    });
  });
}

// Admin: create user without logging the admin out (uses a temporary second app instance)
export async function addUser(email, pw, name, role) {
  const tmp = getAuth(initializeApp(cfg, 'tmp' + Date.now()));
  const c = await createUserWithEmailAndPassword(tmp, email, pw);
  await setDoc(doc(db, 'users', c.user.uid), { email, name, role, active: true });
  await signOut(tmp);
}
export const listUsers = async () => (await getDocs(collection(db, 'users'))).docs.map(d => ({ uid: d.id, ...d.data() }));
export const setActive = (uid, active) => updateDoc(doc(db, 'users', uid), { active });