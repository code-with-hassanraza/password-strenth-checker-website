/* ════════════════════════════════════════════════════
   CipherCore — script.js
   Password strength analysis engine + UI rendering
════════════════════════════════════════════════════ */

'use strict';

/* ─────────────────────────────────────────────────
   DATA — Common passwords & keyboard walk patterns
───────────────────────────────────────────────── */
const COMMON_PASSWORDS = new Set([
  'password','123456','12345678','qwerty','abc123','monkey','1234567',
  'letmein','trustno1','dragon','baseball','iloveyou','master','sunshine',
  'ashley','bailey','passw0rd','shadow','123123','654321','superman',
  'qazwsx','michael','football','password1','1q2w3e4r','admin','welcome',
  'login','princess','123456789','12345','1234','111111','000000','test',
  'pass','hello','qwertyuiop','asdfghjkl','zxcvbnm','1q2w3e','password123',
]);

const KEYBOARD_WALKS = [
  'qwerty','asdfgh','zxcvbn','qweasd','asdzxc','qazwsx',
  '12345','23456','34567','45678','56789','67890',
  '09876','98765','87654','76543','65432','54321',
  'qwertyuiop','asdfghjkl','zxcvbnm','!@#$%^',
];

/* ─────────────────────────────────────────────────
   DATA — Check definitions (order = display order)
───────────────────────────────────────────────── */
const CHECKS_META = [
  { key: 'length8',   label: 'Minimum 8 characters',    emoji: '📏' },
  { key: 'length12',  label: '12+ characters (ideal)',   emoji: '📐' },
  { key: 'lower',     label: 'Lowercase letters (a–z)',  emoji: '🔡' },
  { key: 'upper',     label: 'Uppercase letters (A–Z)',  emoji: '🔠' },
  { key: 'digit',     label: 'Digits included (0–9)',    emoji: '🔢' },
  { key: 'symbol',    label: 'Special characters (!@#)', emoji: '✳️' },
  { key: 'notCommon', label: 'Not a common password',    emoji: '📋' },
  { key: 'noKeyboard',label: 'No keyboard patterns',     emoji: '⌨️' },
  { key: 'noSequence',label: 'No sequential chars',      emoji: '↔️' },
  { key: 'noRepeat',  label: 'No repeated chars',        emoji: '🔁' },
  { key: 'entropy',   label: 'Good entropy (50+ bits)',  emoji: '🔬' },
];

/* ─────────────────────────────────────────────────
   DATA — Example passwords
───────────────────────────────────────────────── */
const EXAMPLES = {
  weak: [
    { pw: 'password',       note: 'Dictionary word'    },
    { pw: '123456',         note: 'Sequential digits'  },
    { pw: 'qwerty!',        note: 'Keyboard walk'      },
    { pw: 'aaaaaa1!',       note: 'Repeated chars'     },
    { pw: 'iloveyou',       note: 'Common phrase'      },
  ],
  strong: [
    { pw: 'T#9mK@rL2!pX',    note: '13 chars, all types' },
    { pw: 'Correct$Horse#7', note: 'Passphrase, 15 chars' },
    { pw: 'xW!2@nP$5vQ#mR8z',note: '16 chars, max entropy'},
    { pw: 'kR@7!nZw#4qL',    note: 'Random, 12 chars'    },
    { pw: 'P9@mT!xK#2rQ$vN', note: '16 chars, all types' },
  ],
};

/* ─────────────────────────────────────────────────
   STRENGTH LEVEL CONFIG
───────────────────────────────────────────────── */
const LEVELS = {
  CRITICAL:    { label: 'Critical',    color: '#dc2626', gradEnd: '#ef4444' },
  WEAK:        { label: 'Weak',        color: '#ea580c', gradEnd: '#f97316' },
  FAIR:        { label: 'Fair',        color: '#d97706', gradEnd: '#fbbf24' },
  STRONG:      { label: 'Strong',      color: '#16a34a', gradEnd: '#4ade80' },
  'VERY STRONG':{ label: 'Very Strong',color: '#0369a1', gradEnd: '#38bdf8' },
};

/* ─────────────────────────────────────────────────
   DOM REFERENCES
───────────────────────────────────────────────── */
const $ = id => document.getElementById(id);

const pwInput      = $('pwInput');
const toggleVis    = $('toggleVis');
const iconEyeOpen  = $('iconEyeOpen');
const iconEyeClosed= $('iconEyeClosed');
const meterFill    = $('meterFill');
const levelBadge   = $('levelBadge');
const statScore    = $('statScore');
const statEntropy  = $('statEntropy');
const statCrack    = $('statCrack');
const statLength   = $('statLength');
const statTypes    = $('statTypes');
const checksGrid   = $('checksGrid');
const feedbackCard = $('feedbackCard');
const feedbackList = $('feedbackList');
const weakList     = $('weakList');
const strongList   = $('strongList');
const toast        = $('toast');

/* ─────────────────────────────────────────────────
   CORE ANALYSIS FUNCTIONS
───────────────────────────────────────────────── */

/**
 * Shannon entropy in bits based on character-set pool size.
 * @param {string} pw
 * @returns {number}
 */
function calcEntropy(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw))       pool += 26;
  if (/[A-Z]/.test(pw))       pool += 26;
  if (/\d/.test(pw))           pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  pool = Math.max(pool, 1);
  return pw.length * Math.log2(pool);
}

/**
 * Detect ascending or descending character sequences of given length.
 * @param {string} pw
 * @param {number} len  minimum run length to flag
 * @returns {boolean}
 */
function hasSequence(pw, len = 3) {
  const s = pw.toLowerCase();
  for (let i = 0; i <= s.length - len; i++) {
    const codes = [...s.slice(i, i + len)].map(c => c.charCodeAt(0));
    const diffs = codes.slice(1).map((c, j) => c - codes[j]);
    if (diffs.every(d => d === 1) || diffs.every(d => d === -1)) return true;
  }
  return false;
}

/**
 * Convert entropy in bits to human-readable offline crack-time estimate
 * (assumes 1 billion guesses per second — modern GPU attack).
 * @param {number} entropy
 * @returns {string}
 */
function crackTimeLabel(entropy) {
  const secs = Math.pow(2, entropy) / 1_000_000_000;
  if (secs < 1)           return '< 1 second ⚡';
  if (secs < 60)          return `${secs.toFixed(1)} seconds`;
  if (secs < 3_600)       return `${(secs / 60).toFixed(1)} minutes`;
  if (secs < 86_400)      return `${(secs / 3_600).toFixed(1)} hours`;
  if (secs < 31_536_000)  return `${(secs / 86_400).toFixed(1)} days`;
  if (secs < 3.154e10)    return `${(secs / 31_536_000).toFixed(1)} years`;
  return `${(secs / 3.154e12).toExponential(1)} centuries 🏆`;
}

/**
 * Full password analysis — returns a report object.
 * @param {string} pw
 * @returns {object}
 */
function analyse(pw) {
  const len     = pw.length;
  const hasLower  = /[a-z]/.test(pw);
  const hasUpper  = /[A-Z]/.test(pw);
  const hasDigit  = /\d/.test(pw);
  const hasSymbol = /[^a-zA-Z0-9]/.test(pw);
  const variety   = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;

  const isCommon   = COMMON_PASSWORDS.has(pw.toLowerCase());
  const hasKbd     = KEYBOARD_WALKS.some(p => pw.toLowerCase().includes(p));
  const hasSeq     = hasSequence(pw);
  const hasRepeat  = /(.)\1{2,}/.test(pw);
  const entropy    = calcEntropy(pw);
  const goodEntropy= entropy >= 50;

  /* ── Checks map ── */
  const checks = {
    length8:    len >= 8,
    length12:   len >= 12,
    lower:      hasLower,
    upper:      hasUpper,
    digit:      hasDigit,
    symbol:     hasSymbol,
    notCommon:  !isCommon,
    noKeyboard: !hasKbd,
    noSequence: !hasSeq,
    noRepeat:   !hasRepeat,
    entropy:    goodEntropy,
  };

  /* ── Score calculation ── */
  let score = 0;

  // Length contribution
  if      (len >= 16) score += 25;
  else if (len >= 12) score += 18;
  else if (len >= 8)  score += 8;
  else                score += 2;

  // Variety contribution
  const varietyBonus = { 4: 30, 3: 20, 2: 10, 1: 4, 0: 0 };
  score += varietyBonus[variety] ?? 0;

  // Penalties
  if (isCommon)  score = Math.max(score - 40, 0);
  if (hasKbd)    score = Math.max(score - 15, 0);
  if (hasSeq)    score = Math.max(score - 10, 0);
  if (hasRepeat) score = Math.max(score - 8,  0);

  // Entropy bonus
  if      (entropy >= 70) score += 15;
  else if (entropy >= 50) score += 8;
  else if (entropy >= 35) score += 3;

  // Clamp
  score = Math.max(0, Math.min(100, score));

  /* ── Level ── */
  let level;
  if      (score >= 85) level = 'VERY STRONG';
  else if (score >= 65) level = 'STRONG';
  else if (score >= 45) level = 'FAIR';
  else if (score >= 25) level = 'WEAK';
  else                  level = 'CRITICAL';

  /* ── Feedback ── */
  const warnings    = [];
  const suggestions = [];

  if (len < 8)           warnings.push('Password is dangerously short — easy to brute-force in seconds.');
  if (isCommon)          warnings.push('This password is in known breach databases — change it immediately!');
  if (hasKbd)            warnings.push('Keyboard walk pattern detected (e.g. qwerty, asdf, 12345).');
  if (hasSeq)            warnings.push('Sequential character run detected (e.g. abc, 123, xyz).');
  if (hasRepeat)         warnings.push('Repeated characters found (e.g. aaa, 111) — reduces real entropy.');
  if (!goodEntropy && len >= 8) warnings.push('Low entropy — password can still be guessed quickly despite its length.');

  if (len < 12)          suggestions.push('Use at least 12 characters — 16 is ideal for high-value accounts.');
  if (variety < 3)       suggestions.push('Mix uppercase, lowercase, digits and special symbols together.');
  if (!hasSymbol)        suggestions.push('Add special characters like ! @ # $ % & * to boost strength significantly.');
  if (isCommon)          suggestions.push('Avoid dictionary words, names and well-known password patterns.');
  if (hasKbd || hasSeq)  suggestions.push('Replace predictable patterns with random character combinations.');
  if (score >= 65 && score < 85) suggestions.push('Almost perfect! Add a few more characters or symbols to hit max strength.');

  /* ── Character types label ── */
  const typeLabels = [];
  if (hasLower)  typeLabels.push('a-z');
  if (hasUpper)  typeLabels.push('A-Z');
  if (hasDigit)  typeLabels.push('0-9');
  if (hasSymbol) typeLabels.push('!@#');

  return {
    score, level, entropy, checks,
    crackEst: crackTimeLabel(entropy),
    variety,
    warnings,
    suggestions,
    len,
    typeLabels,
  };
}

/* ─────────────────────────────────────────────────
   UI — SCORE ANIMATION
───────────────────────────────────────────────── */
let animFrame = null;
let currentDisplayScore = 0;

function animateScore(target, onTick) {
  cancelAnimationFrame(animFrame);
  const start  = currentDisplayScore;
  const delta  = target - start;
  const dur    = 650; // ms
  const t0     = performance.now();

  function step(now) {
    const progress = Math.min((now - t0) / dur, 1);
    // Ease out cubic
    const eased = 1 - Math.pow(1 - progress, 3);
    const val = Math.round(start + delta * eased);
    onTick(val);
    if (progress < 1) {
      animFrame = requestAnimationFrame(step);
    } else {
      currentDisplayScore = target;
    }
  }
  animFrame = requestAnimationFrame(step);
}

/* ─────────────────────────────────────────────────
   UI — RENDER REPORT
───────────────────────────────────────────────── */
function render(result) {
  const { score, level, entropy, checks, crackEst, warnings, suggestions, len, typeLabels } = result;
  const ld = LEVELS[level];

  /* ── Strength bar ── */
  meterFill.style.width = `${score}%`;
  meterFill.style.background = `linear-gradient(90deg, ${ld.color}cc 0%, ${ld.gradEnd} 100%)`;
  // Round right corners when bar is full
  meterFill.classList.toggle('full', score >= 98);

  /* ── Level badge ── */
  levelBadge.textContent = ld.label;
  levelBadge.setAttribute('data-level', level);

  /* ── Stats ── */
  animateScore(score, v => {
    statScore.textContent = `${v} / 100`;
  });
  statEntropy.textContent = `${entropy.toFixed(1)} bits`;
  statCrack.textContent   = crackEst;
  statLength.textContent  = `${len} char${len !== 1 ? 's' : ''}`;
  statTypes.textContent   = typeLabels.length ? typeLabels.join(' · ') : 'None';

  /* ── Security checks ── */
  checksGrid.innerHTML = '';
  CHECKS_META.forEach(meta => {
    const passed = checks[meta.key];
    const div = document.createElement('div');
    div.className = `check-item ${passed ? 'pass' : 'fail'}`;
    div.innerHTML = `
      <div class="check-icon">${passed ? '✓' : '✗'}</div>
      <span><span class="check-icon-emoji">${meta.emoji}</span> ${meta.label}</span>
    `;
    checksGrid.appendChild(div);
  });

  /* ── Feedback ── */
  feedbackList.innerHTML = '';
  const allFeedback = [
    ...warnings.map(w => ({ cls: 'warning',    icon: '⚠️', text: w })),
    ...suggestions.map(s => ({ cls: 'suggestion', icon: '💡', text: s })),
  ];

  if (allFeedback.length > 0) {
    feedbackCard.style.display = 'block';
    allFeedback.forEach((f, i) => {
      const div = document.createElement('div');
      div.className = `feedback-item ${f.cls}`;
      div.style.animationDelay = `${i * 0.055}s`;
      div.innerHTML = `<span class="fb-icon" aria-hidden="true">${f.icon}</span><span>${f.text}</span>`;
      feedbackList.appendChild(div);
    });
  } else {
    feedbackCard.style.display = 'none';
  }
}

/* ─────────────────────────────────────────────────
   UI — RESET (empty input)
───────────────────────────────────────────────── */
function resetUI() {
  // Reset bar
  meterFill.style.width = '0%';
  meterFill.style.background = '';
  meterFill.classList.remove('full');

  // Reset badge
  levelBadge.textContent = '—';
  levelBadge.setAttribute('data-level', '');

  // Reset stats
  statScore.textContent   = '—';
  statEntropy.textContent = '—';
  statCrack.textContent   = '—';
  statLength.textContent  = '—';
  statTypes.textContent   = '—';
  currentDisplayScore     = 0;

  // Reset checks
  checksGrid.innerHTML = `
    <div class="empty-placeholder">
      <div class="empty-ico">🔒</div>
      <p>Enter a password above to run security checks</p>
    </div>`;

  // Reset feedback
  feedbackCard.style.display = 'none';
  feedbackList.innerHTML = '';
}

/* ─────────────────────────────────────────────────
   UI — PASSWORD VISIBILITY TOGGLE
───────────────────────────────────────────────── */
toggleVis.addEventListener('click', () => {
  const isHidden = pwInput.type === 'password';
  pwInput.type = isHidden ? 'text' : 'password';
  iconEyeOpen.style.display   = isHidden ? 'none' : 'block';
  iconEyeClosed.style.display = isHidden ? 'block' : 'none';
});

/* ─────────────────────────────────────────────────
   UI — PASSWORD INPUT HANDLER (debounced)
───────────────────────────────────────────────── */
let inputTimer = null;

pwInput.addEventListener('input', () => {
  clearTimeout(inputTimer);
  inputTimer = setTimeout(() => {
    const val = pwInput.value;
    if (!val.trim()) {
      resetUI();
    } else {
      render(analyse(val));
    }
  }, 55); // 55 ms debounce — fast enough to feel instant
});

/* ─────────────────────────────────────────────────
   UI — TOAST NOTIFICATION
───────────────────────────────────────────────── */
let toastTimer = null;

function showToast(msg) {
  clearTimeout(toastTimer);
  toast.textContent = msg;
  toast.classList.add('show');
  toastTimer = setTimeout(() => toast.classList.remove('show'), 2200);
}

/* ─────────────────────────────────────────────────
   UI — LOAD EXAMPLE INTO CHECKER
───────────────────────────────────────────────── */
function loadExample(pw) {
  // Show password when loading from examples for clarity
  pwInput.type = 'text';
  iconEyeOpen.style.display   = 'none';
  iconEyeClosed.style.display = 'block';

  pwInput.value = pw;
  pwInput.dispatchEvent(new Event('input'));
  pwInput.focus();

  showToast('✓ Loaded into the checker');

  // Smooth scroll to the input card on mobile
  if (window.innerWidth < 768) {
    document.getElementById('inputCard')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

/* ─────────────────────────────────────────────────
   UI — BUILD EXAMPLE LISTS
───────────────────────────────────────────────── */
function buildExamples() {
  EXAMPLES.weak.forEach(ex => {
    const li = document.createElement('li');
    li.className = 'ex-item weak-ex';
    li.setAttribute('role', 'button');
    li.setAttribute('tabindex', '0');
    li.setAttribute('aria-label', `Try weak example: ${ex.pw}`);
    li.innerHTML = `
      <span class="ex-dot-sm" aria-hidden="true"></span>
      <span class="ex-pw">${escHtml(ex.pw)}</span>
      <span class="ex-note">${escHtml(ex.note)}</span>
      <span class="ex-try-tag" aria-hidden="true">Try →</span>
    `;
    li.addEventListener('click', () => loadExample(ex.pw));
    li.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') loadExample(ex.pw); });
    weakList.appendChild(li);
  });

  EXAMPLES.strong.forEach(ex => {
    const li = document.createElement('li');
    li.className = 'ex-item strong-ex';
    li.setAttribute('role', 'button');
    li.setAttribute('tabindex', '0');
    li.setAttribute('aria-label', `Try strong example: ${ex.pw}`);
    li.innerHTML = `
      <span class="ex-dot-sm" aria-hidden="true"></span>
      <span class="ex-pw">${escHtml(ex.pw)}</span>
      <span class="ex-note">${escHtml(ex.note)}</span>
      <span class="ex-try-tag" aria-hidden="true">Try →</span>
    `;
    li.addEventListener('click', () => loadExample(ex.pw));
    li.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') loadExample(ex.pw); });
    strongList.appendChild(li);
  });
}

/* ─────────────────────────────────────────────────
   UTILITY — HTML entity escape
───────────────────────────────────────────────── */
function escHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/* ─────────────────────────────────────────────────
   INIT
───────────────────────────────────────────────── */
buildExamples();
resetUI();

// Auto-focus on desktop only (mobile keyboards are disruptive on load)
if (window.matchMedia('(min-width: 768px)').matches) {
  pwInput.focus();
}