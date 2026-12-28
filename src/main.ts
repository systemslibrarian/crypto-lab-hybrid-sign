import './style.css';
import { mountHybridSignChallenge } from './student-challenge';
import {
  generateCompositeKeyPair,
  compositeSign,
  compositeVerify,
  compositePublicKeyFrom,
  tamperMldsaPortion,
  tamperEd25519Portion,
  COMPOSITE_LABEL,
  COMPOSITE_PREFIX,
  COMPOSITE_SIG_BYTES,
  ML_DSA_65,
  ED25519,
  type CompositeKeyPair,
  type CompositePublicKey,
} from './composite';
import {
  simulateNoBreak,
  simulateMldsaBreak,
  simulateQuantumBreak,
  simulateDoubleBreak,
  forgedMessageFor,
  DOUBLE_BREAK_NARRATIVE,
  type BreakResult,
} from './breaks';

// ── Helpers ────────────────────────────────────────────────────────────────
function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function el<T extends HTMLElement>(id: string): T {
  const e = document.getElementById(id);
  if (!e) throw new Error(`Element #${id} not found`);
  return e as T;
}

function setText(id: string, text: string): void {
  el(id).textContent = text;
}

function setHtml(id: string, html: string): void {
  el(id).innerHTML = html;
}

function show(id: string): void { el(id).classList.remove('hidden'); }
function hide(id: string): void { el(id).classList.add('hidden'); }

/** The forged message echoes user-controlled text, so it is escaped for display. */
function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Read the context input as bytes. The composite combiner encodes len(ctx) in a
 * single byte, so a context over 255 bytes is invalid (multibyte UTF-8 can blow
 * past the input's 255-char cap). Returns null and shows an inline error in that
 * case so callers abort cleanly instead of throwing into a dead spinner.
 */
function readContext(): Uint8Array | null {
  const ctxStr = el<HTMLInputElement>('sign-context').value;
  const ctx = ctxStr ? new TextEncoder().encode(ctxStr) : new Uint8Array(0);
  if (ctx.length > 255) {
    // Reveal the role="alert" node BEFORE writing its text: a live region that is
    // display:none when it mutates is not announced by most screen readers.
    show('ctx-error');
    setText('ctx-error', `Context is ${ctx.length} bytes; the maximum is 255.`);
    return null;
  }
  hide('ctx-error');
  return ctx;
}

function readMessage(): Uint8Array {
  return new TextEncoder().encode(el<HTMLInputElement>('sign-message').value);
}

function hexDisplay(bytes: Uint8Array, maxBytes = 32): string {
  const full = toHex(bytes);
  const preview = toHex(bytes.slice(0, maxBytes));
  const ellipsis = bytes.length > maxBytes ? `…(${bytes.length} bytes)` : '';
  return `<span class="hex-preview">${preview}${ellipsis}</span>`;
}

/**
 * Light the two-lock AND-gate diagram to reflect a real verification outcome.
 * `null` = not yet run (idle). Every call here is driven by the literal booleans
 * that came out of the real verifier — the picture never disagrees with the math.
 */
function setMechanism(
  edOk: boolean | null,
  pqOk: boolean | null,
  composite: boolean | null
): void {
  const litFor = (ok: boolean | null): string =>
    ok === null ? 'idle' : ok ? 'ok' : 'fail';
  const stateText = (ok: boolean | null): string =>
    ok === null ? 'awaiting verify' : ok ? 'verified ✓' : 'failed ✗';

  const edLock = document.getElementById('mech-lock-ed');
  const pqLock = document.getElementById('mech-lock-pq');
  const out = document.getElementById('mech-out');
  const flow = document.getElementById('mech-flow');
  if (!edLock || !pqLock || !out || !flow) return;

  edLock.setAttribute('data-lit', litFor(edOk));
  pqLock.setAttribute('data-lit', litFor(pqOk));
  setText('mech-state-ed', stateText(edOk));
  setText('mech-state-pq', stateText(pqOk));

  const lockIcon = (ok: boolean | null): string =>
    ok === null ? '🔒' : ok ? '🔒' : '🔓';
  const edIcon = edLock.querySelector('.mech-lock-icon');
  const pqIcon = pqLock.querySelector('.mech-lock-icon');
  if (edIcon) edIcon.textContent = lockIcon(edOk);
  if (pqIcon) pqIcon.textContent = lockIcon(pqOk);

  out.setAttribute('data-lit', litFor(composite));
  const outLabel =
    composite === null ? 'ACCEPT / REJECT'
    : composite ? 'ACCEPT — both locks held'
    : 'REJECT — a lock failed';
  setText('mech-out-label', outLabel);
  flow.setAttribute('data-state', composite === null ? 'idle' : 'run');
}

// Bytes of each half shown in the structure preview (kept short so both halves
// fit without a giant wall of hex; the full blob lives in the expandable below).
const SIG_SEG_PREVIEW = 24;

/**
 * Render the two labelled halves of the composite blob. When `baseline` is
 * supplied, any preview byte that differs from it is wrapped in a flip marker,
 * so a tamper/break visibly changes exactly the right region.
 */
function renderSigStructure(sig: Uint8Array, baseline?: Uint8Array): void {
  const pqLen = ML_DSA_65.signatureBytes;
  const segHtml = (bytes: Uint8Array, base: Uint8Array | undefined, absStart: number): string => {
    const n = Math.min(SIG_SEG_PREVIEW, bytes.length);
    let out = '';
    for (let i = 0; i < n; i++) {
      const hex = bytes[i].toString(16).padStart(2, '0');
      const changed = base && base[absStart + i] !== undefined && base[absStart + i] !== bytes[i];
      out += changed ? `<mark class="sig-flip">${hex}</mark>` : hex;
    }
    if (bytes.length > n) out += `<span class="sig-seg-ell"> …+${bytes.length - n} B</span>`;
    return out;
  };
  el('sig-hex-pq').innerHTML = segHtml(sig.subarray(0, pqLen), baseline, 0);
  el('sig-hex-ed').innerHTML = segHtml(sig.subarray(pqLen), baseline, pqLen);
}

function verifyIcon(ok: boolean): string {
  return ok
    ? '<span class="lock-icon status-ok" aria-hidden="true">🔒</span>'
    : '<span class="lock-icon status-fail" aria-hidden="true">🔓</span>';
}

// ── State ──────────────────────────────────────────────────────────────────
let currentKeyPair: CompositeKeyPair | null = null;
let currentPublicKey: CompositePublicKey | null = null;
let currentSignature: Uint8Array | null = null;

// ── Render shell ───────────────────────────────────────────────────────────
function renderApp(): void {
  const app = document.getElementById('app')!;
  app.innerHTML = `
<a href="#main-content" class="skip-link">Skip to main content</a>

<header id="main-content" class="cl-hero" tabindex="-1">
  <div class="cl-hero-main">
    <h1 class="cl-hero-title"><span class="ed">Ed25519</span><span class="plus"> + </span><span class="pq">ML-DSA-65</span></h1>
    <p class="cl-hero-sub">PQ/T Composite · LAMPS draft-16 baseline · TLS assignment pending</p>
    <p class="cl-hero-desc">Generate a hybrid keypair, sign a message with both algorithms at once, then tamper with or break either half to watch the composite verifier accept only when Ed25519 <em>and</em> ML-DSA-65 both check out.</p>
  </div>
  <aside class="cl-hero-why" aria-label="Why it matters">
    <span class="cl-hero-why-label">WHY IT MATTERS</span>
    <p class="cl-hero-why-text">Quantum computers exist today. Fault tolerance controls errors. Q-Day for signatures would mean a quantum computer could forge signatures under real public keys in a practical time. Combining classical and post-quantum signatures protects against signing a new message after one component is broken, provided the other remains secure and the prehash remains collision resistant.</p>
  </aside>
</header>

<nav class="exhibit-strip" aria-label="Exhibits">
  <ol role="list">
    <li><a class="exhibit-strip-item" href="#exhibit1"><span class="exhibit-strip-num" aria-hidden="true">01</span> The Composite Keypair</a></li>
    <li><a class="exhibit-strip-item" href="#exhibit2"><span class="exhibit-strip-num" aria-hidden="true">02</span> Sign and Verify</a></li>
    <li><a class="exhibit-strip-item" href="#exhibit3"><span class="exhibit-strip-num" aria-hidden="true">03</span> The Break Scenarios</a></li>
    <li><a class="exhibit-strip-item" href="#exhibit4"><span class="exhibit-strip-num" aria-hidden="true">04</span> Composite vs Single Algorithm</a></li>
    <li><a class="exhibit-strip-item" href="#exhibit5"><span class="exhibit-strip-num" aria-hidden="true">05</span> Why This Matters for Long-Lived Signatures</a></li>
    <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">06</span> Challenge</a></li>
  </ol>
</nav>

<!-- ── Plain-language hook (teaching on-ramp above the standards jargon) ── -->
<section class="primer" aria-label="What a composite signature is">
  <p class="primer-hook">
    A <strong>composite signature</strong> is two signatures stapled together — one
    made with <span class="ed">today&rsquo;s crypto</span>, one
    <span class="pq">post-quantum</span> — and a message is trusted only if
    <strong>BOTH</strong> check out. Forging a <strong>new message</strong> requires defeating both components
    or finding a collision in the message prehash.
  </p>
  <p class="primer-caption">
    Construction baseline: IETF LAMPS <span class="nowrap">draft-ietf-lamps-pq-composite-sigs-16</span>.
    Composite ML-DSA is published in TWO separate documents: the X.509 specification is
    <a href="https://www.rfc-editor.org/info/rfc10073/">RFC 10073</a>
    (November 2026, Proposed Standard), and CMS is the separate
    <a href="https://www.rfc-editor.org/info/rfc10082/">RFC 10082</a> (November 2026).
    RFC 10073 does not cover CMS. This demo retains its older draft-16 construction;
    it has not been verified for RFC 10073 conformance, has not been verified for
    RFC 10082 conformance, and implements no X.509 encoding and no CMS encoding.
    TLS deployment is a separate proposal.
  </p>
  <p class="standards-note" id="tls-standards-status">
    <strong>TLS status &mdash; checked 24 October 2026:</strong>
    the active TLS working-group Internet-Draft
    <a href="https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/00/" target="_blank" rel="noreferrer"><span class="nowrap">draft-ietf-tls-composite-mldsa-00</span></a>
    (dated 20 October; last updated 23 October) proposes
    <code>mldsa65_ed25519_sha512</code> with placeholder <code>TBD7</code>.
    <a href="https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme" target="_blank" rel="noreferrer">IANA&rsquo;s TLS SignatureScheme registry</a>
    has not assigned it a value. This is work in progress, not a final standard.
    The TLS draft references LAMPS draft-19; this lab demonstrates the older draft-16
    construction and does not claim draft-19 conformance.
  </p>

  <!-- The mechanism, drawn: two parallel locks feeding one AND gate. -->
  <figure class="mechanism" aria-labelledby="mech-cap">
    <figcaption id="mech-cap" class="mechanism-cap">How &ldquo;both must verify&rdquo; works — the two-lock AND gate</figcaption>
    <div class="mech-flow" id="mech-flow" data-state="idle">
      <div class="mech-msg" aria-hidden="true">
        <span class="mech-msg-label">Message&nbsp;M</span>
      </div>
      <div class="mech-arrows" aria-hidden="true"><span></span><span></span></div>
      <div class="mech-locks">
        <div class="mech-lock ed-lock" id="mech-lock-ed" data-lit="idle">
          <span class="mech-lock-icon" aria-hidden="true">🔒</span>
          <span class="mech-lock-name">Ed25519</span>
          <span class="mech-lock-kind">classical lock</span>
          <span class="mech-lock-state" id="mech-state-ed">awaiting verify</span>
        </div>
        <div class="mech-lock pq-lock" id="mech-lock-pq" data-lit="idle">
          <span class="mech-lock-icon" aria-hidden="true">🔒</span>
          <span class="mech-lock-name">ML-DSA-65</span>
          <span class="mech-lock-kind">post-quantum lock, believed secure</span>
          <span class="mech-lock-state" id="mech-state-pq">awaiting verify</span>
        </div>
      </div>
      <div class="mech-and" id="mech-and" aria-hidden="true">
        <span class="mech-and-symbol">AND</span>
        <span class="mech-and-note">both required</span>
      </div>
      <div class="mech-out" id="mech-out" data-lit="idle" role="status" aria-live="polite">
        <span class="mech-out-label" id="mech-out-label">ACCEPT / REJECT</span>
      </div>
    </div>
    <p class="mechanism-legend">
      Run <strong>Verify</strong> or any <strong>Break</strong> scenario below and the two
      locks light up live: <span class="lit-ok">green</span> = that half verified,
      <span class="lit-fail">red</span> = it failed. The AND gate accepts only when both are green.
    </p>
  </figure>
</section>

<!-- ── Exhibit 1: Keypair ── -->
<section class="exhibit" id="exhibit1">
  <div class="exhibit-header">
    <span class="exhibit-num">Exhibit 1</span>
    <h2>The Composite Keypair</h2>
  </div>

  <div class="btn-row">
    <button class="btn btn-primary" id="gen-keypair">Generate Composite Keypair</button>
  </div>

  <div id="keypair-result" class="hidden" style="margin-top:1rem">
    <div class="keypair-grid">
      <div class="key-card ed-card">
        <h3>Ed25519 <span class="badge badge-classical">Classical</span></h3>
        <div class="key-row"><span class="key-label">Private</span>
          <span><span class="censor" id="ed-priv" aria-hidden="true">████████████████</span><span class="sr-only">withheld &mdash; never leaves the browser</span></span></div>
        <div class="key-row"><span class="key-label">Public</span>
          <span class="key-value" id="ed-pub">—</span></div>
        <div class="key-row"><span class="key-label">Size</span>
          <span>${ED25519.privateKeyBytes}B / ${ED25519.publicKeyBytes}B</span></div>
        <div class="key-row"><span class="key-label">Security</span>
          <span>128-bit classical</span></div>
        <div class="key-row"><span class="key-label">Broken by</span>
          <span style="color:var(--warn)">Quantum (Shor)</span></div>
      </div>
      <div class="key-card pq-card">
        <h3>ML-DSA-65 <span class="badge badge-pq">Post-Quantum</span></h3>
        <div class="key-row"><span class="key-label">Private</span>
          <span><span class="censor" id="pq-priv" aria-hidden="true">████████████████</span><span class="sr-only">withheld &mdash; never leaves the browser</span></span></div>
        <div class="key-row"><span class="key-label">Public</span>
          <span class="key-value" id="pq-pub">—</span></div>
        <div class="key-row"><span class="key-label">Size</span>
          <span>${ML_DSA_65.privateKeyBytes}B / ${ML_DSA_65.publicKeyBytes}B</span></div>
        <div class="key-row"><span class="key-label">Security</span>
          <span>Claimed NIST security category 3 (FIPS 204; no single bit figure)</span></div>
        <div class="key-row"><span class="key-label">Broken by</span>
          <span style="color:var(--success)">Nothing currently known</span></div>
      </div>
    </div>

    <div class="size-summary">
      <div class="size-row"><span>Combined private key</span><span class="size-val" id="combined-priv-size">${ED25519.privateKeyBytes + ML_DSA_65.privateKeyBytes} bytes expanded (RFC 10073 serialises it as 64 bytes of seeds)</span></div>
      <div class="size-row"><span>Combined public key</span><span class="size-val">${ED25519.publicKeyBytes + ML_DSA_65.publicKeyBytes} bytes</span></div>
      <div class="size-row"><span>Composite signature</span><span class="size-val">${COMPOSITE_SIG_BYTES} bytes (ML-DSA ${ML_DSA_65.signatureBytes}B + Ed25519 ${ED25519.signatureBytes}B)</span></div>
      <div class="size-row"><span>Algorithm identifier</span><span class="size-val">${COMPOSITE_LABEL}</span></div>
      <div class="size-row"><span>TLS 1.3 proposal</span><span class="size-val">mldsa65_ed25519_sha512 (TBD7; unassigned)</span></div>
    </div>
  </div>
</section>

<!-- ── Exhibit 2: Sign & Verify ── -->
<section class="exhibit" id="exhibit2">
  <div class="exhibit-header">
    <span class="exhibit-num">Exhibit 2</span>
    <h2>Sign and Verify</h2>
  </div>

  <div class="field">
    <label for="sign-message">Message</label>
    <input type="text" id="sign-message" value="Paul Clark certified 2026" aria-describedby="sign-help" />
    <small id="sign-help">Verify checks the last signature against the current message and context. An empty message is zero bytes.</small>
  </div>
  <div class="field">
    <label for="sign-context">Context (optional)</label>
    <input type="text" id="sign-context" maxlength="255" placeholder="(leave blank for empty context)" aria-describedby="ctx-error" />
    <div id="ctx-error" class="field-error hidden" role="alert"></div>
  </div>

  <div class="btn-row">
    <button class="btn btn-primary" id="sign-btn" disabled aria-disabled="true">Sign with Composite</button>
    <button class="btn btn-neutral" id="verify-btn" disabled aria-disabled="true">Verify</button>
    <button class="btn btn-warn" id="tamper-mldsa-btn" disabled aria-disabled="true">Tamper ML-DSA portion</button>
    <button class="btn btn-danger" id="tamper-ed-btn" disabled aria-disabled="true">Tamper Ed25519 portion</button>
  </div>

  <div id="sign-steps" class="hidden" style="margin-top:1rem">
    <h3 style="font-size:0.82rem;color:var(--text-muted);margin-bottom:0.5rem">Signing steps:</h3>
    <ul class="steps">
      <li>
        Build the message representative both algorithms will sign:<br>
        <span class="mprime">M&prime; =
          <abbr class="gloss gloss-prefix" title="Prefix: a fixed domain-separator string (CompositeAlgorithmSignatures2025) so a composite signature can never be mistaken for a plain Ed25519 or ML-DSA one — prevents cross-protocol attacks.">Prefix</abbr> &Vert;
          <abbr class="gloss gloss-label" title="Label: names this exact algorithm combo (COMPSIG-MLDSA65-Ed25519-SHA512) so a signature for one pairing is not accepted by another.">Label</abbr> &Vert;
          <abbr class="gloss gloss-ctx" title="len(ctx) ‖ ctx: a caller-supplied context string (and its length) that binds the signature to a use, e.g. an app or document ID.">len(ctx) &Vert; ctx</abbr> &Vert;
          <abbr class="gloss gloss-ph" title="SHA-512(M): the pre-hash. Both algorithms sign this fixed 64-byte digest instead of the raw message, so message length never matters and both sign exactly the same bytes.">SHA-512(M)</abbr></span>
        <span class="gloss-hint">(hover / tap each term)</span>
      </li>
      <li>ML-DSA-65.Sign(sk, M&prime;, ctx=Label) → <span style="color:var(--pq-color)">${ML_DSA_65.signatureBytes} bytes</span></li>
      <li>Ed25519.Sign(sk, M&prime;) → <span style="color:var(--ed-color)">${ED25519.signatureBytes} bytes</span></li>
      <li>Concatenate: ML-DSA &Vert; Ed25519 → <strong style="color:var(--composite-ok)">${COMPOSITE_SIG_BYTES} bytes</strong></li>
    </ul>

    <div class="field">
      <label id="sig-struct-label">Composite signature — one blob, two concatenated halves</label>
      <div class="sig-struct" role="group" aria-labelledby="sig-struct-label">
        <div class="sig-seg sig-seg-pq" id="sig-seg-pq">
          <span class="sig-seg-name">ML-DSA-65 · ${ML_DSA_65.signatureBytes} B</span>
          <code class="sig-seg-hex" id="sig-hex-pq">—</code>
        </div>
        <div class="sig-seg sig-seg-ed" id="sig-seg-ed">
          <span class="sig-seg-name">Ed25519 · ${ED25519.signatureBytes} B</span>
          <code class="sig-seg-hex" id="sig-hex-ed">—</code>
        </div>
      </div>
      <p class="sig-struct-note" id="sig-struct-note">
        Bytes 0–${ML_DSA_65.signatureBytes - 1} are the ML-DSA half; bytes ${ML_DSA_65.signatureBytes}–${COMPOSITE_SIG_BYTES - 1} are the Ed25519 half.
        Tamper or break a half below and watch its bytes flip <span class="sig-flip-swatch" aria-hidden="true"></span> in place.
      </p>
    </div>

    <div class="field">
      <label>Full signature (<span id="sig-len">—</span> bytes)</label>
      <div class="hex-display" id="sig-hex" tabindex="0" role="region" aria-label="Composite signature hex">—</div>
      <div class="btn-row" style="margin-top:0.4rem">
        <button class="expand-btn" id="expand-sig" aria-expanded="false">Show full signature</button>
        <button class="expand-btn" id="copy-sig">Copy hex</button>
      </div>
    </div>
  </div>

  <div id="verify-result" class="hidden" aria-live="polite">
    <div class="verify-panel" id="verify-panel">—</div>
  </div>
</section>

<!-- ── Exhibit 3: Break Scenarios ── -->
<section class="exhibit" id="exhibit3">
  <div class="exhibit-header">
    <span class="exhibit-num">Exhibit 3</span>
    <h2>The Break Scenarios</h2>
  </div>

  <p class="narrative" style="margin-bottom:0.8rem">
    What happens when an attacker breaks <strong>one</strong> of the two algorithms?
    Each simulation builds a real forgery over
    &ldquo;<em id="forged-msg">&mdash;</em>&rdquo; &mdash; your message with the attacker&rsquo;s
    addition &mdash; under the same context, and feeds it to the real verifier.
  </p>

  <p class="narrative" id="signature-security-scope">
    <strong>New message versus new signature:</strong> these scenarios test new-message forgery
    (EUF-CMA). Strong unforgeability (SUF-CMA) also forbids a different valid signature for an
    already-signed message. After one component is compromised, an attacker can reuse the intact
    signature and replace the compromised component on that same message. Both checks can pass;
    this does not authorize a different message. Applications requiring SUF-CMA should not use
    Composite ML-DSA. See <a href="https://www.rfc-editor.org/rfc/rfc10073.html#section-9.2.2">RFC 10073 §9.2.2</a> and the
    <a href="https://mailarchive.ietf.org/arch/msg/cfrg/HaPTmTOFZSBSjw1vbhXCeya0tH8/">CFRG discussion, 14 October 2026</a>, which is not an adoption call or a final standard.
  </p>

  <details class="method-note">
    <summary>How these simulations stay honest</summary>
    <p>
      We can&rsquo;t actually break Ed25519 or ML-DSA-65 in a browser. We model an
      attacker&rsquo;s forging power instead, and then let them use it. The
      <strong>broken</strong> component is signed with the real private key, so it
      genuinely verifies &mdash; exactly as a true forgery would. The <strong>intact</strong>
      component is signed with a key pair the attacker generates for themselves, which is
      the strongest move actually available to someone without the key. Both halves are
      then assembled by the same concatenation the signer uses, over the same message
      representative M&prime;, and handed to <code>compositeVerify</code>. Every
      &#10003;/&#10007; below, the accept/reject line, and the sentence naming which half
      caught the forgery are read off that verifier&rsquo;s output &mdash; not off which
      button you pressed. Each run also re-signs the forged message honestly and checks
      that it verifies, so a rejection is the forgery failing rather than the harness.
    </p>
  </details>

  <aside class="why-shor" aria-label="Why Shor's algorithm breaks one algorithm but not the other">
    <p class="why-shor-lead">
      <strong>Why does the Q-Day scenario treat Ed25519 and ML-DSA-65 differently?</strong>
      Because they rest on different math. Ed25519&rsquo;s security comes from the
      <span class="ed">elliptic-curve discrete-log problem</span>, which
      <a href="https://en.wikipedia.org/wiki/Shor%27s_algorithm" target="_blank" rel="noreferrer">Shor&rsquo;s algorithm</a>
      could solve on a sufficiently large, fault-tolerant machine. That is the
      <em>cryptographically relevant quantum computer</em> (CRQC) this scenario assumes. ML-DSA-65 rests on
      <span class="pq">module-lattice problems</span>, for which <em>no</em> efficient
      quantum attack is known. That asymmetry is the entire reason for pairing these two:
      the scenario assumes Ed25519 fails while ML-DSA-65 still holds.
    </p>
    <details class="why-shor-more">
      <summary>A bit more depth</summary>
      <p>
        Shor turns period-finding into a fast quantum subroutine, which cracks both integer
        factoring (RSA) and discrete logs (Diffie-Hellman, ECDH, Ed25519). Lattice problems
        such as Module-LWE and Module-SIS, which ML-DSA-65 relies on, have no known reduction
        to period-finding, so Shor does not touch them; the best known quantum speedups are
        modest (Grover-style) and are already priced in to the category 3 parameter set (FIPS 204 assigns a security category, not a bit count). This is
        an <em>honest caveat, not a proof</em>: &ldquo;no known attack&rdquo; is not
        &ldquo;no possible attack,&rdquo; which is precisely why the composite keeps a second,
        independent lock rather than switching to ML-DSA alone. See the two sibling demos —
        <a href="https://systemslibrarian.github.io/crypto-lab-ed25519-forge/" target="_blank" rel="noreferrer">Ed25519 (classical half)</a>
        and
        <a href="https://systemslibrarian.github.io/crypto-lab-dilithium-seal/" target="_blank" rel="noreferrer">ML-DSA-65 (PQ half)</a>.
      </p>
    </details>
  </aside>

  <div class="scenario">
    <h3>Scenario 0 &mdash; Nothing Broken (the baseline)</h3>
    <p class="timeline">Timeline: today. The attacker has your public key and nothing else, and tries anyway.</p>
    <div class="btn-row">
      <button class="btn" id="sim-no-break" disabled aria-disabled="true">Simulate Forgery Attempt</button>
    </div>
    <div id="no-break-result" class="hidden" aria-live="polite" style="margin-top:0.8rem"></div>
  </div>

  <div class="scenario">
    <h3 style="color:var(--pq-color)">Scenario 1 — ML-DSA Catastrophically Broken</h3>
    <p class="timeline">Timeline: 2028. Lattice cryptanalysis breakthrough. ML-DSA signatures can be forged without the private key.</p>
    <div class="btn-row">
      <button class="btn btn-pq" id="sim-mldsa-break" disabled aria-disabled="true">Simulate ML-DSA Break</button>
    </div>
    <div id="mldsa-break-result" class="hidden" aria-live="polite" style="margin-top:0.8rem"></div>
  </div>

  <div class="scenario">
    <h3 style="color:var(--ed-color)">Scenario 2 — Q-Day for Ed25519</h3>
    <p class="timeline">Timeline: 2035. CRQC operational. Shor's algorithm breaks Ed25519.</p>
    <div class="btn-row">
      <button class="btn btn-ed" id="sim-quantum-break" disabled aria-disabled="true">Simulate Quantum Break</button>
    </div>
    <div id="quantum-break-result" class="hidden" aria-live="polite" style="margin-top:0.8rem"></div>
  </div>

  <div class="scenario">
    <h3 style="color:var(--danger)">Scenario 3 — Both Algorithms Broken (the residual risk)</h3>
    <p class="timeline">Timeline: Unknown. Catastrophic simultaneous break of both algorithm families.</p>
    <div class="btn-row">
      <button class="btn btn-danger" id="sim-double-break" disabled aria-disabled="true">Simulate Double Break</button>
    </div>
    <div id="double-break-result" class="hidden" aria-live="polite" style="margin-top:0.8rem"></div>
    <div id="double-break-text" class="narrative" style="margin-top:0.6rem"></div>
  </div>
</section>

<!-- ── Exhibit 4: Comparison ── -->
<section class="exhibit" id="exhibit4">
  <div class="exhibit-header">
    <span class="exhibit-num">Exhibit 4</span>
    <h2>Composite vs Single Algorithm</h2>
  </div>

  <div class="table-wrap" role="region" aria-label="Signature comparison table (scrollable)" tabindex="0">
  <table class="compare-table" aria-label="Comparison of Ed25519, ML-DSA-65, and Composite signature properties">
    <thead>
      <tr>
        <th scope="col">Property</th>
        <th scope="col" class="ed-col">Ed25519</th>
        <th scope="col" class="pq-col">ML-DSA-65</th>
        <th scope="col" class="comp-col">Composite</th>
      </tr>
    </thead>
    <tbody>
      <tr><th scope="row">Private key</th><td class="ed-col">32 B (seed)</td><td class="pq-col">4,032 B (expanded)</td><td class="comp-col">4,064 B expanded; 64 B in RFC 10073's seed form</td></tr>
      <tr><th scope="row">Public key</th><td class="ed-col">32 B</td><td class="pq-col">1,952 B</td><td class="comp-col">1,984 B</td></tr>
      <tr><th scope="row">Signature</th><td class="ed-col">64 B</td><td class="pq-col">3,309 B</td><td class="comp-col">${COMPOSITE_SIG_BYTES} B</td></tr>
      <tr><th scope="row">Classical security</th><td class="ed-col">128 bits</td><td class="pq-col">Category 3 (claimed, FIPS 204)</td><td class="comp-col">At least Category 3 (both must be forged)</td></tr>
      <tr><th scope="row">PQ security</th><td class="ed-col" style="color:var(--danger)">0 (broken by Shor)</td><td class="pq-col">Category 3 (claimed, FIPS 204)</td><td class="comp-col">Category 3 (claimed; ML-DSA-65 alone)</td></tr>
      <tr><th scope="row">Survives single break</th><td class="ed-col" style="color:var(--danger)">No</td><td class="pq-col" style="color:var(--danger)">No</td><td class="comp-col" style="color:var(--success)"><strong>Yes</strong>, for new messages</td></tr>
      <tr><th scope="row">Standardization</th><td class="ed-col">RFC 8032</td><td class="pq-col">FIPS 204</td><td class="comp-col">RFC 10073 published; demo uses draft-16</td></tr>
    </tbody>
  </table>
  </div>

  <p class="narrative" id="privkey-form-note" style="margin-top:0.8rem">
    <strong>Private keys here are the expanded form.</strong> <code>@noble/post-quantum</code> hands
    this demo the 4,032-byte ML-DSA-65 secret key of FIPS 204, and it is stored beside the 32-byte
    Ed25519 seed, so what the demo holds is 4,064 bytes.
    <a href="https://www.rfc-editor.org/rfc/rfc10073.html#appendix-A">RFC 10073 Appendix A</a>
    instead lists <strong>64 bytes</strong> for id-MLDSA65-Ed25519-SHA512, because Section 4 of
    that RFC requires the ML-DSA private key to be &ldquo;the 32-byte seed value (&xi;)&rdquo;.
    The public key (1,984 B) and the signature (3,373 B) match the RFC's row exactly.
  </p>

  <div style="margin-top:1rem">
    <h3 style="font-size:0.88rem;margin-bottom:0.6rem;color:var(--text-muted)">TLS 1.3 proposal and registry status</h3>
    <pre role="region" aria-label="TLS 1.3 proposal and registry status (scrollable)" tabindex="0">TLS draft-00: mldsa44_ed25519_sha512  → TBD6
TLS draft-00: mldsa65_ed25519_sha512  → TBD7  ← this pairing
IANA registry: no value assigned (checked 2026-10-24)
SSH draft:    ssh-ed25519-ml-dsa-65
X.509 baseline: id-MLDSA65-Ed25519-SHA512 (LAMPS draft-16)</pre>
  </div>
</section>

<!-- ── Exhibit 5: Why This Matters ── -->
<section class="exhibit" id="exhibit5">
  <div class="exhibit-header">
    <span class="exhibit-num">Exhibit 5</span>
    <h2>Why This Matters for Long-Lived Signatures</h2>
  </div>

  <p class="narrative" style="margin-bottom:1rem">
    <strong>The 25-year threat model:</strong> Data signed today may need to verify authenticity
    in 2035, 2040, or 2050. A sufficiently large, fault-tolerant quantum computer could threaten Ed25519 by then. The aim is
    that even if <em>one</em> algorithm falls — classically or via quantum — your signatures
    remain valid under the other.
  </p>

  <h3 style="font-size:0.88rem;margin-bottom:0.6rem">The crypto-lab story arc</h3>
  <div class="arc-grid">
    <div class="arc-card">
      <div class="arc-label">KEM side — key exchange</div>
      <div>X25519 → <a href="https://systemslibrarian.github.io/crypto-lab-x3dh-wire/">crypto-lab-x3dh-wire</a></div>
      <div>ML-KEM-768 → <a href="https://systemslibrarian.github.io/crypto-lab-kyber-vault/">crypto-lab-kyber-vault</a></div>
      <div>X25519 + ML-KEM-768 → <a href="https://systemslibrarian.github.io/crypto-lab-hybrid-wire/">crypto-lab-hybrid-wire</a></div>
    </div>
    <div class="arc-card arc-this">
      <div class="arc-label">Signature side — authentication ← you are here</div>
      <div>Ed25519 → <a href="https://systemslibrarian.github.io/crypto-lab-ed25519-forge/">crypto-lab-ed25519-forge</a></div>
      <div>ML-DSA-65 → <a href="https://systemslibrarian.github.io/crypto-lab-dilithium-seal/">crypto-lab-dilithium-seal</a></div>
      <div style="color:var(--composite-ok);font-weight:600">Ed25519 + ML-DSA-65 → <strong>THIS DEMO</strong></div>
    </div>
  </div>

  <h3 style="font-size:0.88rem;margin:1rem 0 0.6rem">Real-world deployment</h3>
  <p class="narrative" id="deployment-status">
    The April 2026 IETF LAMPS <strong>draft-ietf-lamps-pq-composite-sigs-16</strong>
    revision is the older construction baseline implemented in this lab.
    <a href="https://www.rfc-editor.org/info/rfc10073/">RFC 10073</a> (November 2026)
    now specifies Composite ML-DSA for X.509 as a Proposed Standard; this demo does not claim RFC conformance. TLS use is a separate work-in-progress proposal:
    <strong>draft-ietf-tls-composite-mldsa-00</strong> names
    <code>mldsa65_ed25519_sha512</code> but still uses placeholder <code>TBD7</code>;
    IANA has not assigned a TLS SignatureScheme value. SSH has
    <strong>draft-josefsson-ssh-ed25519mldsa65-01</strong>. PKI
    vendors Entrust and DigiCert have prototyped composite CA issuance. Microsoft's
    <a href="https://techcommunity.microsoft.com/blog/microsoft-security-blog/new-windows-features-to-secure-today%E2%80%99s-data-in-a-post-quantum-world/4523370">June 2026 Windows PQC update</a>
    adds composite ML-DSA (ECDSA with ML-DSA) to the Windows cryptography APIs, and its
    <a href="https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/08/next-generation-code-signing">August 2026 code-signing notice</a>
    says Windows signing moves to post-quantum signing in 2027 and &ldquo;might use new algorithms
    and hybrid signature constructions&rdquo;; neither announces composite signatures for Windows
    code signing. The scheme is designed for
    the migration period (~2025–2035) while PQ crypto earns decades of cryptanalytic confidence.
  </p>

  <div class="lab-stack">
    <p>No backends. All cryptography runs in your browser.</p>
    <p>
      <span class="chip">@noble/curves Ed25519</span>
      <span class="chip">@noble/post-quantum ML-DSA-65</span>
      <span class="chip">IETF LAMPS draft-16</span>
      <span class="chip">TLS codepoint pending</span>
    </p>
  </div>
</section>

<section id="challenge" aria-label="Challenge"></section>
`;
}

// ── Wire up events ─────────────────────────────────────────────────────────
function wireEvents(): void {
  // Theme is owned by the shared crypto-lab header (in index.html).
  let signingRevision = 0;
  function clearVerification(): void {
    hide('verify-result');
    setMechanism(null, null, null);
  }

  for (const id of ['sign-message', 'sign-context']) {
    const input = el<HTMLInputElement>(id);
    let previous = input.value;
    input.addEventListener('input', () => {
      if (input.value === previous) return;
      previous = input.value;
      signingRevision++;
      clearVerification();
      if (id === 'sign-context') hide('ctx-error');
    });
  }

  // Exhibit 1 — generate keypair
  el('gen-keypair').addEventListener('click', () => {
    signingRevision++;
    const btn = el<HTMLButtonElement>('gen-keypair');
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>Generating…';

    // Yield to DOM before heavy computation
    setTimeout(() => {
      currentKeyPair = generateCompositeKeyPair();
      currentPublicKey = compositePublicKeyFrom(currentKeyPair);
      currentSignature = null;
      hide('sign-steps');
      clearVerification();
      el<HTMLButtonElement>('verify-btn').disabled = true;
      el<HTMLButtonElement>('tamper-mldsa-btn').disabled = true;
      el<HTMLButtonElement>('tamper-ed-btn').disabled = true;

      setHtml('ed-pub', `<span class="key-value">${toHex(currentKeyPair.ed25519.publicKey).slice(0, 16)}…</span>`);
      setHtml('pq-pub', `<span class="key-value">${toHex(currentKeyPair.mldsa.publicKey).slice(0, 16)}…</span>`);

      show('keypair-result');
      btn.disabled = false;
      btn.textContent = 'Regenerate Keypair';

      // Enable sign button
      const signBtn2 = el<HTMLButtonElement>('sign-btn');
      signBtn2.disabled = false;
      signBtn2.removeAttribute('aria-disabled');

      // Enable break simulation buttons
      const noBreakBtn = el<HTMLButtonElement>('sim-no-break');
      noBreakBtn.disabled = false;
      noBreakBtn.removeAttribute('aria-disabled');
      const mldsaBreakBtn = el<HTMLButtonElement>('sim-mldsa-break');
      mldsaBreakBtn.disabled = false;
      mldsaBreakBtn.removeAttribute('aria-disabled');
      const qBreakBtn = el<HTMLButtonElement>('sim-quantum-break');
      qBreakBtn.disabled = false;
      qBreakBtn.removeAttribute('aria-disabled');
      const dBreakBtn = el<HTMLButtonElement>('sim-double-break');
      dBreakBtn.disabled = false;
      dBreakBtn.removeAttribute('aria-disabled');

      // Show the message a forgery would target, given what is in the form now.
      setText('forged-msg', new TextDecoder().decode(forgedMessageFor(readMessage())));
      el('double-break-text').textContent = DOUBLE_BREAK_NARRATIVE;
    }, 10);
  });

  // Exhibit 2 — sign
  el('sign-btn').addEventListener('click', () => {
    if (!currentKeyPair) return;
    const ctx = readContext();
    if (ctx === null) return;
    const keyPair = currentKeyPair;
    const msg = readMessage();
    const revision = signingRevision;
    const btn = el<HTMLButtonElement>('sign-btn');
    clearVerification();
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>Signing…';

    setTimeout(() => {
      if (revision !== signingRevision || keyPair !== currentKeyPair) {
        btn.disabled = false;
        btn.textContent = 'Sign with Composite';
        return;
      }
      currentSignature = compositeSign(keyPair, msg, ctx);

      setText('sig-len', String(currentSignature.length));
      const hexEl = el('sig-hex');
      hexEl.textContent = hexEl.classList.contains('expanded')
        ? toHex(currentSignature)
        : toHex(currentSignature.slice(0, 48)) + '…';
      renderSigStructure(currentSignature);
      clearVerification();
      show('sign-steps');

      // Enable remaining buttons
      const verifyBtnEl = el<HTMLButtonElement>('verify-btn');
      verifyBtnEl.disabled = false;
      verifyBtnEl.removeAttribute('aria-disabled');
      const tamperMldsaBtnEl = el<HTMLButtonElement>('tamper-mldsa-btn');
      tamperMldsaBtnEl.disabled = false;
      tamperMldsaBtnEl.removeAttribute('aria-disabled');
      const tamperEdBtnEl = el<HTMLButtonElement>('tamper-ed-btn');
      tamperEdBtnEl.disabled = false;
      tamperEdBtnEl.removeAttribute('aria-disabled');

      btn.disabled = false;
      btn.textContent = 'Sign with Composite';
    }, 10);
  });

  // Expand signature hex
  el('expand-sig').addEventListener('click', () => {
    if (!currentSignature) return;
    const hexEl = el('sig-hex');
    const expandBtn = el<HTMLButtonElement>('expand-sig');
    if (hexEl.classList.contains('expanded')) {
      hexEl.textContent = toHex(currentSignature.slice(0, 48)) + '…';
      hexEl.classList.remove('expanded');
      expandBtn.textContent = 'Show full signature';
      expandBtn.setAttribute('aria-expanded', 'false');
    } else {
      hexEl.textContent = toHex(currentSignature);
      hexEl.classList.add('expanded');
      expandBtn.textContent = 'Collapse';
      expandBtn.setAttribute('aria-expanded', 'true');
    }
  });

  // Copy full signature hex to clipboard
  el('copy-sig').addEventListener('click', async () => {
    if (!currentSignature) return;
    const btn = el<HTMLButtonElement>('copy-sig');
    try {
      await navigator.clipboard.writeText(toHex(currentSignature));
      btn.textContent = 'Copied ✓';
    } catch {
      btn.textContent = 'Copy failed';
    }
    setTimeout(() => { btn.textContent = 'Copy hex'; }, 1500);
  });

  // Exhibit 2 — verify
  el('verify-btn').addEventListener('click', () => {
    if (!currentSignature || !currentPublicKey) return;
    renderSigStructure(currentSignature); // clean — no bytes highlighted
    verifyAndDisplay(currentSignature, 'Clean signature');
  });

  el('tamper-mldsa-btn').addEventListener('click', () => {
    if (!currentSignature) return;
    const tampered = tamperMldsaPortion(currentSignature);
    renderSigStructure(tampered, currentSignature); // light the flipped ML-DSA bytes
    verifyAndDisplay(tampered, 'Tampered ML-DSA portion');
  });

  el('tamper-ed-btn').addEventListener('click', () => {
    if (!currentSignature) return;
    const tampered = tamperEd25519Portion(currentSignature);
    renderSigStructure(tampered, currentSignature); // light the flipped Ed25519 bytes
    verifyAndDisplay(tampered, 'Tampered Ed25519 portion');
  });

  // Exhibit 3 — break simulations (all three share one honest renderer)
  wireBreakButton('sim-no-break', 'Simulate Forgery Attempt', 'no-break-result', 'none');
  wireBreakButton('sim-mldsa-break', 'Simulate ML-DSA Break', 'mldsa-break-result', 'mldsa');
  wireBreakButton('sim-quantum-break', 'Simulate Quantum Break', 'quantum-break-result', 'quantum');
  wireBreakButton('sim-double-break', 'Simulate Double Break', 'double-break-result', 'double');
}

type BreakKind = 'none' | 'mldsa' | 'quantum' | 'double';

function statusCell(valid: boolean): string {
  return valid
    ? '<span class="status-ok">✓ VALID</span>'
    : '<span class="status-fail">✗ INVALID</span>';
}

const GUARD_NAME = { ed25519: 'Ed25519', mldsa: 'ML-DSA-65' } as const;
const GUARD_KIND = { ed25519: 'classical', mldsa: 'post-quantum' } as const;

/**
 * Everything below is read off the forgery attempt, not off which button was
 * pressed: `caughtBy` is derived from compositeVerify's per-component output,
 * and each half reports whether the attacker signed it with the honest key.
 */
function renderBreakResult(r: BreakResult): string {
  let verdict: string;
  if (r.forgedValid) {
    verdict =
      '<strong style="color:var(--danger)">Composite FORGED.</strong> Both components verified, so the composite accepted the forgery. This is the residual risk — defense in depth, not invincibility.';
  } else if (r.caughtBy === 'both') {
    verdict =
      '<strong style="color:var(--success)">Both halves caught the forgery.</strong> The attacker held neither signing key, so neither component verified and the composite rejects twice over.';
  } else if (r.caughtBy === 'none') {
    verdict =
      '<strong style="color:var(--danger)">Unexpected: the composite rejected but no component did.</strong>';
  } else {
    const guardName = GUARD_NAME[r.caughtBy];
    const guardKind = GUARD_KIND[r.caughtBy];
    verdict = `<strong style="color:var(--success)">${guardName} caught the forgery.</strong> One algorithm was broken, but the intact ${guardKind} component held — so the composite rejects.`;
  }
  if (!r.legitValid) {
    verdict +=
      ' <strong style="color:var(--danger)">Harness fault: an honest signature over this message did not verify.</strong>';
  }

  // What the attacker actually had for each half, from the attempt itself.
  const mldsaNote = r.mldsa.usedHonestKey
    ? 'forged with the broken algorithm'
    : 'signed with the attacker\u2019s own key';
  const edNote = r.ed25519.usedHonestKey
    ? 'quantum-forged via Shor'
    : 'signed with the attacker\u2019s own key';

  const compositeCell = r.forgedValid
    ? '<span class="status-comp-fail">✓ ACCEPTED — forgery succeeds</span>'
    : '<span class="status-comp-ok">✗ REJECTED — forgery stopped</span>';

  return `
    <div class="verify-panel">
      <div class="verify-row">
        <span style="color:var(--pq-color)">ML-DSA-65 (${mldsaNote}):</span>
        <span>${statusCell(r.forgedMldsaValid)}</span>
      </div>
      <div class="verify-row">
        <span style="color:var(--ed-color)">Ed25519 (${edNote}):</span>
        <span>${statusCell(r.forgedEd25519Valid)}</span>
      </div>
      <div class="verify-row">
        <span>Forged composite:</span>
        <span>${compositeCell}</span>
      </div>
      <p class="forged-detail">Forged over &ldquo;<em>${escapeHtml(r.forgedMessageText)}</em>&rdquo;${
        r.ctx.length ? ` under the same ${r.ctx.length}-byte context` : ''
      }, verified against your public key.</p>
      <p class="narrative" style="margin-top:0.6rem">${verdict}</p>
    </div>`;
}

function wireBreakButton(
  btnId: string,
  label: string,
  resultId: string,
  kind: BreakKind
): void {
  el(btnId).addEventListener('click', () => {
    if (!currentKeyPair) return;
    const ctx = readContext();
    if (ctx === null) return;
    const btn = el<HTMLButtonElement>(btnId);
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>Simulating…';

    setTimeout(() => {
      // The forgery targets the message and context currently in the form, so
      // the attempt runs against what you actually signed.
      const msg = readMessage();
      const run =
        kind === 'none' ? simulateNoBreak :
        kind === 'mldsa' ? simulateMldsaBreak :
        kind === 'quantum' ? simulateQuantumBreak :
        simulateDoubleBreak;
      const r = run(currentKeyPair!, msg, ctx);
      // Unhide the aria-live panel first — a live region mutated while display:none
      // is not announced.
      show(resultId);
      setHtml(resultId, renderBreakResult(r));
      // Light the shared AND-gate diagram with this forgery's real verifier output,
      // so the learner sees which lock held (or, in the double break, that both fell).
      setMechanism(r.forgedEd25519Valid, r.forgedMldsaValid, r.forgedValid);
      setText('forged-msg', r.forgedMessageText);
      btn.disabled = false;
      btn.textContent = label;
    }, 10);
  });
}

function verifyAndDisplay(sig: Uint8Array, label: string): void {
  if (!currentPublicKey) return;
  const ctx = readContext();
  if (ctx === null) return;
  const msg = readMessage();

  const r = compositeVerify(currentPublicKey, msg, sig, ctx);
  setMechanism(r.ed25519Valid, r.mldsaValid, r.valid);

  const html = `
    <div style="font-size:0.8rem;color:var(--text-muted);margin-bottom:0.5rem">${label}</div>
    <div class="verify-row">
      ${verifyIcon(r.ed25519Valid)}
      <span style="color:var(--ed-color)">Ed25519 verification:</span>
      <span class="${r.ed25519Valid ? 'status-ok' : 'status-fail'}">${r.ed25519Valid ? '✓ VALID' : '✗ INVALID'}</span>
    </div>
    <div class="verify-row">
      ${verifyIcon(r.mldsaValid)}
      <span style="color:var(--pq-color)">ML-DSA-65 verification:</span>
      <span class="${r.mldsaValid ? 'status-ok' : 'status-fail'}">${r.mldsaValid ? '✓ VALID' : '✗ INVALID'}</span>
    </div>
    <div class="verify-row">
      ${verifyIcon(r.valid)}
      <span>COMPOSITE:</span>
      <span class="${r.valid ? 'status-comp-ok' : 'status-comp-fail'}">
        ${r.valid ? '✓ VALID' : `✗ INVALID ${!r.mldsaValid && r.ed25519Valid ? '(caught by ML-DSA-65)' : ''}${r.mldsaValid && !r.ed25519Valid ? '(caught by Ed25519)' : ''}${!r.mldsaValid && !r.ed25519Valid ? '(both failed)' : ''}`}
      </span>
    </div>
  `;
  // Unhide before writing so the aria-live region actually announces the result.
  show('verify-result');
  setHtml('verify-panel', html);
}

/**
 * The exhibit strip links to each exhibit; mark the one in view with
 * aria-current so its cell carries the accent underline. The band starts just
 * under the sticky top bar and covers the upper part of the viewport.
 */
function wireExhibitStrip(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip-item'));
  const sections = links
    .map((a) => document.getElementById(a.hash.slice(1)))
    .filter((s): s is HTMLElement => s !== null);
  if (!('IntersectionObserver' in window) || sections.length !== links.length) return;
  const inView = new Set<Element>();
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) inView.add(entry.target);
        else inView.delete(entry.target);
      }
      const current = sections.findIndex((s) => inView.has(s));
      links.forEach((a, i) => {
        if (i === current) a.setAttribute('aria-current', 'true');
        else a.removeAttribute('aria-current');
      });
    },
    { rootMargin: '-76px 0px -55% 0px' }
  );
  sections.forEach((s) => observer.observe(s));
}

// ── Boot ───────────────────────────────────────────────────────────────────
renderApp();
wireEvents();
wireExhibitStrip();
mountHybridSignChallenge(document.getElementById('challenge')!);

// Boot-time self-test: prove spec-prefix bytes and a full sign/verify/tamper
// round-trip in the console, so a curious visitor can confirm it's real.
// Deferred off the boot path — the ML-DSA keygen + signs are heavy enough to
// stall first paint on a phone, and nothing in the UI depends on it.
function runSelfTest(): void {
  const EXPECTED_PREFIX =
    '436f6d706f73697465416c676f726974686d5369676e61747572657332303235';
  const prefixHex = toHex(COMPOSITE_PREFIX);
  const prefixOk = prefixHex.toLowerCase() === EXPECTED_PREFIX;

  const kp = generateCompositeKeyPair();
  const pub = compositePublicKeyFrom(kp);
  const msg = new TextEncoder().encode('self-test');
  const sig = compositeSign(kp, msg);
  const clean = compositeVerify(pub, msg, sig).valid;
  const edTamper = !compositeVerify(pub, msg, tamperEd25519Portion(sig)).valid;
  const mldsaTamper = !compositeVerify(pub, msg, tamperMldsaPortion(sig)).valid;
  const ok = prefixOk && clean && edTamper && mldsaTamper;

  console.info(
    `%c[composite-sign] self-test ${ok ? 'PASSED ✓' : 'FAILED ✗'}`,
    `color:${ok ? '#00e676' : '#ff3366'};font-weight:700`,
    { prefixOk, cleanVerifies: clean, edTamperRejected: edTamper, mldsaTamperRejected: mldsaTamper }
  );
}

const ric = (window as unknown as {
  requestIdleCallback?: (cb: () => void) => void;
}).requestIdleCallback;
if (ric) ric(runSelfTest);
else setTimeout(runSelfTest, 200);
