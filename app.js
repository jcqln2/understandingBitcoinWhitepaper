'use strict';

// ── SHA-256 (Web Crypto + fallback for file://) ─────────────────────────────

async function sha256Native(message) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(message));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function sha256Fallback(message) {
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];
  const rotr = (n, x) => (x >>> n) | (x << (32 - n));
  const bytes = new TextEncoder().encode(message);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  new DataView(padded.buffer).setUint32(padded.length - 4, bitLen, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  for (let off = 0; off < padded.length; off += 64) {
    const w = new Uint32Array(64);
    for (let i = 0; i < 16; i++) {
      w[i] = new DataView(padded.buffer, off + i * 4, 4).getUint32(0, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(7, w[i - 15]) ^ rotr(18, w[i - 15]) ^ (w[i - 15] >>> 3);
      const s1 = rotr(17, w[i - 2]) ^ rotr(19, w[i - 2]) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, hh = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + hh) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

async function sha256(message) {
  if (window.crypto?.subtle) {
    try {
      return await sha256Native(message);
    } catch {
      /* fall through */
    }
  }
  return sha256Fallback(message);
}

function truncateHash(hash, len = 8) {
  return hash.slice(0, len) + '…';
}

function highlightPrefix(hash, zeros) {
  const prefix = hash.slice(0, zeros);
  const rest = hash.slice(zeros);
  return `<span class="hash-match">${prefix}</span><span class="hash-rest">${rest}</span>`;
}

// ── Init ────────────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', init);

function init() {
  initTabs();
  initHashDemo();
  initPowDemo();
  initChainDemo();
  initAttackDemo();
  initMerkleDemo();
}

// ── Tabs ────────────────────────────────────────────────────────────────────

function initTabs() {
  document.querySelectorAll('.tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((t) => {
        t.classList.remove('active');
        t.setAttribute('aria-selected', 'false');
      });
      document.querySelectorAll('.panel').forEach((p) => {
        p.classList.remove('active');
        p.hidden = true;
      });
      tab.classList.add('active');
      tab.setAttribute('aria-selected', 'true');
      const panel = document.getElementById(tab.dataset.panel);
      panel.classList.add('active');
      panel.hidden = false;
      if (tab.dataset.panel === 'math') drawProbChart();
    });
  });
}

// ── 1. Hash demo ────────────────────────────────────────────────────────────

function initHashDemo() {
  const input = document.getElementById('hash-input');
  const output = document.getElementById('hash-output');
  const status = document.getElementById('hash-status');
  let timer = null;

  async function update() {
    const val = input.value;
    if (!val) {
      output.textContent = 'Hash will appear here…';
      output.classList.remove('has-hash');
      status.textContent = 'Type above to compute SHA-256 in real time';
      return;
    }
    status.textContent = 'Computing…';
    const hash = await sha256(val);
    output.textContent = hash;
    output.classList.add('has-hash');
    status.textContent = `SHA-256 of "${val}" (${hash.length} hex chars)`;
  }

  input.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(update, 120);
  });

  input.value = 'hello, bitcoin!';
  update();
}

// ── 2. Proof of work ──────────────────────────────────────────────────────────

function initPowDemo() {
  const difficulty = document.getElementById('difficulty');
  const zerosDisplay = document.getElementById('zeros-display');
  const mineBtn = document.getElementById('mine-btn');
  const stopBtn = document.getElementById('mine-stop-btn');
  const powOutput = document.getElementById('pow-output');
  const powViz = document.getElementById('pow-viz');
  const powNonce = document.getElementById('pow-nonce');
  const powRate = document.getElementById('pow-rate');
  const hashPreview = document.getElementById('pow-hash-preview');
  let mining = false;

  difficulty.addEventListener('input', () => {
    zerosDisplay.textContent = difficulty.value;
  });

  stopBtn.addEventListener('click', () => {
    mining = false;
  });

  mineBtn.addEventListener('click', async () => {
    if (mining) return;
    mining = true;
    const zeros = parseInt(difficulty.value, 10);
    const prefix = '0'.repeat(zeros);
    const base = 'block-' + Date.now();

    mineBtn.disabled = true;
    stopBtn.hidden = false;
    powViz.hidden = false;
    hashPreview.hidden = false;
    powOutput.textContent = 'Mining in progress…';

    let nonce = 0;
    const start = performance.now();
    let lastTick = start;
    let tickCount = 0;

    while (mining && nonce < 2000000) {
      const hash = await sha256(base + nonce);
      tickCount++;
      nonce++;

      if (nonce % 40 === 0) {
        const now = performance.now();
        const elapsed = (now - start) / 1000;
        const rate = Math.round(tickCount / Math.max(elapsed, 0.001));
        powNonce.textContent = nonce.toLocaleString();
        powRate.textContent = rate.toLocaleString();
        hashPreview.innerHTML = highlightPrefix(hash, Math.min(zeros, hash.length));
        await new Promise((r) => requestAnimationFrame(r));
      }

      if (hash.startsWith(prefix)) {
        const elapsed = ((performance.now() - start) / 1000).toFixed(2);
        powOutput.textContent =
          `✓ Valid block found!\n` +
          `Attempts: ${nonce.toLocaleString()} (${elapsed}s)\n` +
          `nonce = ${nonce}\n` +
          `hash  = ${hash}`;
        hashPreview.innerHTML = highlightPrefix(hash, zeros);
        break;
      }
    }

    if (mining && nonce >= 2000000) {
      powOutput.textContent = 'No solution in 2M tries — try fewer leading zeros.';
    }

    mining = false;
    mineBtn.disabled = false;
    stopBtn.hidden = true;
  });
}

// ── 3. Chain visualization ────────────────────────────────────────────────────

function initChainDemo() {
  const chainViz = document.getElementById('chain-viz');
  const chainStatus = document.getElementById('chain-status');
  let blocks = [];
  let fork = null;

  async function buildGenesis() {
    const hash = await sha256('genesis-block');
    blocks.push({ index: 0, label: 'Genesis', data: 'genesis-block', hash, prevHash: '00000000' });
  }

  async function addBlock(data) {
    const prev = blocks[blocks.length - 1];
    const hash = await sha256(prev.hash + data);
    blocks.push({
      index: blocks.length,
      label: `Block ${blocks.length}`,
      data,
      hash,
      prevHash: prev.hash,
    });
  }

  async function renderChain() {
    chainViz.innerHTML = '';

    const mainRow = document.createElement('div');
    mainRow.className = 'chain-row main-chain';

    for (let i = 0; i < blocks.length; i++) {
      const b = blocks[i];
      if (i > 0) {
        const arrow = document.createElement('div');
        arrow.className = 'chain-arrow';
        arrow.innerHTML = `<span class="arrow-line">→</span><span class="arrow-hash">${truncateHash(b.prevHash, 6)}</span>`;
        mainRow.appendChild(arrow);
      }
      const box = document.createElement('div');
      box.className = 'block-box' + (i === blocks.length - 1 ? ' latest' : '');
      box.innerHTML = `
        <div class="block-label">${b.label}</div>
        <div class="block-hash">${truncateHash(b.hash, 10)}</div>
      `;
      mainRow.appendChild(box);
    }
    chainViz.appendChild(mainRow);

    if (fork) {
      const forkRow = document.createElement('div');
      forkRow.className = 'chain-row fork-chain';
      const forkBlock = document.createElement('div');
      forkBlock.className = 'block-box fork rejected';
      forkBlock.innerHTML = `
        <div class="block-label">Attacker fork</div>
        <div class="block-hash">${truncateHash(fork.hash, 10)}</div>
        <div class="block-note">Shorter chain — rejected</div>
      `;
      forkRow.appendChild(forkBlock);
      chainViz.appendChild(forkRow);
      chainStatus.textContent =
        `Main chain: ${blocks.length} blocks. Fork at block ${fork.atIndex} is shorter — honest chain wins.`;
    } else {
      chainStatus.textContent =
        `Main chain: ${blocks.length} block${blocks.length === 1 ? '' : 's'}. Click "Add honest block" to extend it.`;
    }
  }

  document.getElementById('add-block-btn').addEventListener('click', async () => {
    fork = null;
    await addBlock('tx-data-' + Date.now());
    await renderChain();
  });

  document.getElementById('fork-btn').addEventListener('click', async () => {
    if (blocks.length < 2) return;
    const parent = blocks[blocks.length - 2];
    const forkHash = await sha256(parent.hash + 'attacker-tx');
    fork = { atIndex: blocks.length - 1, hash: forkHash, prevHash: parent.hash };
    await renderChain();
  });

  (async () => {
    await buildGenesis();
    await addBlock('block-1-data');
    await addBlock('block-2-data');
    await renderChain();
  })();
}

// ── 4. Attacker probability ───────────────────────────────────────────────────

function factorial(n) {
  let r = 1;
  for (let i = 2; i <= n; i++) r *= i;
  return r;
}

function poissonPMF(k, lambda) {
  return (Math.pow(lambda, k) * Math.exp(-lambda)) / factorial(k);
}

function attackerProbability(q, z) {
  if (q >= 0.5) return 1;
  const p = 1 - q;
  const lambda = z * (q / p);
  let sum = 0;
  const terms = Math.min(z + 40, 200);
  for (let k = 0; k <= terms; k++) {
    const poisson = poissonPMF(k, lambda);
    const exponent = z - k;
    if (exponent <= 0) sum += poisson;
    else sum += poisson * (1 - Math.pow(q / p, exponent));
  }
  return Math.max(0, Math.min(1, 1 - sum));
}

function initAttackDemo() {
  const qPower = document.getElementById('q-power');
  const zBlocks = document.getElementById('z-blocks');
  const qDisplay = document.getElementById('q-display');
  const zDisplay = document.getElementById('z-display');
  const attackProb = document.getElementById('attack-prob');
  const attackMeta = document.getElementById('attack-meta');
  const resultBox = document.getElementById('attack-result');

  function updateAttackProb() {
    const q = parseInt(qPower.value, 10) / 100;
    const z = parseInt(zBlocks.value, 10);
    const p = 1 - q;
    const lambda = z * (q / p);
    qDisplay.textContent = qPower.value + '%';
    zDisplay.textContent = z;
    const prob = attackerProbability(q, z);
    attackProb.textContent = (prob * 100).toFixed(4) + '%';
    attackMeta.textContent = `λ = ${lambda.toFixed(3)}  ·  p = ${(p * 100).toFixed(0)}% honest`;
    resultBox.classList.add('updated');
    setTimeout(() => resultBox.classList.remove('updated'), 300);
    drawProbChart();
  }

  qPower.addEventListener('input', updateAttackProb);
  zBlocks.addEventListener('input', updateAttackProb);
  updateAttackProb();
}

function drawProbChart() {
  const canvas = document.getElementById('prob-chart');
  const qPower = document.getElementById('q-power');
  const zBlocks = document.getElementById('z-blocks');
  if (!canvas || !qPower || !zBlocks) return;

  const q = parseInt(qPower.value, 10) / 100;
  const ctx = canvas.getContext('2d');
  const w = canvas.width;
  const h = canvas.height;
  const pad = { top: 20, right: 20, bottom: 35, left: 50 };
  const plotW = w - pad.left - pad.right;
  const plotH = h - pad.top - pad.bottom;

  ctx.clearRect(0, 0, w, h);

  const points = [];
  for (let z = 1; z <= 12; z++) points.push({ z, p: attackerProbability(q, z) });
  const maxP = Math.max(...points.map((pt) => pt.p), 0.001);

  ctx.strokeStyle = '#f0d0e0';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = pad.top + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(w - pad.right, y);
    ctx.stroke();
  }

  ctx.beginPath();
  ctx.strokeStyle = '#d4739a';
  ctx.lineWidth = 2.5;
  points.forEach((pt, i) => {
    const x = pad.left + ((pt.z - 1) / 11) * plotW;
    const y = pad.top + plotH - (pt.p / maxP) * plotH;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  const currentZ = parseInt(zBlocks.value, 10);
  const cx = pad.left + ((currentZ - 1) / 11) * plotW;
  const cy = pad.top + plotH - (attackerProbability(q, currentZ) / maxP) * plotH;
  ctx.fillStyle = '#c9a0dc';
  ctx.beginPath();
  ctx.arc(cx, cy, 6, 0, Math.PI * 2);
  ctx.fill();

  ctx.fillStyle = '#7a6570';
  ctx.font = '11px Quicksand, sans-serif';
  ctx.textAlign = 'center';
  for (let z = 1; z <= 12; z++) {
    ctx.fillText(z, pad.left + ((z - 1) / 11) * plotW, h - 10);
  }
  ctx.textAlign = 'right';
  ctx.fillText((maxP * 100).toFixed(1) + '%', pad.left - 6, pad.top + 4);
  ctx.fillText('0%', pad.left - 6, pad.top + plotH);
  ctx.textAlign = 'center';
  ctx.fillText('Confirmations (z)', w / 2, h - 2);
}

// ── 5. Merkle tree (SVG + click to tamper) ────────────────────────────────────

function initMerkleDemo() {
  const viz = document.getElementById('merkle-viz');
  const rootOut = document.getElementById('merkle-root-out');
  const txs = ['Alice→Bob 1 BTC', 'Bob→Carol 0.5', 'Carol→Dave 0.2', 'Dave→Eve 0.1'];
  const tampered = [false, false, false, false];

  async function computeTree() {
    const leafHashes = await Promise.all(
      txs.map((tx, i) => sha256(tampered[i] ? tx + ' [TAMPERED]' : tx))
    );
    const h12 = await sha256(leafHashes[0] + leafHashes[1]);
    const h34 = await sha256(leafHashes[2] + leafHashes[3]);
    const root = await sha256(h12 + h34);
    return { leafHashes, h12, h34, root };
  }

  async function render() {
    const { leafHashes, h12, h34, root } = await computeTree();

    viz.innerHTML = `
      <svg class="merkle-svg" viewBox="0 0 520 220" xmlns="http://www.w3.org/2000/svg">
        <line x1="260" y1="50" x2="130" y2="100" class="merkle-line"/>
        <line x1="260" y1="50" x2="390" y2="100" class="merkle-line"/>
        <line x1="130" y1="100" x2="65" y2="160" class="merkle-line"/>
        <line x1="130" y1="100" x2="195" y2="160" class="merkle-line"/>
        <line x1="390" y1="100" x2="325" y2="160" class="merkle-line"/>
        <line x1="390" y1="100" x2="455" y2="160" class="merkle-line"/>

        <g class="merkle-node-svg root" transform="translate(210,20)">
          <rect width="100" height="36" rx="8"/>
          <text x="50" y="23" text-anchor="middle">Root</text>
        </g>
        <g class="merkle-node-svg" transform="translate(80,80)">
          <rect width="100" height="36" rx="8"/>
          <text x="50" y="23" text-anchor="middle">H(1∥2)</text>
        </g>
        <g class="merkle-node-svg" transform="translate(340,80)">
          <rect width="100" height="36" rx="8"/>
          <text x="50" y="23" text-anchor="middle">H(3∥4)</text>
        </g>

        ${txs.map((tx, i) => {
          const x = [15, 150, 290, 425][i];
          const cls = tampered[i] ? 'leaf tampered' : 'leaf';
          const label = tampered[i] ? `tx${i + 1} ✦` : `tx${i + 1}`;
          return `
            <g class="merkle-node-svg ${cls}" data-idx="${i}" transform="translate(${x},150)" style="cursor:pointer">
              <rect width="90" height="44" rx="8"/>
              <text x="45" y="18" text-anchor="middle" class="tx-label">${label}</text>
              <text x="45" y="34" text-anchor="middle" class="tx-sub">${truncateHash(leafHashes[i], 5)}</text>
            </g>`;
        }).join('')}
      </svg>
    `;

    rootOut.textContent = `Merkle root: ${root}`;
    rootOut.classList.toggle('tampered', tampered.some(Boolean));

    viz.querySelectorAll('.merkle-node-svg.leaf, .merkle-node-svg.tampered').forEach((node) => {
      node.addEventListener('click', async () => {
        const idx = parseInt(node.dataset.idx, 10);
        tampered[idx] = !tampered[idx];
        await render();
      });
    });
  }

  render();
}
