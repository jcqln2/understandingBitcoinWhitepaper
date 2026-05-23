// Tab switching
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

    if (tab.dataset.panel === 'math') {
      drawProbChart();
    }
  });
});

// SHA-256 hash demo
async function sha256(message) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(message));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

const hashInput = document.getElementById('hash-input');
const hashOutput = document.getElementById('hash-output');

hashInput.addEventListener('input', async () => {
  if (!hashInput.value) {
    hashOutput.textContent = 'Hash will appear here…';
    return;
  }
  hashOutput.textContent = await sha256(hashInput.value);
});

// Proof of work simulation
const difficulty = document.getElementById('difficulty');
const zerosDisplay = document.getElementById('zeros-display');
const mineBtn = document.getElementById('mine-btn');
const powOutput = document.getElementById('pow-output');

difficulty.addEventListener('input', () => {
  zerosDisplay.textContent = difficulty.value;
});

mineBtn.addEventListener('click', async () => {
  const zeros = parseInt(difficulty.value, 10);
  const prefix = '0'.repeat(zeros);
  const base = 'block-' + Date.now();
  powOutput.textContent = 'Mining…';

  let nonce = 0;
  const start = performance.now();

  while (nonce < 500000) {
    const hash = await sha256(base + nonce);
    if (hash.startsWith(prefix)) {
      const elapsed = ((performance.now() - start) / 1000).toFixed(2);
      powOutput.textContent =
        `Found after ${nonce.toLocaleString()} tries (${elapsed}s)\n` +
        `nonce = ${nonce}\n` +
        `hash  = ${hash}`;
      return;
    }
    nonce++;
    if (nonce % 500 === 0) {
      await new Promise((r) => setTimeout(r, 0));
    }
  }
  powOutput.textContent = 'No solution found in 500k tries — try fewer leading zeros.';
});

// Chain visualization
const chainViz = document.getElementById('chain-viz');
let chainLength = 3;
let forkBlock = null;

function renderChain() {
  chainViz.innerHTML = '';
  for (let i = 0; i < chainLength; i++) {
    const chip = document.createElement('span');
    chip.className = 'block-chip';
    chip.textContent = `Block ${i}`;
    chainViz.appendChild(chip);
  }
  if (forkBlock !== null) {
    const fork = document.createElement('span');
    fork.className = 'block-chip fork';
    fork.textContent = `Fork @ ${forkBlock} (rejected)`;
    chainViz.appendChild(fork);
  }
}

document.getElementById('add-block-btn').addEventListener('click', () => {
  chainLength++;
  forkBlock = null;
  renderChain();
});

document.getElementById('fork-btn').addEventListener('click', () => {
  forkBlock = Math.max(1, chainLength - 1);
  renderChain();
});

renderChain();

// Attacker probability (Satoshi section 11)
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
  const terms = Math.min(z + 30, 200);

  for (let k = 0; k <= terms; k++) {
    const poisson = poissonPMF(k, lambda);
    const exponent = z - k;
    if (exponent <= 0) {
      sum += poisson;
    } else {
      sum += poisson * (1 - Math.pow(q / p, exponent));
    }
  }
  return Math.max(0, Math.min(1, 1 - sum));
}

const qPower = document.getElementById('q-power');
const zBlocks = document.getElementById('z-blocks');
const qDisplay = document.getElementById('q-display');
const zDisplay = document.getElementById('z-display');
const attackProb = document.getElementById('attack-prob');

function updateAttackProb() {
  const q = parseInt(qPower.value, 10) / 100;
  const z = parseInt(zBlocks.value, 10);
  qDisplay.textContent = qPower.value + '%';
  zDisplay.textContent = z;
  const prob = attackerProbability(q, z);
  attackProb.textContent = (prob * 100).toFixed(4) + '%';
  drawProbChart();
}

qPower.addEventListener('input', updateAttackProb);
zBlocks.addEventListener('input', updateAttackProb);
updateAttackProb();

// Probability chart
function drawProbChart() {
  const canvas = document.getElementById('prob-chart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const q = parseInt(qPower.value, 10) / 100;
  const w = canvas.width;
  const h = canvas.height;
  const pad = { top: 20, right: 20, bottom: 35, left: 50 };
  const plotW = w - pad.left - pad.right;
  const plotH = h - pad.top - pad.bottom;

  ctx.clearRect(0, 0, w, h);

  const points = [];
  for (let z = 1; z <= 12; z++) {
    points.push({ z, p: attackerProbability(q, z) });
  }
  const maxP = Math.max(...points.map((pt) => pt.p), 0.01);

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
    const x = pad.left + ((z - 1) / 11) * plotW;
    ctx.fillText(z, x, h - 10);
  }
  ctx.textAlign = 'right';
  ctx.fillText('100%', pad.left - 6, pad.top + 4);
  ctx.fillText('0%', pad.left - 6, pad.top + plotH);

  ctx.textAlign = 'center';
  ctx.fillText('Confirmations (z)', w / 2, h - 2);
}

// Merkle tree visualization
function renderMerkle() {
  const viz = document.getElementById('merkle-viz');
  const leaves = ['tx₁', 'tx₂', 'tx₃', 'tx₄'];
  const h1 = 'H(1+2)';
  const h2 = 'H(3+4)';
  const root = 'Merkle Root';

  viz.innerHTML = `
    <div class="merkle-row">
      ${leaves.map((l) => `<div class="merkle-node">${l}</div>`).join('')}
    </div>
    <div class="merkle-row">
      <div class="merkle-node">${h1}</div>
      <div class="merkle-node">${h2}</div>
    </div>
    <div class="merkle-row">
      <div class="merkle-node root">${root}</div>
    </div>
  `;
}

renderMerkle();
