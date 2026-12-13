// Dot matrix: wavy circular ripples expand continuously outward from the centre.
const canvas = document.querySelector("canvas");
const ctx = canvas.getContext("2d");
const content = document.querySelector("main");
const still = matchMedia("(prefers-reduced-motion: reduce)");
const GAP = 22; // CSS px between dots; the grid is anchored to the top-left corner
const TAU = Math.PI * 2;

let dpr = 1;
let width = 0;
let height = 0;
let frame = 0;
let energy = 0; // eased 0..1: rises while dragging files or unpacking
let sweep = 0; // eased 0..1: the loading band shown while unpacking

// Blue -> violet -> pink -> warm and back, sampled into a lookup table once.
const STOPS = [
  [66, 133, 244],
  [124, 92, 255],
  [217, 70, 239],
  [255, 99, 146],
  [255, 176, 96],
  [255, 99, 146],
  [124, 92, 255],
  [66, 133, 244], // ends where it starts, so the hue can wrap without a seam
];
const PALETTE = Array.from({ length: 64 }, (_, i) => {
  const p = (i / 63) * (STOPS.length - 1);
  const a = STOPS[Math.floor(p)];
  const b = STOPS[Math.min(STOPS.length - 1, Math.floor(p) + 1)];
  const f = p % 1;
  return "rgb(" + a.map((v, k) => Math.round(v + (b[k] - v) * f)).join(",") + ")";
});

function fit() {
  const d = Math.min(devicePixelRatio || 1, 2);
  const w = innerWidth;
  const h = innerHeight;
  if (w === width && h === height && d === dpr) return;
  dpr = d;
  width = w;
  height = h;
  canvas.width = Math.round(w * d);
  canvas.height = Math.round(h * d);
}

function draw(now) {
  const t = now / 1000;
  const cls = document.body.classList;
  const processing = cls.contains("processing");
  energy += ((cls.contains("drag") ? 1 : processing ? 0.5 : 0) - energy) * 0.06;
  sweep += ((processing ? 1 : 0) - sweep) * 0.06;

  // Dots under the text stay quiet so it remains readable.
  const box = content.getBoundingClientRect();
  const cx = box.width > 0 ? box.left + box.width / 2 : width / 2;
  const cy = box.height > 0 ? box.top + box.height / 2 : height / 2;
  const reach = Math.hypot(width, height);
  const intro = Math.min(1, t / 1.6) * (reach + 220);
  const pulse = ((t * 340) % (reach + 260)) - 130;

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  for (let y = 0; y < height + GAP; y += GAP) {
    for (let x = 0; x < width + GAP; x += GAP) {
      const dx = x - cx;
      const dy = y - cy;
      const r = Math.hypot(dx, dy);
      const angle = Math.atan2(dy, dx);

      // Organic angular undulation turns each expanding ring into a soft wave circle.
      const wobble =
        Math.sin(angle * 3 + t * 0.9) * 26 +
        Math.sin(angle * 5 - t * 0.65 + r * 0.007) * 15 +
        Math.cos(angle * 2 + t * 0.45 - r * 0.004) * 18;
      const wr = r + wobble;

      // Continuous wavy concentric ripples expanding outward from the centre.
      const w1 = Math.sin(wr * 0.022 - t * 2.2);
      const w2 = Math.sin(wr * 0.013 - t * 1.35 + Math.cos(angle * 2 - t * 0.5) * 0.85);
      let v = (w1 * 0.68 + w2 * 0.32) * 0.5 + 0.5;
      v = v * v * (3 - 2 * v);
      const hue = wr * 0.0012 - t * 0.1 + v * 0.25;

      let lift = energy * 0.25;
      // Unpacking: a brighter wavy ring pulses outward from the dropzone.
      if (sweep > 0.01) {
        const off = wr - pulse;
        if (off > -220 && off < 220) lift += Math.exp(-(off * off) / 7000) * 0.85 * sweep;
      }

      // Opening reveal expands outward as a wavy circle from the centre.
      const shown = Math.min(1, Math.max(0, (intro - wr) / 220));
      if (shown <= 0) continue;
      lift += Math.exp(-((intro - wr - 60) ** 2) / 5500) * (intro < reach + 120 ? 0.85 : 0);

      const qx = Math.max(box.left - x, 0, x - box.right);
      const qy = Math.max(box.top - y, 0, y - box.bottom);
      const quiet = 0.28 + 0.72 * Math.min(1, Math.hypot(qx, qy) / 110);

      const level = Math.min(1.6, v + lift);
      const radius = (1.2 + level * level * 2.4) * (0.75 + 0.25 * quiet);
      ctx.globalAlpha = Math.min(1, 0.3 + level * 0.6) * shown * quiet;
      ctx.fillStyle = PALETTE[Math.floor((((hue + lift * 0.12) % 1) + 1) % 1 * 63)];
      ctx.beginPath();
      ctx.arc(x, y, radius, 0, TAU);
      ctx.fill();
    }
  }
  ctx.globalAlpha = 1;
}

function loop(now) {
  fit();
  draw(now);
  if (!still.matches) frame = requestAnimationFrame(loop);
}

function restart() {
  cancelAnimationFrame(frame);
  // Reduced motion gets one settled frame, past the opening reveal.
  frame = requestAnimationFrame(still.matches ? () => loop(60000) : loop);
}

addEventListener("resize", () => still.matches && restart());
still.addEventListener("change", restart);
restart();
