// Dot matrix: colour waves drift through a grid of dots that fills the viewport.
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
  const reach = Math.hypot(width, height);
  const intro = Math.min(1, t / 1.6) * (reach + 200);
  const band = ((t * 0.45) % 1) * (width + height + 600) - 300;

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  for (let y = 0; y < height + GAP; y += GAP) {
    for (let x = 0; x < width + GAP; x += GAP) {
      // Slow layered waves, 0..1.
      let v =
        Math.sin(x * 0.011 + t * 0.7 + Math.sin(y * 0.008 - t * 0.3) * 2) +
        Math.sin(y * 0.013 - t * 0.5 + Math.sin(x * 0.006 + t * 0.2) * 2.4) +
        Math.sin((x + y) * 0.007 + t * 0.4);
      v = v / 6 + 0.5;
      v = v * v * (3 - 2 * v);
      let hue = (x * 0.0009 + y * 0.0006 + t * 0.05 + v * 0.35) % 1;

      let lift = energy * 0.25;
      // Unpacking: a diagonal band sweeps across like a scanner.
      if (sweep > 0.01) {
        const off = x + y * 0.6 - band;
        if (off > -260 && off < 260) lift += Math.exp(-(off * off) / 9000) * sweep;
      }

      // Opening reveal radiates from the centre.
      const fromCentre = Math.hypot(x - width / 2, y - height / 2);
      const shown = Math.min(1, Math.max(0, (intro - fromCentre) / 200));
      if (shown <= 0) continue;
      lift += Math.exp(-((intro - fromCentre - 60) ** 2) / 5000) * (intro < reach + 100 ? 0.9 : 0);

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
