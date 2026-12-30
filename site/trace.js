// The two ribbons are schematic. Event data and accessible controls live in the HTML.
function traceModel() {
  const panel = document.querySelector(".model");
  const scene = panel.querySelector("#scene").getContext("2d");
  const motion = panel.querySelector("#motion").getContext("2d");
  if (!scene || !motion) return null;
  const { PI, sin, cos } = Math;
  const width = 720, height = 500, strands = 40;
  const paper = "#f7f9fc", blue = "#174fe4", indigo = "#0e2ebf", orange = "#e44c0a";
  const ends = [[528, 110], [528, 390]];
  let network = false, selected = 1;
  const color = lane => lane === 0 ? indigo : network ? blue : orange;

  // u = progress from the worker to a result, q = position across one ribbon.
  // Vary the phase of each strand, tapering to a single point at both ends.
  function point(lane, u, q) {
    const sign = lane ? 1 : -1;
    const phase = PI * u;
    const taper = sin(phase);
    const split = Math.max(0, Math.min(1, (u - (lane ? .33 : .30)) / .46));
    const offset = 140 * split * split * (3 - 2 * split);
    const wave = 99 * sin(phase * 3.2 + q * 3.1 - .6 + sign * .15) + 50 * q;
    return [
      72 + 456 * u + 18 * taper * cos(4 * phase + q * 1.85),
      250 + sign * (offset + wave * taper + 30 * sin(2 * phase)) + 15 * taper * sin(3 * phase + .4)
    ];
  }
  function ribbon(lane) {
    const path = new Path2D();
    for (let i = 0; i < strands; i++) {
      const q = i / (strands - 1) - .5;
      path.moveTo(72, 250);
      for (let j = 1; j <= 200; j++) path.lineTo(...point(lane, j / 200, q));
    }
    return path;
  }
  const paths = [ribbon(0), ribbon(1)];
  const labels = panel.querySelectorAll(".call");
  function stroke(ctx, path, color, weight) {
    ctx.strokeStyle = color;
    ctx.lineWidth = weight;
    ctx.stroke(path);
  }
  function circle(ctx, [x, y], radius, fill, border, weight = 1) {
    const path = new Path2D();
    path.arc(x, y, radius, 0, PI * 2);
    if (fill) {
      ctx.fillStyle = fill;
      ctx.fill(path);
    }
    if (border) stroke(ctx, path, border, weight);
  }

  function grid() {
    const dots = new Path2D();
    const marks = new Path2D();
    for (let y = 10; y < height; y += 20) {
      for (let x = 12; x < width; x += 20) {
        if ((x - 72) % 200 === 0 && (y - 50) % 200 === 0) {
          marks.moveTo(x - 4, y);
          marks.lineTo(x + 4, y);
          marks.moveTo(x, y - 4);
          marks.lineTo(x, y + 4);
        } else {
          dots.rect(x - .72, y - .72, 1.44, 1.44);
        }
      }
    }
    const fade = scene.createRadialGradient(360, 250, 140, 360, 250, 410);
    fade.addColorStop(0, "#7094dc65");
    fade.addColorStop(1, "#7094dc08");
    scene.fillStyle = fade;
    scene.fill(dots);
    stroke(scene, marks, "#496cb694", .9);
  }
  function leader(x, y, to) {
    const path = new Path2D();
    path.moveTo(x, y);
    path.lineTo(x, to);
    scene.setLineDash([2, 4]);
    stroke(scene, path, "#375697", 1.1);
    scene.setLineDash([]);
  }
  function paint() {
    scene.clearRect(0, 0, width, height);
    grid();
    paths.forEach((path, lane) => {
      const ink = scene.createLinearGradient(72, 0, 528, 0);
      const stops = lane
        ? ["#0a33d3", "#6aa0ff", "#0d2dc7", network ? "#235dff" : "#ff8248", color(1)]
        : ["#0a33d3", "#1648ff", "#659cff", "#235df5", color(0)];
      stops.forEach((c, i) => ink.addColorStop(i / 4, c));
      if (lane && !network) ink.addColorStop(.64, "#cc506b");
      if (lane) stroke(scene, path, paper + "da", 7);
      stroke(scene, path, ink, 1.04);
    });
    leader(72, 190, 250);
    circle(scene, [72, 250], 15, paper, "#0b2158", 1.4);
    circle(scene, [72, 250], 10, "#0b2158");
    ends.forEach((end, lane) => {
      const tone = color(lane);
      if (labels[lane]?.offsetWidth) {
        const pin = lane ? 336 : 146;
        leader(216, lane ? 428 : 72, pin);
        circle(scene, [216, pin], 4.5, paper, tone, 1.5);
      }
      if (selected === lane) {
        circle(scene, end, 22, tone + "10", tone + "80", 1);
      }
      circle(scene, end, 14, paper, tone, 1.5);
      circle(scene, end, 10, tone);
    });
  }
  function resize() {
    const scale = Math.min(3, Math.max(1.5, (window.devicePixelRatio || 1) * panel.clientWidth / width));
    if (scene.canvas.width !== Math.round(width * scale)) {
      for (const ctx of [scene, motion]) {
        ctx.canvas.width = Math.round(width * scale);
        ctx.canvas.height = Math.round(height * scale);
        ctx.setTransform(scale, 0, 0, scale, 0, 0);
      }
    }
    paint();
  }
  resize();
  new ResizeObserver(resize).observe(panel);

  // The replay supplies the position for the current event. The static layer never
  // needs to be redrawn between events, and the explorer skips motion when requested.
  function frame(t) {
    motion.clearRect(0, 0, width, height);
    if (t == null) return;
    const u = Math.min(1, t / .78);
    const head = u * u * (3 - 2 * u);
    const tone = head > .64 ? color(selected) : indigo;
    motion.globalAlpha = Math.min(1, t * 9, (1 - t) * 7);
    if (u < 1) {
      for (let i = 0; i < strands; i += 5) {
        const ink = new Path2D();
        const q = i / (strands - 1) - .5;
        const tip = Math.max(0, head - .065 * sin(PI * head) * cos(i));
        ink.moveTo(...point(selected, tip, q));
        for (let j = 1; j <= 24; j++) {
          ink.lineTo(...point(selected, Math.max(0, tip - j * .0025), q));
        }
        stroke(motion, ink, paper, 2.8);
        stroke(motion, ink, tone, 1.8);
        circle(motion, point(selected, tip, q), 2.8, tone, paper, 1);
      }
    } else {
      const r = (t - .78) / .22;
      circle(motion, ends[selected], 12 + 30 * r, null, tone, 2.5 - r);
    }
    motion.globalAlpha = 1;
  }
  function pick(e) {
    const rect = motion.canvas.getBoundingClientRect();
    const x = (e.clientX - rect.left) * width / rect.width;
    const y = (e.clientY - rect.top) * height / rect.height;
    const scale = scene.getTransform().a;
    scene.lineWidth = 9;
    for (const lane of [1, 0]) {
      const [ex, ey] = ends[lane];
      if (Math.hypot(x - ex, y - ey) < 26) return lane;
      if (x > 92 && x < 528 && scene.isPointInStroke(paths[lane], x * scale, y * scale)) return lane;
    }
    return -1;
  }
  motion.canvas.addEventListener("pointermove", e => motion.canvas.classList.toggle("hot", pick(e) >= 0));
  motion.canvas.addEventListener("click", e => {
    const lane = pick(e);
    if (lane >= 0) panel.querySelectorAll(".target")[lane].click();
  });
  return { frame, select(lane, isNetwork) {
    frame(null);
    if (selected !== lane || network !== isNetwork) {
      network = isNetwork;
      selected = lane;
      paint();
    }
  }};
}
