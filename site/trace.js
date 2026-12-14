// Orthographic projection of a small circuit. All drawing is local, with no GPU dependency.
function traceModel() {
  const panel = document.querySelector(".model");
  const scene = panel.querySelector("#scene");
  const motion = panel.querySelector("#motion");
  const g = scene.getContext("2d");
  const light = motion.getContext("2d");
  if (!g || !light) return null;
  const blue = ["#1460ff", "#2e92ff", "#78cdff", "#d4faff"];
  const amber = ["#f13f11", "#ff6926", "#ffad65", "#fff1bd"];
  const width = 840, height = 560;
  const origin = [142, 306];
  const ends = [[499, 173], [499, 430]];
  const iso = ([cx, cy], x, y, z) => [cx + x - y, cy + (x + y) * .485 - z];
  const sky = ["#005cef", "#138bff", "#64e1ff", "#e7ffff"];
  let network = true;
  let selected = 1;
  const palette = id => id === 0 ? blue : network ? sky : amber;
  let seed;
  function random() {
    seed = (1664525 * seed + 1013904223) >>> 0;
    return seed / 4294967296;
  }

  function gradient(x, y, dx, dy, ...colors) {
    const fill = g.createLinearGradient(x, y, x + dx, y + dy);
    colors.forEach((c, i) => fill.addColorStop(i / (colors.length - 1), c));
    return fill;
  }
  function line(points, stroke, weight = 1, fill = null) {
    g.beginPath();
    for (const point of points) g.lineTo(...point);
    if (fill) {
      g.closePath();
      g.fillStyle = fill;
      g.fill();
    }
    if (stroke) {
      g.strokeStyle = stroke;
      g.lineWidth = weight;
      g.stroke();
    }
  }
  function glow(ctx, [x, y], rx, ry, color, alpha) {
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(rx, ry);
    const halo = ctx.createRadialGradient(0, 0, 0, 0, 0, 1);
    halo.addColorStop(0, color);
    halo.addColorStop(.33, color + "84");
    halo.addColorStop(1, color + "00");
    ctx.globalAlpha *= alpha;
    ctx.fillStyle = halo;
    ctx.fillRect(-1, -1, 2, 2);
    ctx.restore();
  }
  function spark(ctx, p, color, size) {
    glow(ctx, p, size * 4, size * 4, color, .68);
    glow(ctx, p, size * 8, size * .45, color, .8);
    glow(ctx, p, size, size, "#f7ffff", 1);
  }
  function board() {
    const p = (x, y) => iso(origin, x, y, 0);
    glow(g, [316, 274], 410, 315, "#083596", .29);
    for (let i = -600; i < 600; i += 32) {
      line([p(i, -660), p(i, 600)], "#1c61ca42", .7);
      line([p(-660, i), p(660, i)], "#1c61ca42", .7);
      for (let j = -600; j < 600; j += 32) {
        const [x, y] = p(i, j);
        if (x < 0 || x > width || y < 0 || y > height) continue;
        if (random() > .83) {
          line([[x - 3, y], [x + 3, y]], "#68a7ff91");
          line([[x, y - 3], [x, y + 3]], "#68a7ff91");
        } else {
          g.fillStyle = "#528cff88";
          g.fillRect(x - .8, y - .8, 1.6, 1.6);
        }
      }
    }
    // Etched traces run along the two board axes and end at vias.
    for (let i = 0; i < 84; i++) {
      const x = Math.floor(random() * 450) - 70;
      const y = Math.floor(random() * 620) - 500;
      const l = random() * 110 + 16;
      const via = p(x + l + 26, y + 26);
      line([p(x, y), p(x + l, y), via, p(x + l + 42, y + 26)], "#2264cf59", .8);
      if (i % 3 === 0) spark(g, via, blue[1], 2.2);
    }
    g.globalCompositeOperation = "destination-in";
    g.save();
    g.translate(310, 283);
    g.scale(465, 282);
    const fade = g.createRadialGradient(0, 0, 0, 0, 0, 1);
    fade.addColorStop(.15, "#000");
    fade.addColorStop(.58, "#0009");
    fade.addColorStop(1, "#0000");
    g.fillStyle = fade;
    g.fillRect(-2, -2, 4, 4);
    g.restore();
    g.globalCompositeOperation = "source-over";
  }

  function rim(center, half, z) {
    const a = half, b = a - 4;
    return [[-a,-b],[-b,-a],[b,-a],[a,-b],[a,b],[b,a],[-b,a],[-a,b]]
      .map(([x,y]) => iso(center, x, y, z));
  }
  function plate(center, radius, z, thickness, colors) {
    const [x, y] = center;
    const top = rim(center, radius, z);
    const base = rim(center, radius, z - thickness);
    const [dark, mid, edge] = colors;
    const under = gradient(x - radius * 2, 0, radius * 4, 0,
      mid + "b8", "#030b22", dark + "bb", "#061133", mid + "bb");
    line(base, mid + "af", 1, "#040f2e");
    line([...top.slice(2), ...base.slice(2).reverse()], edge + "cc", .8, under);
    for (let i = 2; i < 8; i++) line([top[i], base[i]], edge + "a8", .8);
    const surface = gradient(x - radius, y - z - radius, 1.2 * radius, 2 * radius,
      dark + "dd", "#061437f2", mid + "92");
    line(top, edge, 1.5, surface);
    line(rim(center, radius - 3, z), mid, .8, "#07122c4d");
  }
  function chip() {
    const p = (x, y, z) => iso(origin, x, y, z);
    glow(g, origin, 184, 116, blue[0], .6);
    for (let a = 0; a < 3; a++) line(rim(origin, 56 + a * 7, 0), blue[1] + "77", 1, "#06268612");
    for (let i = -41; i <= 42; i += 5) {
      for (const side of [-1, 1]) {
        for (const swap of [true, false]) {
          const pin = (r, z) => swap ? p(r * side, i, z) : p(i, r * side, z);
          line([pin(89 + random() * 73, 0), pin(51, 0)], blue[1] + "52", .7);
          line([pin(58, 0), pin(53, 0), pin(51, 6), pin(45, 6)], blue[2] + "ab", 1.4);
        }
      }
    }
    plate(origin, 48, 13, 9, blue);
    plate(origin, 45, 26, 6, blue);
    for (let i = -39; i <= 39; i += 3) {
      line([p(41, i, 26), p(41, i, 48)], blue[1] + "ce", 1);
      line([p(i, 41, 26), p(i, 41, 48)], blue[2] + "b6", 1);
    }
    glow(g, p(0, 0, 24), 116, 48, blue[1], .64);
    plate(origin, 43, 52, 12, blue);
    plate(origin, 39, 62, 6, blue);
    for (let i = 0; i < 3; i++) {
      line(rim(origin, 34 - i * 2, 62), blue[2] + "75", .65, "#0756ec25");
    }
    g.save();
    g.shadowColor = blue[1];
    g.shadowBlur = 10;
    line([p(-17, -10, 63), p(-5, 0, 63), p(-17, 10, 63)], "#f2fcff", 5);
    line([p(2, 10, 63), p(18, 10, 63)], "#f2fcff", 5);
    g.restore();
    spark(g, p(36, 36, 59), blue[2], 5);
    spark(g, p(-41, 36, 51), blue[1], 4);
    g.setLineDash([2,4]);
    line([[142, 147],[142, 193]], "#8acbffbc", 1.2);
    g.setLineDash([]);
    spark(g, [142, 195], blue[2], 4);
  }

  function endpoint(id) {
    const base = ends[id];
    const colors = palette(id);
    const [dark, mid, edge, shine] = colors;
    const [cx, cy] = base;
    const active = selected === id;
    glow(g, base, 122, 72, dark, active ? .56 : .33);
    for (let i = 0; i < 3; i++) {
      g.beginPath();
      g.ellipse(cx, cy, 60 + i * 13, 27 + i * 6, 0, 0, Math.PI * 2);
      g.strokeStyle = mid + (active ? "9e" : "55");
      g.lineWidth = i === 0 ? 1.6 : .8;
      if (i === 2) g.setLineDash([1, 4]);
      g.stroke();
      g.setLineDash([]);
    }
    if (active) {
      g.strokeStyle = edge;
      g.lineWidth = 2;
      for (let i = 0; i < 4; i++) {
        const angle = i * Math.PI / 2;
        g.beginPath();
        g.ellipse(cx, cy, 80, 36, 0, angle - .24, angle + .24);
        g.stroke();
      }
    }
    plate(base, 26, 6, 5, colors);
    glow(g, [cx,cy - 6], 58, 19, mid, .95);
    if (network) {
      // A test notification is represented by an envelope at each attempt.
      const point = (x, z, depth = 0) => iso(base, depth, -x, 17 + z);
      const envelope = d => [[-42,0],[42,0],[42,57],[-42,57]].map(([x,z]) => point(x,z,d));
      const front = envelope(0), back = envelope(-7);
      glow(g, [cx,cy - 46], 108, 92, mid, active ? .59 : .34);
      g.save();
      g.shadowColor = dark;
      g.shadowBlur = active ? 12 : 5;
      line(back, mid, 2, dark + "a8");
      line([back[3],back[2],front[2],front[3]], edge, 1, mid + "df");
      line([back[0],back[3],front[3],front[0]], edge, 1.3, dark + "be");
      line(front, shine, 1.9, gradient(cx - 36, cy - 83, 54, 80, edge + "bd", dark + "bc", mid));
      line([front[0], point(0,40), front[1]], edge, 1.8);
      line([front[3],front[2],point(0,20)], shine, 2.2, mid);
      for (let i = 0; i < 3; i++) {
        const baseZ = 48 - i * 13;
        line([point(-80 - i % 2 * 18, baseZ),point(-59, baseZ)], edge, 1.5);
      }
      g.restore();
      spark(g, front[2], edge, active ? 6 : 3.5);
      spark(g, front[0], edge, 4);
      return;
    }
    // Standing sheets have a lit bevel, a folded corner and depth along the board.
    const p = (x, z, depth = 0) => iso(base, depth, -x, 13 + z);
    const face = d => [[-28,0],[28,0],[28,62],[11,79],[-28,79]]
      .map(([x,z]) => p(x,z,d));
    glow(g, [cx,cy - 60], 83, 91, dark, active ? .51 : .31);
    g.save();
    g.shadowColor = mid;
    g.shadowBlur = active ? 12 : 5;
    line(face(-7), mid, 1.5, dark + "64");
    line([face(-7)[4],face(-7)[3],face(0)[3],face(0)[4]], edge, 1, mid + "af");
    line([face(-7)[0],face(-7)[4],face(0)[4],face(0)[0]], edge, 1, dark + "bc");
    line(face(0), shine, 1.7, gradient(cx - 28, cy - 89, 46, 85, edge + "b0", dark + "65", mid + "a2"));
    line([p(11,79),p(11,62),p(28,62)], shine, 1.4, edge + "cf");
    if (id === 0) {
      for (let i = 0; i < 4; i++) {
        line([p(-16,50 - 9*i),p(i === 3 ? 5 : 15,50 - 9*i)], shine, 2.4);
      }
    } else {
      line([p(-10,26),p(10,46)], shine, 4);
      line([p(-10,46),p(10,26)], shine, 4);
    }
    g.restore();
    spark(g, p(11,79), edge, active ? 6 : 3.5);
    spark(g, p(-23,1), edge, 5);
  }

  // A fan of filaments around each cubic route projects into a single syscall path.
  function route(id, t, strand = 0) {
    const dir = id ? 1 : -1;
    const u = 1 - t;
    const end = ends[id];
    const v = 3 * t * u;
    const z = strand * Math.sin(t * Math.PI) * Math.sin(t * 5 + id);
    return [
      182 * u**3 + v * (345 * u + 313 * t) + end[0] * t**3 + 9 * z,
      (271 + 16 * dir) * u**3 + v * ((281 + 49 * dir) * u + (end[1] - dir * 16) * t)
        + (end[1] - 4) * t**3 + strand * v * 20 + z * 12
    ];
  }
  function ribbon(id) {
    const active = selected === id;
    const c = palette(id);
    const points = offset => Array.from({length: 81}, (_,i) => route(id,i/80,offset));
    const axis = points(0);
    const color = gradient(185, 0, 285, 0, blue[0], blue[1], blue[0], c[1], c[2]);
    g.save();
    g.globalCompositeOperation = "lighter";
    for (const weight of [62, 42, 26, 13, 6]) {
      g.globalAlpha = (active ? .55 : .36) / Math.sqrt(weight);
      line(axis, color, weight);
    }
    for (let i = 0; i < 40; i++) {
      const strand = (random() - .5) * 2.9;
      g.globalAlpha = (active ? .72 : .6) * (1 - .5 * Math.abs(strand));
      if (i % 7 === 0) g.setLineDash([1, 7]);
      line(points(strand), color, random() * 1.25 + .24);
      g.setLineDash([]);
    }
    g.globalAlpha = .9;
    line(axis, gradient(212, 0, 258, 0, blue[2], "#e5faff", c[2]), active ? 2 : 1.35);
    for (let i = 0; i < 135; i++) {
      const t = random();
      const p = route(id, t, (random() - .5) * 4.7);
      const palette = t > .63 ? c : blue;
      g.globalAlpha = random() * .82;
      g.fillStyle = palette[2];
      g.fillRect(...p, 1 + random() * 2.4, 1.3);
      if (i % 14 === 0) spark(g, p, palette[1], 2 + random() * 3);
    }
    g.restore();
  }

  function paint() {
    seed = 42;
    g.clearRect(0, 0, width, height);
    g.lineJoin = g.lineCap = "round";
    board();
    g.globalAlpha = selected === 0 ? 1 : .78;
    ribbon(0);
    g.globalAlpha = selected === 1 ? 1 : .78;
    ribbon(1);
    g.globalAlpha = 1;
    chip();
    for (const id of [0, 1]) {
      g.globalAlpha = selected === id ? 1 : .85;
      endpoint(id);
    }
    g.globalAlpha = 1;
  }
  function resize() {
    const scale = Math.min(2, window.devicePixelRatio || 1) * panel.clientWidth / width;
    if (scene.width === Math.round(width * scale) && scene.height === Math.round(height * scale)) return;
    for (const ctx of [g, light]) {
      ctx.canvas.width = Math.round(width * scale);
      ctx.canvas.height = Math.round(height * scale);
      ctx.setTransform(scale, 0, 0, scale, 0, 0);
    }
    paint();
  }
  resize();
  new ResizeObserver(resize).observe(panel);
  let visible = true;
  if ("IntersectionObserver" in window) {
    new IntersectionObserver(([entry]) => { visible = entry.isIntersecting; }).observe(panel);
  }
  function frame(t) {
    if (!visible && t != null) return;
    light.clearRect(0, 0, width, height);
    if (t == null) return;
    // Light up the worker first, travel along the syscall, then focus on the result.
    const u = Math.max(0, Math.min(1, (t - .1) / .62));
    const head = u * u * (3 - 2 * u);
    const color = head > .62 ? palette(selected) : blue;
    light.globalCompositeOperation = "lighter";
    if (t < .32) {
      const pulse = Math.sin(Math.PI * t / .32);
      glow(light, [142,244], 92, 48, blue[1], .75 * pulse);
      spark(light, [142,244], blue[2], 7 * pulse);
    }
    light.globalAlpha = Math.min(1, t * 9, (1 - t) * 5);
    for (let i = 1; i < 54; i++) {
      const at = head - i * .0045;
      if (at < 0) break;
      glow(light, route(selected, at), 6, 3, color[1], (54 - i) / 180);
    }
    spark(light, route(selected, head), color[2], 10);
    if (head === 1) {
      const [x,y] = ends[selected];
      const spread = (t - .72) / .28;
      const radius = 30 + 70 * Math.sqrt(spread);
      glow(light, [x, y - 70 * spread], 84, 76, color[1], .51);
      light.beginPath();
      light.ellipse(x, y, radius, radius * .45, 0, 0, Math.PI * 2);
      light.strokeStyle = color[2];
      light.lineWidth = 2 - spread;
      light.stroke();
    }
    light.globalAlpha = 1;
  }
  // The paths and endpoint labels both select the corresponding record.
  function pick(e) {
    const rect = motion.getBoundingClientRect();
    const x = (e.clientX - rect.left) * width / rect.width;
    const y = (e.clientY - rect.top) * height / rect.height;
    for (const id of [0,1]) {
      for (let i = 8; i <= 50; i++) {
        const [px,py] = route(id, i/50);
        if (Math.hypot(x - px, y - py) < 27) return id;
      }
    }
    return -1;
  }
  motion.addEventListener("pointermove", e => motion.classList.toggle("hot", pick(e) >= 0));
  motion.addEventListener("click", e => {
    const id = pick(e);
    if (id >= 0) panel.querySelectorAll(".target")[id].click();
  });
  return { frame, select(id, isNetwork) {
    frame(null);
    if (selected !== id || network !== isNetwork) {
      network = isNetwork;
      selected = id;
      paint();
    }
  }};
}
