/* The 3D server lab. Plain WebGL, no library, about 13,000 triangles.
   Every rack is a round and every server in it is a challenge. It is decoration on top of the page:
   the same links are always in the normal list, and without WebGL the canvas is simply hidden. */
(() => {
  "use strict";
  const MAX = 40, W = 1.62, D = 1.5, UH = .285, GAP = .03, BASE = .16, HEAD = .34;
  const VS = `attribute vec3 p,n,c;attribute vec2 k;attribute vec4 f;uniform mat4 vp;uniform float flip;uniform vec4 un[${MAX}];uniform vec3 off,scl,tint;
varying vec3 vP,vN,vC;varying vec2 vK;varying vec4 vF;varying float vS;
void main(){vec3 q=p*scl+off;vS=1.;if(k.y>=0.){vec4 u=un[int(k.y+.5)];q.xz+=u.zw*u.x;vS=u.y;}vP=q;vN=n;vC=c*tint;vK=k;vF=f;q.y*=flip;gl_Position=vp*vec4(q,1.);}`;
  const FS = `precision highp float;varying vec3 vP,vN,vC;varying vec2 vK;varying vec4 vF;varying float vS;uniform vec3 eye,lamp;uniform float t;
vec3 led(float s){return s<.5?vec3(.05,.055,.065):s<1.5?vec3(.10,.36,1.):s<2.5?vec3(.08,.80,.32):vec3(.95,.55,.08);}
void main(){vec3 N=normalize(vN),V=normalize(eye-vP),o;float e=vK.x;
if(e>.5&&e<1.5)o=led(vS)*1.25;
else if(e>1.5&&e<2.5){float h=fract(sin(dot(vP.xy,vec2(41.3,289.1)))*1731.);o=led(vS)*(step(.45,fract(t*(.6+h*1.9)+h*7.))*1.1+.12);}
else if(e>2.5&&e<3.5)o=vC;
else{float ed=min(min(vF.x,vF.z-vF.x),min(vF.y,vF.w-vF.y));float edge=1.-smoothstep(.002,.013,ed);
vec3 L=normalize(vec3(-.45,.85,.75)),R=normalize(vec3(.8,.35,-.75)),Q=lamp-vP;float q=1./(1.+dot(Q,Q)*.35);Q=normalize(Q);
float spec=pow(max(dot(N,normalize(L+V)),0.),38.)*.35+pow(max(dot(N,normalize(Q+V)),0.),26.)*q*.9;
o=vC*(.16+.13*N.y+0.62*max(dot(N,L),0.)+vec3(.55,.75,1.25)*.95*q*max(dot(N,Q),0.));
o+=vec3(.30,.48,.95)*max(dot(N,R),0.)*.16+spec*vec3(.16,.19,.25)+edge*(vC*.9+vec3(.012,.015,.02))*(.5+q);
if(e>3.5){vec2 g=vF.xy-vec2(vF.z-.24,vF.w*.5);o+=led(vS)*step(.5,vS)*exp(-length(g*vec2(1.,1.6))*4.2)*.32;}}
float d=length(eye-vP);o*=1.-smoothstep(17.,34.,d);gl_FragColor=vec4(pow(o,vec3(.4545)),1.);}`;
  const FLOOR_VS = `attribute vec2 a;uniform mat4 vp;varying vec2 q;void main(){q=a;gl_Position=vp*vec4(a.x,0.,a.y,1.);}`;
  const FLOOR_FS = `precision highp float;varying vec2 q;uniform vec3 eye,lamp;uniform float n;uniform vec4 rk[4];
void main(){float d=length(eye-vec3(q.x,0.,q.y)),w=.006+d*.0011;vec2 g=abs(fract(q/1.1)-.5)*1.1;float line=max(1.-smoothstep(w*.5,w*1.5,.55-g.x),1.-smoothstep(w*.5,w*1.5,.55-g.y));
float fade=1.-smoothstep(2.5,9.5,length(q));vec2 l=q-lamp.xz;float pool=.035*exp(-dot(l,l)*.16)+.012;float sh=1.;
for(int i=0;i<4;i++){if(float(i)<n){vec2 v=q-rk[i].xy;vec2 b=abs(vec2(v.x*rk[i].w-v.y*rk[i].z,v.x*rk[i].z+v.y*rk[i].w))-vec2(${(W / 2).toFixed(2)},${(D / 2).toFixed(2)});sh*=smoothstep(-.1,.75,length(max(b,0.)))*.8+.2;}}
vec3 c=(vec3(.8,.9,1.15)*pool*sh+vec3(.05,.065,.09)*line*(.4+pool*9.))*fade;gl_FragColor=vec4(pow(c,vec3(.4545)),mix(1.,.80,fade));}`;
  const TEX_VS = `attribute vec2 a;uniform mat4 vp;uniform vec3 o,r;uniform vec2 s;uniform float t,amp;varying vec2 u;varying float li;
void main(){u=a;float ph=a.x*6.2-t*4.4+a.y*1.1,z=sin(ph)*.10*a.x*amp,dz=cos(ph)*.62*a.x*amp;vec3 nn=normalize(cross(r,vec3(0.,1.,0.)));vec3 q=o+r*a.x*s.x+vec3(0.,(a.y-1.)*s.y-amp*a.x*a.x*.07,0.)+nn*z;li=1.-dz*.75;gl_Position=vp*vec4(q,1.);}`;
  const TEX_FS = `precision mediump float;uniform sampler2D m;varying vec2 u;varying float li;void main(){vec4 c=texture2D(m,vec2(u.x,1.-u.y));gl_FragColor=vec4(c.rgb*li,c.a);}`;

  const mul = (a, b) => { const o = new Float32Array(16); for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) for (let k = 0; k < 4; k++) o[i * 4 + j] += b[i * 4 + k] * a[k * 4 + j]; return o; };
  const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]], dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]], unit = a => { const l = Math.hypot(...a); return a.map(x => x / l); };
  const ease = x => 1 - Math.pow(1 - Math.max(0, Math.min(1, x)), 3);

  function mount(cv, opt) {
    let gl; try { gl = cv.getContext("webgl", { antialias: true, alpha: false, powerPreference: "high-performance" }); } catch (e) { /* no WebGL */ }
    const none = () => { cv.dataset.mode = "none"; cv.hidden = true; const s = cv.closest(".lab3d"); if (s) s.classList.add("no3d"); return null; };
    if (!gl || gl.getParameter(gl.MAX_VERTEX_UNIFORM_VECTORS) < MAX + 24) return none();
    const prog = (v, f) => { const p = gl.createProgram(); [[gl.VERTEX_SHADER, v], [gl.FRAGMENT_SHADER, f]].forEach(([k, s]) => { const o = gl.createShader(k); gl.shaderSource(o, s); gl.compileShader(o); gl.attachShader(p, o); }); gl.linkProgram(p);
      if (!gl.getProgramParameter(p, gl.LINK_STATUS)) throw new Error("scene3d: " + gl.getAttachedShaders(p).map(s => gl.getShaderInfoLog(s)).join(" ") + gl.getProgramInfoLog(p));
      const u = {}; return { p, u: n => u[n] === undefined ? (u[n] = gl.getUniformLocation(p, n)) : u[n], a: n => gl.getAttribLocation(p, n) }; };
    let P, F, T; try { P = prog(VS, FS); F = prog(FLOOR_VS, FLOOR_FS); T = prog(TEX_VS, TEX_FS); } catch (e) { console.warn(e.message); return none(); }

    // ---- build the racks
    const racks = opt.racks.slice(0, 4), rows = Math.max(...racks.map(r => r.units.length), opt.rows || 0), H = BASE + rows * (UH + GAP) + HEAD, verts = [], units = [];
    const step = opt.step || 2.3, mid = (racks.length - 1) / 2;
    function box(M, x, y, z, w, h, d, col, e = 0, id = -1) {
      const X = w / 2, Y = h / 2, Z = d / 2;
      [[[0, 0, 1], [1, 0, 0], [0, 1, 0], X, Y, Z], [[0, 0, -1], [-1, 0, 0], [0, 1, 0], X, Y, Z], [[1, 0, 0], [0, 0, -1], [0, 1, 0], Z, Y, X], [[-1, 0, 0], [0, 0, 1], [0, 1, 0], Z, Y, X], [[0, 1, 0], [1, 0, 0], [0, 0, -1], X, Z, Y], [[0, -1, 0], [1, 0, 0], [0, 0, 1], X, Z, Y]].forEach(([n, u, v, a, b, c]) => {
        const nx = n[0] * M.c + n[2] * M.s, nz = -n[0] * M.s + n[2] * M.c;
        [[-1, -1], [1, -1], [1, 1], [-1, -1], [1, 1], [-1, 1]].forEach(([i, j]) => {
          const px = x + n[0] * c + u[0] * a * i + v[0] * b * j, py = y + n[1] * c + u[1] * a * i + v[1] * b * j, pz = z + n[2] * c + u[2] * a * i + v[2] * b * j;
          verts.push(M.x + px * M.c + pz * M.s, py, M.z - px * M.s + pz * M.c, nx, n[1], nz, ...col, e, id, (i + 1) * a, (j + 1) * b, 2 * a, 2 * b);
        });
      });
    }
    const STEEL = [.045, .048, .055], DARK = [.016, .017, .02], FACE = [.03, .032, .038], BAY = [.075, .08, .092], POST = [.12, .128, .145];
    racks.forEach((r, i) => {
      const off = i - mid, yaw = -off * .2, M = r.M = { x: off * step, z: Math.abs(off) * .42, c: Math.cos(yaw), s: Math.sin(yaw) };
      box(M, 0, BASE / 2, 0, W, BASE, D, DARK); box(M, 0, H - HEAD / 2, 0, W, HEAD, D, STEEL); box(M, 0, H / 2, -D / 2 + .03, W, H, .05, DARK);
      [-1, 1].forEach(s => { box(M, s * (W / 2 - .025), H / 2, -.03, .05, H - .02, D - .1, DARK); box(M, s * (W / 2 - .045), H / 2, D / 2 - .04, .09, H, .08, POST); });
      for (let n = 0; n < rows; n++) {
        const y = H - HEAD - GAP - UH / 2 - n * (UH + GAP), u = r.units[n], w = W - .2;
        if (!u || units.length >= MAX) { box(M, 0, y, D / 2 - .12, w, UH, .04, DARK); continue; }
        const id = units.length; units.push(Object.assign({ rack: r, y, slide: 0, s: u.state }, u));
        box(M, 0, y, -.08, w, UH, D - .3, STEEL, 0, id); box(M, 0, y, D / 2 - .09, w, UH, .1, FACE, 4, id);
        for (let b = 0; b < 6; b++) { const bx = -w / 2 + .13 + b * .135; box(M, bx, y, D / 2 - .03, .115, UH - .07, .035, BAY, 0, id); box(M, bx + .038, y - UH / 2 + .062, D / 2 - .01, .016, .016, .012, BAY, 2, id); }
        for (let b = 0; b < 3; b++) box(M, .42, y - .06 + b * .06, D / 2 - .038, .3, .014, .012, DARK, 0, id);
        box(M, w / 2 - .1, y, D / 2 - .034, .055, UH - .1, .02, BAY, 1, id);
        [-1, 1].forEach(s => box(M, s * (w / 2 - .02), y, D / 2 + .005, .025, UH - .08, .09, POST, 0, id));
      }
    });
    // power and network cables on the floor
    const Z0 = D / 2 + 1.25;
    racks.forEach(r => { const fx = r.M.x + r.M.s * D / 2, fz = r.M.z + r.M.c * D / 2; r.path = [[fx, fz], [fx, Z0 + .5], [0, Z0 + .5], [0, Z0 + 4]].filter((p, i, a) => !i || Math.hypot(p[0] - a[i - 1][0], p[1] - a[i - 1][1]) > .01); r.len = 0;
      for (let i = 1; i < r.path.length; i++) { const [a, b] = [r.path[i - 1], r.path[i]], l = Math.hypot(b[0] - a[0], b[1] - a[1]); r.len += l;
        box({ x: 0, z: 0, c: 1, s: 0 }, (a[0] + b[0]) / 2, .012, (a[1] + b[1]) / 2, Math.abs(b[0] - a[0]) + .05, .024, Math.abs(b[1] - a[1]) + .05, STEEL); } });
    const nMesh = verts.length / 15; box({ x: 0, z: 0, c: 1, s: 0 }, 0, 0, 0, 1, 1, 1, [1, 1, 1], 3);
    const buf = d => { const b = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, b); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(d), gl.STATIC_DRAW); return b; };
    const mesh = buf(verts), floor = buf([-20, -20, 20, -20, 20, 20, -20, -20, 20, 20, -20, 20]);
    const cloth = []; for (let i = 0; i < 26; i++) for (let j = 0; j < 8; j++) [[0, 0], [1, 0], [1, 1], [0, 0], [1, 1], [0, 1]].forEach(([a, b]) => cloth.push((i + a) / 26, (j + b) / 8));
    const sheet = buf(cloth);
    const tex = (w, h, draw) => { const c = document.createElement("canvas"); c.width = w; c.height = h; draw(c.getContext("2d"), w, h); const t = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t); gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, c); gl.generateMipmap(gl.TEXTURE_2D); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR); return t; };
    const font = "'Segoe UI', system-ui, 'DejaVu Sans', sans-serif";
    const flagTex = tex(512, 256, (g, w, h) => { g.fillStyle = "#2c6bd1"; g.fillRect(0, 0, w, h); g.fillStyle = "#fff"; g.font = "700 128px " + font; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText("CTF", w / 2, h / 2 + 6); g.fillRect(0, 0, 14, h); });
    racks.forEach(r => { r.up = r.flag ? 1 : 0; r.tex = r.label && tex(512, 128, (g, w, h) => { g.fillStyle = "#eef1f6"; g.font = "600 68px " + font; g.textBaseline = "middle"; g.fillText(r.label, 8, h / 2 + 4); if (r.note) { g.font = "400 46px " + font; g.fillStyle = r.open ? "#66cb92" : "#9aa0aa"; g.textAlign = "right"; g.fillText(r.note, w - 8, h / 2 + 6); } }); });

    // ---- camera, drawing
    const wide = (racks.length - 1) * step + W + (opt.pad || 1.1), tall = H + (opt.sky === undefined ? 1.15 : opt.sky), TAN = Math.tan(.2);
    const cam = { yaw: 0, pitch: 0, px: 0, py: 0, eye: [0, 0, 0], inv: null }; let dpr = Math.min(devicePixelRatio || 1, 2), hover = -1, t0 = performance.now(), last = 0, clock = opt.phase || 3;
    function size() { const w = Math.max(1, Math.round(cv.clientWidth * dpr)), h = Math.max(1, Math.round(cv.clientHeight * dpr)); if (cv.width !== w || cv.height !== h) { cv.width = w; cv.height = h; } }
    const uns = new Float32Array(MAX * 4), look = {};
    function draw(age) {
      size(); const asp = cv.width / cv.height, k = opt.intro === false ? 1 : ease(age / 2.1), dist = Math.max(tall / (2 * TAN), wide / (2 * TAN * asp)) + 1.1;
      const yaw = (opt.yaw || 0) + cam.yaw + Math.sin(clock * .22) * .10 - (1 - k) * .75, pitch = (opt.pitch || .17) + cam.pitch + (1 - k) * .22, r = dist * (1 + (1 - k) * .45), ty = tall * .47;
      const eye = [Math.sin(yaw) * Math.cos(pitch) * r, ty + Math.sin(pitch) * r, Math.cos(yaw) * Math.cos(pitch) * r], f = unit(sub([0, ty, 0], eye)), s = unit(cross(f, [0, 1, 0])), u = cross(s, f);
      const n = .5, fr = 60, pr = new Float32Array([1 / (TAN * asp), 0, 0, 0, 0, 1 / TAN, 0, 0, 0, 0, (fr + n) / (n - fr), -1, 0, 0, 2 * fr * n / (n - fr), 0]);
      const vw = new Float32Array([s[0], u[0], -f[0], 0, s[1], u[1], -f[1], 0, s[2], u[2], -f[2], 0, -dot(s, eye), -dot(u, eye), dot(f, eye), 1]), vp = mul(pr, vw);
      Object.assign(look, { eye, f, s, u, asp, vp });
      const lamp = [Math.sin(clock * .5) * (wide * .42), H * .62 + Math.sin(clock * .37) * .5, D / 2 + 1.5];
      units.forEach((q, i) => { uns.set([q.slide, q.s, q.rack.M.s, q.rack.M.c], i * 4); });
      gl.viewport(0, 0, cv.width, cv.height); gl.clearColor(0, 0, 0, 1); gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT); gl.enable(gl.DEPTH_TEST); gl.disable(gl.BLEND);
      const bind = (Pg, b, list, stride) => { gl.useProgram(Pg.p); gl.bindBuffer(gl.ARRAY_BUFFER, b); for (let i = 0; i < 5; i++) gl.disableVertexAttribArray(i); let o = 0; list.forEach(([nm, c]) => { const l = Pg.a(nm); if (l >= 0) { gl.enableVertexAttribArray(l); gl.vertexAttribPointer(l, c, gl.FLOAT, false, stride * 4, o * 4); } o += c; }); gl.uniformMatrix4fv(Pg.u("vp"), false, vp); };
      const solid = () => { bind(P, mesh, [["p", 3], ["n", 3], ["c", 3], ["k", 2], ["f", 4]], 15); gl.uniform4fv(P.u("un"), uns); gl.uniform3fv(P.u("eye"), eye); gl.uniform3fv(P.u("lamp"), lamp); gl.uniform1f(P.u("t"), clock); };
      const cube = (o, sc, c) => { gl.uniform3fv(P.u("off"), o); gl.uniform3fv(P.u("scl"), sc); gl.uniform3fv(P.u("tint"), c); gl.drawArrays(gl.TRIANGLES, nMesh, 36); };
      const body = flip => {
        gl.uniform1f(P.u("flip"), flip); gl.uniform3f(P.u("off"), 0, 0, 0); gl.uniform3f(P.u("scl"), 1, 1, 1); gl.uniform3f(P.u("tint"), 1, 1, 1); gl.drawArrays(gl.TRIANGLES, 0, nMesh);
        racks.forEach((r, i) => {
          if (r.live !== false) for (let m = 0; m < 3; m++) { let l = r.len - ((clock * 1.5 + m * r.len / 3 + i * 1.7) % r.len); for (let j = 1; j < r.path.length; j++) { const [a, b] = [r.path[j - 1], r.path[j]], d = Math.hypot(b[0] - a[0], b[1] - a[1]); if (l > d) { l -= d; continue; } const x = a[0] + (b[0] - a[0]) * l / d, z = a[1] + (b[1] - a[1]) * l / d, al = Math.abs(b[0] - a[0]) > .01; cube([x, .035, z], al ? [.24, .03, .045] : [.045, .03, .24], [.22, .5, 1.1]); break; } }
          if (r.up > 0) cube([r.M.x, H + .52 * r.up, r.M.z], [.035, 1.04 * r.up, .035], [.45, .47, .52]);
        });
      };
      solid(); body(-1);
      gl.enable(gl.BLEND); gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA); bind(F, floor, [["a", 2]], 2); gl.uniform3fv(F.u("eye"), eye); gl.uniform3fv(F.u("lamp"), lamp); gl.uniform1f(F.u("n"), racks.length);
      gl.uniform4fv(F.u("rk"), new Float32Array(16).map((_, i) => { const r = racks[i >> 2]; return r ? [r.M.x, r.M.z, r.M.s, r.M.c][i & 3] : 0; })); gl.drawArrays(gl.TRIANGLES, 0, 6); gl.disable(gl.BLEND);
      solid(); body(1);
      gl.enable(gl.BLEND); gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA); bind(T, sheet, [["a", 2]], 2); gl.uniform1f(T.u("t"), clock);
      const pic = (tx, o, w, h, amp, M) => { gl.bindTexture(gl.TEXTURE_2D, tx); gl.uniform3fv(T.u("o"), o); gl.uniform3f(T.u("r"), M.c, 0, -M.s); gl.uniform2f(T.u("s"), w, h); gl.uniform1f(T.u("amp"), amp); gl.drawArrays(gl.TRIANGLES, 0, cloth.length / 2); };
      racks.forEach(r => { const M = r.M, z = D / 2 + .012; if (r.tex) pic(r.tex, [M.x - (W / 2 - .12) * M.c + z * M.s, H - .02, M.z + (W / 2 - .12) * M.s + z * M.c], W - .24, .3, 0, M);
        if (r.up > 0) pic(flagTex, [M.x + .02, H + 1.03 * r.up, M.z], 1.05, .525, 1, { c: 1, s: 0 }); });
      gl.disable(gl.BLEND);
    }

    // ---- pointer: turn the view a little, find the server under the cursor
    function pick(x, y) {
      if (!look.eye) return -1; const b = cv.getBoundingClientRect(), nx = ((x - b.left) / b.width * 2 - 1) * TAN * look.asp, ny = (1 - (y - b.top) / b.height * 2) * TAN, d = [0, 1, 2].map(i => look.f[i] + look.s[i] * nx + look.u[i] * ny); let best = -1, bt = 1e9;
      units.forEach((q, i) => { const M = q.rack.M, N = [M.s, 0, M.c], c = [M.x, q.y, M.z], den = dot(d, N); if (den > -1e-4) return; const t = (dot(sub(c, look.eye), N) + D / 2 + q.slide) / den, h = [0, 1, 2].map(j => look.eye[j] + d[j] * t - c[j]); if (t < bt && Math.abs(h[1]) < (UH + GAP) / 2 && Math.abs(h[0] * M.c - h[2] * M.s) < W / 2 - .08) { best = i; bt = t; } }); return best;
    }
    function where(i) { const q = units[i], M = q.rack.M, p = [M.x + M.s * D / 2, q.y + UH / 2, M.z + M.c * D / 2, 1], o = [0, 0, 0, 0]; for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) o[r] += look.vp[c * 4 + r] * p[c]; return [(o[0] / o[3] + 1) / 2 * cv.clientWidth, (1 - o[1] / o[3]) / 2 * cv.clientHeight]; }
    function setHover(i) { if (i === hover) return; hover = i; cv.style.cursor = i >= 0 ? "pointer" : ""; if (opt.onhover) opt.onhover(i >= 0 ? units[i] : null, i >= 0 ? where(i) : null); kick(); }
    const area = opt.area || cv; area.addEventListener("pointermove", e => { const b = area.getBoundingClientRect(); cam.px = ((e.clientX - b.left) / b.width - .5) * .5; cam.py = ((e.clientY - b.top) / b.height - .5) * .14; if (opt.pick && e.pointerType !== "touch") setHover(e.target === cv ? pick(e.clientX, e.clientY) : -1); if (!still()) kick(); });
    area.addEventListener("pointerleave", () => { cam.px = cam.py = 0; if (opt.pick) setHover(-1); });
    if (opt.pick) cv.addEventListener("click", e => { const i = pick(e.clientX, e.clientY), was = hover; setHover(i); if (i >= 0 && (e.pointerType !== "touch" || was === i)) location.href = units[i].href; });

    // ---- loop. Measures itself: full speed, then fewer pixels, then a still picture on machines without a graphics card.
    const prefer = matchMedia("(prefers-reduced-motion: reduce)").matches; let mode = prefer ? "still" : "live", paused = false, seen = true, raf = 0, probe = [], dead = false;
    cv.dataset.mode = mode;
    const settle = () => { units.forEach((q, i) => q.slide = i === hover ? .34 : q.next ? .2 : 0); racks.forEach(r => { r.up = r.flag ? 1 : 0; }); };
    const still = () => mode === "still" || paused;
    function frame(now) {
      raf = 0; if (dead || !seen || document.hidden) return;
      const dt = Math.min(.05, (now - (last || now)) / 1000), age = (now - t0) / 1000; last = now;
      if (still()) { if (!paused) { cam.yaw = cam.pitch = 0; } settle(); draw(99); return; }
      clock += dt; const a = Math.min(1, dt * 5); cam.yaw += (cam.px - cam.yaw) * a; cam.pitch += (cam.py - cam.pitch) * a;
      units.forEach((q, i) => { const to = i === hover ? .34 : q.next ? .16 + Math.sin(clock * 2.2) * .06 : 0; q.slide += (to - q.slide) * Math.min(1, dt * 9); });
      racks.forEach((r, i) => { r.up = r.flag ? ease((age - (opt.raise === undefined ? 1 : opt.raise) - i * .25) / 1.3) : 0; });
      const s = performance.now(); draw(age);
      if (probe.length < 10) { gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, new Uint8Array(4)); probe.push(performance.now() - s);
        if (probe.length === 10) { const ms = probe.slice(3).sort((x, y) => x - y)[3]; cv.dataset.ms = ms.toFixed(1); if (ms > 22 && !opt.force) { if (dpr > .8) { dpr = dpr > 1 ? 1 : .75; probe = []; } else { mode = cv.dataset.mode = "still"; dpr = 1; } } } }
      if (opt.onframe && hover >= 0) opt.onframe(where(hover));
      raf = requestAnimationFrame(frame);
    }
    function kick() { if (!raf && !dead) raf = requestAnimationFrame(frame); }
    const wake = () => { last = 0; kick(); };
    if ("IntersectionObserver" in window) new IntersectionObserver(e => { seen = e[e.length - 1].isIntersecting; if (seen) wake(); }).observe(cv);
    if ("ResizeObserver" in window) new ResizeObserver(wake).observe(cv);
    document.addEventListener("visibilitychange", wake);
    cv.addEventListener("webglcontextlost", e => { e.preventDefault(); dead = true; none(); });
    kick();
    return { units, pause(v) { paused = v; wake(); }, get mode() { return mode; } };
  }
  window.Scene3D = { mount };
})();
