interface SlidePoint {
  x: number;
  y: number;
}

interface SlideSample {
  x: number;
  y: number;
  t: number;
}

interface InteractiveConfig {
  mode: "click" | "grid" | "grid-dynamic" | "long-press" | "slide" | "slide-dynamic";
  challengeId: string;
  passUrl: string;
  gridSize: number;
  targets: number[];
  countdownMs: number;
  durationMs: number;
  responseToken: string;
  viewWidth: number;
  viewHeight: number;
  path: SlidePoint[];
  randomizeOnFailure?: boolean;
  strings: Record<string, string>;
}

const config = (() => {
  const el = document.getElementById("anubis_interactive");
  if (!el || !el.textContent) {
    return null;
  }
  try {
    return JSON.parse(el.textContent) as InteractiveConfig;
  } catch {
    return null;
  }
})();

const statusEl = document.getElementById("interactive-status");
const stageEl = document.getElementById("interactive-stage");

const t = (key: string, fallback: string): string =>
  (config && config.strings && config.strings[key]) || fallback;

let submitted = false;

const submit = (params: Record<string, string | number>) => {
  if (submitted || !config) {
    return;
  }
  submitted = true;

  const url = new URL(config.passUrl, window.location.href);
  Object.keys(params).forEach((key) => {
    url.searchParams.set(key, String(params[key]));
  });
  window.location.replace(url.toString());
};

const setStatus = (message: string) => {
  if (statusEl) {
    statusEl.textContent = message;
  }
};

const reloadForNewChallenge = (delayMs: number) => {
  window.setTimeout(() => {
    if (!submitted) {
      window.location.reload();
    }
  }, delayMs);
};

const createGrid = (): { grid: HTMLDivElement; cells: HTMLButtonElement[] } => {
  const grid = document.createElement("div");
  grid.className = "interactive-grid";
  const cells: HTMLButtonElement[] = [];
  const total = (config && config.gridSize ? config.gridSize : 3) ** 2;
  for (let i = 0; i < total; i++) {
    const cell = document.createElement("button");
    cell.type = "button";
    cell.className = "interactive-cell";
    cell.dataset.index = String(i);
    cell.setAttribute("aria-label", `${t("tile_label", "Tile")} ${i + 1}`);
    cells.push(cell);
    grid.appendChild(cell);
  }

  if (stageEl) {
    stageEl.appendChild(grid);
  }
  return { grid, cells };
};

const setupClick = () => {
  setStatus(t("click_instruction", "Click anywhere on this page to continue."));

  const area = document.createElement("div");
  area.className = "interactive-click-area";
  area.setAttribute("role", "button");
  area.tabIndex = 0;

  const label = document.createElement("span");
  label.className = "interactive-click-label";
  label.textContent = t("click_label", "Click anywhere");
  area.appendChild(label);

  if (stageEl) {
    stageEl.appendChild(area);
  }

  const finish = () => {
    if (config) {
      submit({ response: config.responseToken });
    }
  };

  document.addEventListener("click", finish);
  area.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      finish();
    }
  });
};

const setupGrid = () => {
  if (!config) {
    return;
  }

  const targets = new Set(config.targets || []);
  const total = targets.size;
  setStatus(t("grid_instruction", "Tap all the glowing tiles."));

  const { cells } = createGrid();
  cells.forEach((cell) => {
    if (targets.has(Number(cell.dataset.index))) {
      cell.classList.add("target");
    }
  });

  let selected: number[] = [];
  let locked = false;

  const reset = () => {
    selected = [];
    locked = false;
    cells.forEach((cell) => cell.classList.remove("selected", "wrong"));
    setStatus(t("grid_instruction", "Tap all the glowing tiles."));
  };

  cells.forEach((cell) => {
    cell.addEventListener("click", () => {
      if (submitted || locked || !config) {
        return;
      }

      const index = Number(cell.dataset.index);
      if (!targets.has(index)) {
        locked = true;
        cell.classList.add("wrong");
        setStatus(t("grid_wrong", "Incorrect tile. Try again."));
        if (config.randomizeOnFailure) {
          reloadForNewChallenge(600);
        } else {
          window.setTimeout(reset, 500);
        }
        return;
      }

      if (cell.classList.contains("selected")) {
        return;
      }

      cell.classList.add("selected");
      selected.push(index);

      if (selected.length === total) {
        locked = true;
        submit({
          response: selected
            .slice()
            .sort((a, b) => a - b)
            .join(","),
        });
      }
    });
  });
};

const setupGridDynamic = () => {
  if (!config) {
    return;
  }

  const sequence = config.targets || [];
  const total = sequence.length;
  if (total === 0) {
    setStatus(t("error", "Something went wrong. Please reload the page."));
    return;
  }
  const countdownMs = config.countdownMs || 6000;
  setStatus(
    t(
      "grid_dynamic_instruction",
      "Tap each glowing tile before the time runs out.",
    ),
  );

  const countdown = document.createElement("div");
  countdown.className = "interactive-countdown";
  const countdownFill = document.createElement("div");
  countdownFill.className = "interactive-countdown-fill";
  countdown.appendChild(countdownFill);
  if (stageEl) {
    stageEl.appendChild(countdown);
  }

  const { grid, cells } = createGrid();
  let round = 0;
  let selected: number[] = [];
  let accepting = false;
  let rafId = 0;
  let deadline = 0;
  let restartTimer = 0;
  let advanceTimer = 0;

  const clearHighlight = () => {
    cells.forEach((cell) =>
      cell.classList.remove("target", "selected", "wrong"),
    );
  };

  const stopTimers = () => {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    if (restartTimer) {
      clearTimeout(restartTimer);
      restartTimer = 0;
    }
    if (advanceTimer) {
      clearTimeout(advanceTimer);
      advanceTimer = 0;
    }
  };

  const startRound = () => {
    if (submitted || !config) {
      return;
    }
    clearHighlight();
    accepting = true;
    setStatus(
      t(
        "grid_dynamic_instruction",
        "Tap each glowing tile before the time runs out.",
      ),
    );
    cells[sequence[round]].classList.add("target");
    countdownFill.style.transform = "scaleX(1)";
    deadline = performance.now() + countdownMs;
    rafId = requestAnimationFrame(tick);
  };

  const fail = (message: string, delayMs: number, freeze = false) => {
    accepting = false;
    stopTimers();
    clearHighlight();
    setStatus(message);
    if (freeze) {
      grid.classList.add("frozen");
    }
    restartTimer = window.setTimeout(() => {
      restartTimer = 0;
      if (submitted) {
        grid.classList.remove("frozen");
        return;
      }
      // 重新加载以领取一份新的随机挑战序列，避免同一组目标反复重试。
      window.location.reload();
    }, delayMs);
  };

  const tick = (now: number) => {
    if (!accepting) {
      return;
    }
    const remaining = deadline - now;
    const ratio = Math.max(0, Math.min(1, remaining / countdownMs));
    countdownFill.style.transform = `scaleX(${ratio})`;
    if (remaining <= 0) {
      fail(t("grid_dynamic_timeout", "Time is up. Starting over."), 2000, true);
      return;
    }
    rafId = requestAnimationFrame(tick);
  };

  cells.forEach((cell) => {
    cell.addEventListener("click", () => {
      if (!accepting || submitted || !config) {
        return;
      }

      const index = Number(cell.dataset.index);
      if (index !== sequence[round]) {
        fail(t("grid_dynamic_wrong", "Wrong tile. Starting over."), 600);
        return;
      }

      accepting = false;
      stopTimers();
      cell.classList.remove("target");
      cell.classList.add("selected");
      selected.push(index);
      round++;

      if (round >= total) {
        submit({ response: selected.join(",") });
        return;
      }

      countdownFill.style.transform = "scaleX(1)";
      advanceTimer = window.setTimeout(() => {
        advanceTimer = 0;
        startRound();
      }, 180);
    });
  });

  startRound();
};

const setupSlide = () => {
  if (!config || !stageEl) {
    return;
  }

  const path = config.path || [];
  if (path.length < 2) {
    setStatus(t("error", "Something went wrong. Please reload the page."));
    return;
  }

  const width = config.viewWidth || 320;
  const height = config.viewHeight || 240;
  const corridorRadius = 28;
  const startRadius = 28;
  const endRadius = 28;
  const maxSamples = 256;
  const countdownMs =
    config.mode === "slide-dynamic" ? config.countdownMs || 0 : 0;
  const countdownEnabled = countdownMs > 0;
  const timerSuffix = t("slide_seconds", "s");
  let countdownFill: HTMLDivElement | null = null;
  let timerLabel: HTMLSpanElement | null = null;

  const instruction = () =>
    config.mode === "slide-dynamic"
      ? t(
          "slide_dynamic_instruction",
          "Slide from the glowing dot to the finish before time runs out.",
        )
      : t(
          "slide_instruction",
          "Press at the glowing dot, follow the path, and release at the finish.",
        );

  setStatus(instruction());

  const svgNS = "http://www.w3.org/2000/svg";
  const wrap = document.createElement("div");
  wrap.className = "interactive-slide-wrap";

  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "interactive-slide-svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", t("slide_label", "Slide along the path"));

  const pathData = path
    .map((point, index) => `${index === 0 ? "M" : "L"} ${point.x} ${point.y}`)
    .join(" ");

  const corridor = document.createElementNS(svgNS, "path");
  corridor.setAttribute("class", "interactive-slide-corridor");
  corridor.setAttribute("d", pathData);

  const guide = document.createElementNS(svgNS, "path");
  guide.setAttribute("class", "interactive-slide-guide");
  guide.setAttribute("d", pathData);

  const progressEl = document.createElementNS(svgNS, "path");
  progressEl.setAttribute("class", "interactive-slide-progress");
  progressEl.setAttribute("d", pathData);

  const startPoint = path[0];
  const finishPoint = path[path.length - 1];

  const startRing = document.createElementNS(svgNS, "circle");
  startRing.setAttribute("class", "interactive-slide-start-ring");
  startRing.setAttribute("cx", String(startPoint.x));
  startRing.setAttribute("cy", String(startPoint.y));
  startRing.setAttribute("r", "15");

  const startDot = document.createElementNS(svgNS, "circle");
  startDot.setAttribute("class", "interactive-slide-start-dot");
  startDot.setAttribute("cx", String(startPoint.x));
  startDot.setAttribute("cy", String(startPoint.y));
  startDot.setAttribute("r", "7");

  const endRing = document.createElementNS(svgNS, "circle");
  endRing.setAttribute("class", "interactive-slide-end-ring");
  endRing.setAttribute("cx", String(finishPoint.x));
  endRing.setAttribute("cy", String(finishPoint.y));
  endRing.setAttribute("r", "15");

  const endDot = document.createElementNS(svgNS, "circle");
  endDot.setAttribute("class", "interactive-slide-end-dot");
  endDot.setAttribute("cx", String(finishPoint.x));
  endDot.setAttribute("cy", String(finishPoint.y));
  endDot.setAttribute("r", "7");

  const pointerDot = document.createElementNS(svgNS, "circle");
  pointerDot.setAttribute("class", "interactive-slide-pointer");
  pointerDot.setAttribute("cx", String(startPoint.x));
  pointerDot.setAttribute("cy", String(startPoint.y));
  pointerDot.setAttribute("r", "7");

  svg.appendChild(corridor);
  svg.appendChild(guide);
  svg.appendChild(progressEl);
  svg.appendChild(startRing);
  svg.appendChild(startDot);
  svg.appendChild(endRing);
  svg.appendChild(endDot);
  svg.appendChild(pointerDot);
  wrap.appendChild(svg);
  if (countdownEnabled) {
    const countdownWrap = document.createElement("div");
    countdownWrap.className = "interactive-slide-countdown";
    const countdownBar = document.createElement("div");
    countdownBar.className = "interactive-countdown";
    countdownFill = document.createElement("div");
    countdownFill.className = "interactive-countdown-fill";
    countdownBar.appendChild(countdownFill);
    timerLabel = document.createElement("span");
    timerLabel.className = "interactive-slide-timer";
    timerLabel.textContent = `${(countdownMs / 1000).toFixed(1)}${timerSuffix}`;
    countdownWrap.appendChild(countdownBar);
    countdownWrap.appendChild(timerLabel);
    stageEl.appendChild(countdownWrap);
  }
  stageEl.appendChild(wrap);

  let totalLength = 0;
  try {
    totalLength = (progressEl as SVGPathElement).getTotalLength();
  } catch {
    totalLength = 0;
  }
  if (totalLength > 0) {
    (progressEl as SVGPathElement).style.strokeDasharray = String(totalLength);
    (progressEl as SVGPathElement).style.strokeDashoffset = String(totalLength);
  }

  const setProgress = (ratio: number) => {
    if (totalLength <= 0) {
      return;
    }
    const clamped = Math.max(0, Math.min(1, ratio));
    (progressEl as SVGPathElement).style.strokeDashoffset = String(
      totalLength * (1 - clamped),
    );
  };

  const projectToPath = (
    x: number,
    y: number,
  ): { distance: number; progress: number } => {
    let best = Infinity;
    let bestProgress = 0;
    for (let i = 0; i < path.length - 1; i++) {
      const a = path[i];
      const b = path[i + 1];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const lenSq = dx * dx + dy * dy;
      let t = 0;
      if (lenSq > 0) {
        t = ((x - a.x) * dx + (y - a.y) * dy) / lenSq;
        t = Math.max(0, Math.min(1, t));
      }
      const px = a.x + dx * t;
      const py = a.y + dy * t;
      const distance = Math.sqrt((x - px) * (x - px) + (y - py) * (y - py));
      if (distance < best) {
        best = distance;
        bestProgress = (i + t) / (path.length - 1);
      }
    }
    return { distance: best, progress: bestProgress };
  };

  const pointFromEvent = (event: PointerEvent): SlidePoint => {
    try {
      const ctm = svg.getScreenCTM();
      if (ctm) {
        const pt = svg.createSVGPoint();
        pt.x = event.clientX;
        pt.y = event.clientY;
        const local = pt.matrixTransform(ctm.inverse());
        return { x: local.x, y: local.y };
      }
    } catch {
      // Fall back to bounding box math below.
    }
    const rect = svg.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) {
      return { x: 0, y: 0 };
    }
    return {
      x: ((event.clientX - rect.left) / rect.width) * width,
      y: ((event.clientY - rect.top) / rect.height) * height,
    };
  };

  const updatePointer = (point: SlidePoint) => {
    pointerDot.setAttribute("cx", String(point.x));
    pointerDot.setAttribute("cy", String(point.y));
  };

  const encodeTrajectory = (samples: SlideSample[]): string => {
    let selected = samples;
    if (selected.length > maxSamples) {
      const reduced: SlideSample[] = [selected[0]];
      for (let i = 1; i < maxSamples - 1; i++) {
        const idx = Math.round((i * (selected.length - 1)) / (maxSamples - 1));
        reduced.push(selected[idx]);
      }
      reduced.push(selected[selected.length - 1]);
      selected = reduced;
    }

    const bytes = new Uint8Array(1 + selected.length * 6);
    bytes[0] = 1;
    let offset = 1;
    for (let i = 0; i < selected.length; i++) {
      const sample = selected[i];
      const x = Math.max(0, Math.min(65535, Math.round(sample.x)));
      const y = Math.max(0, Math.min(65535, Math.round(sample.y)));
      const time = Math.max(0, Math.min(65535, Math.round(sample.t)));
      bytes[offset++] = x & 0xff;
      bytes[offset++] = (x >> 8) & 0xff;
      bytes[offset++] = y & 0xff;
      bytes[offset++] = (y >> 8) & 0xff;
      bytes[offset++] = time & 0xff;
      bytes[offset++] = (time >> 8) & 0xff;
    }

    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  };

  let activePointerId = -1;
  let dragging = false;
  let completed = false;
  let timedOut = false;
  let rerolling = false;
  let startStamp = 0;
  let samples: SlideSample[] = [];
  let statusTimer = 0;
  let countdownDeadline = 0;
  let countdownRaf = 0;

  const clearStatusTimer = () => {
    if (statusTimer) {
      clearTimeout(statusTimer);
      statusTimer = 0;
    }
  };

  const restoreInstruction = () => {
    if (!dragging && !completed && !submitted && !timedOut && !rerolling) {
      setStatus(instruction());
      wrap.classList.remove("failed");
    }
  };

  const flashStatus = (
    message: string,
    delayMs: number,
    markFailed = false,
  ) => {
    if (timedOut || rerolling) {
      return;
    }
    setStatus(message);
    if (markFailed) {
      wrap.classList.add("failed");
    } else {
      wrap.classList.remove("failed");
    }
    clearStatusTimer();
    statusTimer = window.setTimeout(() => {
      statusTimer = 0;
      restoreInstruction();
    }, delayMs);
  };

  const stopDrag = () => {
    const pointerId = activePointerId;
    dragging = false;
    activePointerId = -1;
    wrap.classList.remove("dragging", "at-end");
    setProgress(0);
    updatePointer(startPoint);
    if (pointerId !== -1) {
      try {
        svg.releasePointerCapture(pointerId);
      } catch {
        // Pointer capture may already have been released.
      }
    }
  };

  const stopCountdown = () => {
    if (countdownRaf) {
      cancelAnimationFrame(countdownRaf);
      countdownRaf = 0;
    }
  };

  const failDrag = (message: string, delayMs: number) => {
    if (completed || submitted || timedOut || rerolling) {
      return;
    }
    stopDrag();
    if (config.randomizeOnFailure) {
      rerolling = true;
      stopCountdown();
      clearStatusTimer();
      setStatus(message);
      wrap.classList.add("failed");
      reloadForNewChallenge(Math.max(delayMs, 600));
      return;
    }
    flashStatus(message, delayMs, true);
  };

  const failTimeout = () => {
    if (completed || submitted || timedOut || rerolling) {
      return;
    }
    timedOut = true;
    stopCountdown();
    clearStatusTimer();
    stopDrag();
    if (countdownFill) {
      countdownFill.style.transform = "scaleX(0)";
    }
    if (timerLabel) {
      timerLabel.textContent = `0.0${timerSuffix}`;
    }
    setStatus(t("slide_timeout", "Time is up. Starting over."));
    wrap.classList.add("frozen");
    window.setTimeout(() => {
      if (!submitted) {
        window.location.reload();
      }
    }, 2000);
  };

  const tickCountdown = (now: number) => {
    if (completed || submitted || timedOut || rerolling) {
      return;
    }
    const remaining = Math.max(0, countdownDeadline - now);
    const ratio = countdownMs > 0 ? remaining / countdownMs : 0;
    if (countdownFill) {
      countdownFill.style.transform = `scaleX(${ratio})`;
    }
    if (timerLabel) {
      timerLabel.textContent = `${(remaining / 1000).toFixed(1)}${timerSuffix}`;
    }
    if (remaining <= 0) {
      failTimeout();
      return;
    }
    countdownRaf = requestAnimationFrame(tickCountdown);
  };

  const startCountdown = () => {
    if (!countdownEnabled) {
      return;
    }
    countdownDeadline = performance.now() + countdownMs;
    countdownRaf = requestAnimationFrame(tickCountdown);
  };

  svg.addEventListener("pointerdown", (event) => {
    if (submitted || completed || dragging || timedOut || rerolling) {
      return;
    }
    if (countdownEnabled && performance.now() >= countdownDeadline) {
      failTimeout();
      return;
    }
    if (event.pointerType === "mouse" && event.button !== 0) {
      return;
    }
    if (event.isPrimary === false) {
      return;
    }

    const point = pointFromEvent(event);
    if (
      Math.sqrt(
        (point.x - startPoint.x) * (point.x - startPoint.x) +
          (point.y - startPoint.y) * (point.y - startPoint.y),
      ) > startRadius
    ) {
      flashStatus(t("slide_start_hint", "Start at the glowing dot."), 1100);
      return;
    }

    event.preventDefault();
    clearStatusTimer();
    wrap.classList.remove("failed");
    dragging = true;
    activePointerId = event.pointerId;
    startStamp = performance.now();
    samples = [{ x: point.x, y: point.y, t: 0 }];
    setStatus(instruction());
    wrap.classList.add("dragging");
    updatePointer(point);
    setProgress(0);
    try {
      svg.setPointerCapture(event.pointerId);
    } catch {
      // Window-level pointer listeners still handle the gesture.
    }
  });

  const onPointerMove = (event: PointerEvent) => {
    if (
      !dragging ||
      event.pointerId !== activePointerId ||
      submitted ||
      timedOut ||
      rerolling
    ) {
      return;
    }
    event.preventDefault();
    if (countdownEnabled && performance.now() >= countdownDeadline) {
      failTimeout();
      return;
    }

    const point = pointFromEvent(event);
    const projected = projectToPath(point.x, point.y);
    if (projected.distance > corridorRadius) {
      failDrag(t("slide_off_path", "Stay on the path. Try again."), 800);
      return;
    }

    const elapsed = Math.max(0, Math.round(performance.now() - startStamp));
    samples.push({ x: point.x, y: point.y, t: elapsed });
    updatePointer(point);
    setProgress(projected.progress);

    const atEnd =
      Math.sqrt(
        (point.x - finishPoint.x) * (point.x - finishPoint.x) +
          (point.y - finishPoint.y) * (point.y - finishPoint.y),
      ) <= endRadius;
    wrap.classList.toggle("at-end", atEnd);
  };

  const onPointerUp = (event: PointerEvent) => {
    if (
      !dragging ||
      event.pointerId !== activePointerId ||
      submitted ||
      timedOut ||
      rerolling
    ) {
      return;
    }
    event.preventDefault();
    if (countdownEnabled && performance.now() >= countdownDeadline) {
      failTimeout();
      return;
    }

    const point = pointFromEvent(event);
    const projected = projectToPath(point.x, point.y);
    if (projected.distance > corridorRadius) {
      failDrag(t("slide_off_path", "Stay on the path. Try again."), 800);
      return;
    }

    const elapsed = Math.max(0, Math.round(performance.now() - startStamp));
    samples.push({ x: point.x, y: point.y, t: elapsed });

    const atEnd =
      Math.sqrt(
        (point.x - finishPoint.x) * (point.x - finishPoint.x) +
          (point.y - finishPoint.y) * (point.y - finishPoint.y),
      ) <= endRadius;
    if (!atEnd) {
      failDrag(t("slide_early", "Keep sliding to the finish."), 900);
      return;
    }

    completed = true;
    dragging = false;
    activePointerId = -1;
    stopCountdown();
    wrap.classList.remove("dragging", "at-end");
    try {
      svg.releasePointerCapture(event.pointerId);
    } catch {
      // Pointer capture may already have been released.
    }
    updatePointer(point);
    setProgress(1);
    submit({ trajectory: encodeTrajectory(samples) });
  };

  const onPointerCancel = (event: PointerEvent) => {
    if (!dragging || event.pointerId !== activePointerId) {
      return;
    }
    failDrag(t("slide_early", "Keep sliding to the finish."), 900);
  };

  svg.addEventListener("lostpointercapture", (event) => {
    if (!dragging || event.pointerId !== activePointerId) {
      return;
    }
    failDrag(t("slide_early", "Keep sliding to the finish."), 900);
  });
  svg.addEventListener("contextmenu", (event) => event.preventDefault());

  window.addEventListener("pointermove", onPointerMove, { passive: false });
  window.addEventListener("pointerup", onPointerUp);
  window.addEventListener("pointercancel", onPointerCancel);
  startCountdown();
};

const setupLongPress = () => {
  if (!config) {
    return;
  }

  const durationMs = config.durationMs || 1500;
  setStatus(
    t("long_press_instruction", "Press and hold until the circle is full."),
  );

  const wrap = document.createElement("div");
  wrap.className = "interactive-press-wrap";

  const target = document.createElement("div");
  target.className = "interactive-press-target";
  target.setAttribute("role", "button");
  target.setAttribute(
    "aria-label",
    t("long_press_instruction", "Press and hold"),
  );
  target.tabIndex = 0;

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("class", "interactive-press-svg");
  svg.setAttribute("viewBox", "0 0 120 120");

  const track = document.createElementNS(svgNS, "circle");
  track.setAttribute("class", "interactive-press-track");
  track.setAttribute("cx", "60");
  track.setAttribute("cy", "60");
  track.setAttribute("r", "48");

  const progress = document.createElementNS(svgNS, "circle");
  progress.setAttribute("class", "interactive-press-progress");
  progress.setAttribute("cx", "60");
  progress.setAttribute("cy", "60");
  progress.setAttribute("r", "48");

  const circumference = 2 * Math.PI * 48;
  progress.style.strokeDasharray = String(circumference);
  progress.style.strokeDashoffset = String(circumference);

  svg.appendChild(track);
  svg.appendChild(progress);
  target.appendChild(svg);
  wrap.appendChild(target);
  if (stageEl) {
    stageEl.appendChild(wrap);
  }

  let pressing = false;
  let completed = false;
  let failed = false;
  let startTime = 0;
  let rafId = 0;
  let statusTimer = 0;

  const setRing = (ratio: number) => {
    const clamped = Math.max(0, Math.min(1, ratio));
    progress.style.strokeDashoffset = String(circumference * (1 - clamped));
  };

  const stopAnimation = () => {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
  };

  const resetPress = (message?: string) => {
    pressing = false;
    stopAnimation();
    target.classList.remove("holding");
    setRing(0);
    if (message) {
      setStatus(message);
      if (statusTimer) {
        clearTimeout(statusTimer);
      }
      statusTimer = window.setTimeout(() => {
        statusTimer = 0;
        if (!pressing && !completed && !failed) {
          setStatus(
            t(
              "long_press_instruction",
              "Press and hold until the circle is full.",
            ),
          );
        }
      }, 900);
    }
  };

  const complete = (elapsed: number) => {
    if (completed) {
      return;
    }
    completed = true;
    pressing = false;
    stopAnimation();
    target.classList.remove("holding");
    setRing(1);
    submit({ duration: String(Math.round(elapsed)) });
  };

  const tick = (now: number) => {
    if (!pressing) {
      return;
    }
    const elapsed = Math.max(0, now - startTime);
    const ratio = Math.min(1, elapsed / durationMs);
    setRing(ratio);
    if (ratio >= 1) {
      complete(elapsed);
      return;
    }
    rafId = requestAnimationFrame(tick);
  };

  const begin = () => {
    if (submitted || pressing || completed || failed) {
      return;
    }
    if (statusTimer) {
      clearTimeout(statusTimer);
      statusTimer = 0;
    }
    pressing = true;
    startTime = performance.now();
    target.classList.add("holding");
    stopAnimation();
    rafId = requestAnimationFrame(tick);
  };

  const cancel = () => {
    if (!pressing || completed || failed) {
      return;
    }
    const reroll = !!config.randomizeOnFailure;
    if (reroll) {
      failed = true;
    }
    resetPress(t("long_press_early", "Keep holding until the circle is full."));
    if (reroll) {
      reloadForNewChallenge(700);
    }
  };

  target.addEventListener("pointerdown", (event) => {
    if (event.pointerType === "mouse" && event.button !== 0) {
      return;
    }
    event.preventDefault();
    if (target.setPointerCapture) {
      try {
        target.setPointerCapture(event.pointerId);
      } catch {
        // Pointer capture can fail if the pointer is already inactive.
      }
    }
    begin();
  });
  target.addEventListener("pointerup", (event) => {
    event.preventDefault();
    cancel();
  });
  target.addEventListener("pointercancel", cancel);
  target.addEventListener("lostpointercapture", cancel);
  target.addEventListener("contextmenu", (event) => event.preventDefault());
  target.addEventListener("keydown", (event) => {
    if (event.key === " " || event.key === "Enter") {
      event.preventDefault();
      if (!event.repeat) {
        begin();
      }
    }
  });
  target.addEventListener("keyup", (event) => {
    if (event.key === " " || event.key === "Enter") {
      event.preventDefault();
      cancel();
    }
  });
  target.addEventListener("blur", cancel);
};

(() => {
  if (!config || !statusEl || !stageEl) {
    setStatus(t("error", "Something went wrong. Please reload the page."));
    return;
  }

  switch (config.mode) {
    case "click":
      setupClick();
      break;
    case "grid":
      setupGrid();
      break;
    case "grid-dynamic":
      setupGridDynamic();
      break;
    case "long-press":
      setupLongPress();
      break;
    case "slide":
    case "slide-dynamic":
      setupSlide();
      break;
    default:
      setStatus(t("error", "Something went wrong. Please reload the page."));
      break;
  }
})();
