// Decoration only: every page works without this file.
const root = document.documentElement;

// Continue the moving backdrop where the last page left it.
root.style.setProperty("--sync", `-${((Date.now() / 1000) % 120).toFixed(2)}s`);

// The map shifts slightly with the mouse.
if (matchMedia("(pointer: fine) and (prefers-reduced-motion: no-preference)").matches) {
  let waiting = false;
  addEventListener("pointermove", (event) => {
    if (waiting) return;
    waiting = true;
    requestAnimationFrame(() => {
      waiting = false;
      root.style.setProperty("--mx", ((event.clientX / innerWidth) * 2 - 1).toFixed(3));
      root.style.setProperty("--my", ((event.clientY / innerHeight) * 2 - 1).toFixed(3));
    });
  });
}

// Keep the phone code inside its six slots. The server ignores spaces anyway.
addEventListener("input", (event) => {
  const field = event.target;
  if (field.classList.contains("code-input")) {
    field.value = field.value.replace(/\D/g, "").slice(0, 6);
  }
});

// Authenticator apps change their code when the clock passes :00 and :30.
// This only reads the clock: the site never knows or shows the code itself.
addEventListener("DOMContentLoaded", () => {
  const timer = document.getElementById("code-timer");
  if (!timer) return;
  const seconds = document.getElementById("code-seconds");
  const tick = () => {
    const left = 30 - ((Date.now() / 1000) % 30);
    seconds.textContent = Math.ceil(left);
    timer.style.setProperty("--left", (left / 30).toFixed(3));
    timer.classList.toggle("ending", left <= 5);
  };
  tick();
  timer.hidden = false;
  setInterval(tick, 250);
});
