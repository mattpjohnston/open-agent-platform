export function isMacPlatform(
  nav: Pick<Navigator, "platform" | "userAgent"> | undefined = typeof navigator !== "undefined"
    ? navigator
    : undefined,
): boolean {
  if (!nav) {
    return false;
  }
  const source = nav.platform || nav.userAgent || "";
  return /mac|iphone|ipad|ipod/i.test(source);
}

export function isTerminalTarget(target: EventTarget | null): boolean {
  return target instanceof Element && target.closest(".pty-terminal-host") !== null;
}

/** Ctrl+letter in the terminal (kill-line, tmux prefix) belongs to the shell, not the cockpit. */
export function isShellControlKey(ev: KeyboardEvent): boolean {
  return ev.ctrlKey && !ev.metaKey && !ev.shiftKey && isTerminalTarget(ev.target);
}

/**
 * Tracks virtual keyboard height via `window.visualViewport` and writes
 * `--oap-keyboard-inset` on `:root` via CSSOM (zero JSX inline `style=` attributes).
 */
export function attachVisualViewportInset(
  win: Window | undefined = typeof window !== "undefined" ? window : undefined,
  root: HTMLElement | undefined = typeof document !== "undefined"
    ? document.documentElement
    : undefined,
): () => void {
  if (!win || !root) {
    return () => undefined;
  }
  const vv = win.visualViewport;
  if (!vv) {
    root.style.setProperty("--oap-keyboard-inset", "0px");
    return () => undefined;
  }
  const update = (): void => {
    const rawInset = win.innerHeight - (vv.height + vv.offsetTop);
    const inset = Number.isFinite(rawInset) && rawInset > 0 ? Math.round(rawInset) : 0;
    root.style.setProperty("--oap-keyboard-inset", `${inset}px`);
  };
  update();
  vv.addEventListener("resize", update);
  vv.addEventListener("scroll", update);
  win.addEventListener("resize", update);
  return () => {
    vv.removeEventListener("resize", update);
    vv.removeEventListener("scroll", update);
    win.removeEventListener("resize", update);
    root.style.setProperty("--oap-keyboard-inset", "0px");
  };
}
