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
