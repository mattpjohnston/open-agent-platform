import "@xterm/xterm/css/xterm.css";
import { FitAddon } from "@xterm/addon-fit";
import { WebglAddon } from "@xterm/addon-webgl";
import { Terminal, type ITheme } from "@xterm/xterm";
import { isMacPlatform } from "./platform";

export type TerminalThemeName = "dark" | "light";

export interface TerminalDimensions {
  readonly cols: number;
  readonly rows: number;
}

export interface TerminalSurfaceOptions {
  readonly cols?: number;
  readonly rows?: number;
  readonly theme?: TerminalThemeName;
  readonly scrollback?: number;
  readonly onEscapeFocus?: () => void;
}

export interface TerminalSurface {
  readonly cols: number;
  readonly rows: number;
  write(data: string, onDone?: () => void): void;
  writeln(data: string, onDone?: () => void): void;
  onData(listener: (data: string) => void): () => void;
  onResize(listener: (size: TerminalDimensions) => void): () => void;
  fit(): TerminalDimensions | null;
  resize(cols: number, rows: number): void;
  clear(): void;
  reset(): void;
  focus(): void;
  setTheme(theme: TerminalThemeName): void;
  isAtBottom(): boolean;
  scrollToBottom(): void;
  dispose(): void;
}

export type TerminalSurfaceFactory = (
  container: HTMLElement,
  options?: TerminalSurfaceOptions,
) => TerminalSurface;

export interface CspSafeDocumentHandle {
  readonly document: Document;
  dispose(): void;
}

const MIN_COLS = 20;
const MAX_COLS = 300;
const MIN_ROWS = 4;
const MAX_ROWS = 120;

const DARK_TERMINAL_THEME: ITheme = {
  background: "#0d0f14",
  foreground: "#e6e8ec",
  cursor: "#6ba4f7",
  cursorAccent: "#0d0f14",
  selectionBackground: "rgba(107, 164, 247, 0.28)",
  selectionInactiveBackground: "rgba(107, 164, 247, 0.14)",
  scrollbarSliderBackground: "rgba(230, 232, 236, 0.18)",
  scrollbarSliderHoverBackground: "rgba(230, 232, 236, 0.3)",
  scrollbarSliderActiveBackground: "rgba(230, 232, 236, 0.42)",
  black: "#181c24",
  red: "#e56b6f",
  green: "#6ac189",
  yellow: "#e3b35c",
  blue: "#6ba4f7",
  magenta: "#c28cf0",
  cyan: "#5cc6d0",
  white: "#d5dae2",
  brightBlack: "#5f687a",
  brightRed: "#f28b8e",
  brightGreen: "#8cd8a6",
  brightYellow: "#f1ca7e",
  brightBlue: "#93befa",
  brightMagenta: "#d5aef6",
  brightCyan: "#84dbe3",
  brightWhite: "#f4f6f9",
};

const LIGHT_TERMINAL_THEME: ITheme = {
  background: "#fafbfc",
  foreground: "#1d2129",
  cursor: "#275eb8",
  cursorAccent: "#fafbfc",
  selectionBackground: "rgba(39, 94, 184, 0.2)",
  selectionInactiveBackground: "rgba(39, 94, 184, 0.1)",
  scrollbarSliderBackground: "rgba(29, 33, 41, 0.16)",
  scrollbarSliderHoverBackground: "rgba(29, 33, 41, 0.28)",
  scrollbarSliderActiveBackground: "rgba(29, 33, 41, 0.4)",
  black: "#1d2129",
  red: "#b8322a",
  green: "#1e7a46",
  yellow: "#8f5d00",
  blue: "#275eb8",
  magenta: "#7e3ab3",
  cyan: "#0e7482",
  white: "#697386",
  brightBlack: "#4e5666",
  brightRed: "#cf3f36",
  brightGreen: "#248f52",
  brightYellow: "#a66c00",
  brightBlue: "#3672d4",
  brightMagenta: "#944bc9",
  brightCyan: "#148a9a",
  brightWhite: "#8792a2",
};

export function getTerminalTheme(theme: TerminalThemeName): ITheme {
  return theme === "light" ? { ...LIGHT_TERMINAL_THEME } : { ...DARK_TERMINAL_THEME };
}

/**
 * Sanitizes pasted text before handing it to xterm / PTY so embedded ESC sequences
 * (especially bracketed-paste terminator `\x1b[201~` and 8-bit `\x9b201~`) cannot break
 * out of bracketed paste while preserving normal text, Unicode, tabs, and newlines.
 */
export function sanitizeTerminalPaste(raw: string): string {
  // Strip bracketed-paste CSI markers (7-bit ESC[200~/ESC[201~ and 8-bit 0x9b200~/0x9b201~)
  // and remaining C0/C1 control characters except tab (\t), LF (\n), and CR (\r).
  let out = "";
  let i = 0;
  while (i < raw.length) {
    const code = raw.charCodeAt(i);
    if (code === 0x1b && raw.charCodeAt(i + 1) === 0x5b) {
      const rest = raw.slice(i + 2, i + 6);
      if (rest === "200~" || rest === "201~") {
        i += 6;
        continue;
      }
      i += 1;
      continue;
    }
    if (code === 0x9b) {
      const rest = raw.slice(i + 1, i + 5);
      if (rest === "200~" || rest === "201~") {
        i += 5;
        continue;
      }
      i += 1;
      continue;
    }
    const isAllowedWhitespace = code === 0x09 || code === 0x0a || code === 0x0d;
    const isControl = code < 0x20 || (code >= 0x7f && code <= 0x9f);
    if (isControl && !isAllowedWhitespace) {
      i += 1;
      continue;
    }
    out += raw[i];
    i += 1;
  }
  return out;
}

function createAdoptedSheet(doc: Document): CSSStyleSheet | null {
  if (typeof CSSStyleSheet === "undefined" || !("adoptedStyleSheets" in doc)) {
    return null;
  }
  try {
    const sheet = new CSSStyleSheet();
    if (typeof sheet.replaceSync !== "function") {
      return null;
    }
    return sheet;
  } catch {
    return null;
  }
}

function applyDeclarationsViaCssom(
  el: HTMLElement,
  cssText: string,
  appliedProps: Set<string>,
): void {
  for (const prev of appliedProps) {
    try {
      el.style.removeProperty(prev);
    } catch {
      // Ignore unsupported property cleanup.
    }
  }
  appliedProps.clear();

  for (const rawPart of cssText.split(";")) {
    const colon = rawPart.indexOf(":");
    if (colon <= 0) {
      continue;
    }
    const prop = rawPart.slice(0, colon).trim();
    let val = rawPart.slice(colon + 1).trim();
    if (!prop || !val) {
      continue;
    }
    let priority = "";
    if (val.toLowerCase().endsWith("!important")) {
      priority = "important";
      val = val.slice(0, -10).trim();
    }
    if (!val) {
      continue;
    }
    try {
      el.style.setProperty(prop, val, priority);
      appliedProps.add(prop);
    } catch {
      // Ignore invalid CSS declaration values.
    }
  }
}

function patchStyleAttributeToCssom(el: HTMLElement): void {
  const origSetAttribute = el.setAttribute.bind(el);
  const origGetAttribute = el.getAttribute.bind(el);
  const origRemoveAttribute = el.removeAttribute.bind(el);
  const appliedProps = new Set<string>();
  let virtualStyle = "";

  el.setAttribute = (name: string, value: string): void => {
    if (name.toLowerCase() === "style") {
      virtualStyle = String(value);
      applyDeclarationsViaCssom(el, virtualStyle, appliedProps);
      return;
    }
    origSetAttribute(name, value);
  };

  el.getAttribute = (name: string): string | null => {
    if (name.toLowerCase() === "style") {
      return virtualStyle.length > 0 ? virtualStyle : null;
    }
    return origGetAttribute(name);
  };

  el.removeAttribute = (name: string): void => {
    if (name.toLowerCase() === "style") {
      virtualStyle = "";
      applyDeclarationsViaCssom(el, "", appliedProps);
      return;
    }
    origRemoveAttribute(name);
  };
}

/**
 * Wraps `Document` in a `Proxy` that passes `instanceof Document` for `@xterm/xterm`'s
 * `options.documentOverride` while redirecting every `<style>` element injection to
 * `CSSStyleSheet` + `doc.adoptedStyleSheets` and routing DOM-renderer `setAttribute("style", ...)`
 * calls to CSSOM `style.setProperty(...)`, satisfying strict `style-src 'self'` CSP.
 */
export function createCspSafeDocument(doc: Document): CspSafeDocumentHandle {
  const ownedSheets = new Set<CSSStyleSheet>();
  let disposed = false;

  const attachSheet = (sheet: CSSStyleSheet | null): void => {
    if (!sheet || disposed || !("adoptedStyleSheets" in doc)) {
      return;
    }
    ownedSheets.add(sheet);
    try {
      const current = doc.adoptedStyleSheets;
      if (!current.includes(sheet)) {
        doc.adoptedStyleSheets = [...current, sheet];
      }
    } catch {
      // Harmless fallback when adoptedStyleSheets is read-only or unavailable.
    }
  };

  const detachSheet = (sheet: CSSStyleSheet | null): void => {
    if (!sheet) {
      return;
    }
    ownedSheets.delete(sheet);
    if (!("adoptedStyleSheets" in doc)) {
      return;
    }
    try {
      const current = doc.adoptedStyleSheets;
      if (current.includes(sheet)) {
        doc.adoptedStyleSheets = current.filter((item) => item !== sheet);
      }
    } catch {
      // Harmless fallback when adoptedStyleSheets is unavailable.
    }
  };

  const interceptedCreateElement = (
    tagName: string,
    options?: ElementCreationOptions,
  ): HTMLElement => {
    if (String(tagName).toLowerCase() === "style") {
      const placeholder = doc.createComment("xterm-adopted-style");
      const sheet = createAdoptedSheet(doc);
      let cssText = "";

      const applyCssText = (val: string | null): void => {
        cssText = String(val ?? "");
        if (!sheet || disposed) {
          return;
        }
        try {
          sheet.replaceSync(cssText);
          attachSheet(sheet);
        } catch {
          // Ignore rules unsupported by the host CSS parser.
        }
      };

      Object.defineProperty(placeholder, "textContent", {
        configurable: true,
        get(): string {
          return cssText;
        },
        set: applyCssText,
      });

      Object.defineProperty(placeholder, "innerText", {
        configurable: true,
        get(): string {
          return cssText;
        },
        set: applyCssText,
      });

      const origRemove = placeholder.remove.bind(placeholder);
      placeholder.remove = (): void => {
        detachSheet(sheet);
        origRemove();
      };

      return placeholder as unknown as HTMLElement;
    }

    const element = doc.createElement(tagName, options);
    patchStyleAttributeToCssom(element);
    return element;
  };

  const proxy = new Proxy(doc, {
    get(target, prop) {
      if (prop === "createElement") {
        return interceptedCreateElement;
      }
      const value: unknown = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
    set(target, prop, value) {
      return Reflect.set(target, prop, value, target);
    },
  });

  return {
    document: proxy,
    dispose(): void {
      if (disposed) {
        return;
      }
      disposed = true;
      if (ownedSheets.size > 0 && "adoptedStyleSheets" in doc) {
        try {
          doc.adoptedStyleSheets = doc.adoptedStyleSheets.filter(
            (sheet) => !ownedSheets.has(sheet),
          );
        } catch {
          // Ignore unavailable adoptedStyleSheets during teardown.
        }
      }
      ownedSheets.clear();
    },
  };
}

function ensureMatchMedia(view: (Window & typeof globalThis) | null): void {
  if (!view || typeof view.matchMedia === "function") {
    return;
  }
  const fallbackMatchMedia = (query: string): MediaQueryList => ({
    matches: false,
    media: query,
    onchange: null,
    addListener: () => undefined,
    removeListener: () => undefined,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
    dispatchEvent: () => false,
  });
  Object.defineProperty(view, "matchMedia", {
    configurable: true,
    writable: true,
    value: fallbackMatchMedia,
  });
}

function clampDims(cols: number, rows: number): TerminalDimensions {
  return {
    cols: Math.max(MIN_COLS, Math.min(MAX_COLS, Math.floor(cols))),
    rows: Math.max(MIN_ROWS, Math.min(MAX_ROWS, Math.floor(rows))),
  };
}

export function attachTerminalKeyHandler(
  terminal: Pick<Terminal, "attachCustomKeyEventHandler" | "hasSelection" | "getSelection">,
  onEscapeFocus: (() => void) | undefined,
  mac: boolean = isMacPlatform(),
): void {
  terminal.attachCustomKeyEventHandler((ev: KeyboardEvent): boolean => {
    const lower = ev.key.toLowerCase();
    const isFocusEscape =
      (ev.key === "Escape" && ev.shiftKey && !ev.ctrlKey && !ev.metaKey && !ev.altKey) ||
      (ev.ctrlKey &&
        ev.shiftKey &&
        !ev.metaKey &&
        !ev.altKey &&
        (ev.key === "]" || ev.key === "}" || ev.code === "BracketRight"));

    if (isFocusEscape) {
      if (ev.type === "keydown") {
        ev.preventDefault();
        onEscapeFocus?.();
      }
      return false;
    }

    // Copy active selection on `Ctrl+Shift+C` (or `Meta+C` on macOS) instead of sending to PTY.
    const isCopyCombo =
      ((ev.ctrlKey && ev.shiftKey && !ev.metaKey && !ev.altKey) ||
        (ev.metaKey && !ev.ctrlKey && !ev.shiftKey && !ev.altKey)) &&
      lower === "c";
    if (isCopyCombo && terminal.hasSelection()) {
      if (ev.type === "keydown") {
        ev.preventDefault();
        const selection = terminal.getSelection();
        if (selection && typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
          void navigator.clipboard.writeText(selection).catch(() => undefined);
        }
      }
      return false;
    }

    // Plain Ctrl+letter (kill-line, tmux prefix) must reach the shell, so cockpit shortcuts use
    // Cmd on macOS and Ctrl+Shift elsewhere. Cmd+A stays with xterm, which selects its scrollback.
    if (mac) {
      return !ev.metaKey || lower === "a";
    }
    return !(ev.ctrlKey && ev.shiftKey && !ev.metaKey && !ev.altKey);
  });
}

export function createXtermTerminalSurface(
  container: HTMLElement,
  options: TerminalSurfaceOptions = {},
): TerminalSurface {
  const initialDims = clampDims(options.cols ?? 100, options.rows ?? 24);
  ensureMatchMedia(container.ownerDocument.defaultView);
  const cspDoc = createCspSafeDocument(container.ownerDocument);
  const preexistingChildren = new Set<ChildNode>(Array.from(container.childNodes));

  let terminal: Terminal | null = null;
  let fitAddon: FitAddon | null = null;
  let webglAddon: WebglAddon | null = null;
  let webglContextLossSub: { dispose(): void } | null = null;
  let pasteListener: ((ev: Event) => void) | null = null;

  const disposeWebgl = (): void => {
    webglContextLossSub?.dispose();
    webglContextLossSub = null;
    try {
      webglAddon?.dispose();
    } catch {
      // Ignore WebGL addon teardown errors.
    }
    webglAddon = null;
  };

  const teardownAll = (removeOwnedDom: boolean): void => {
    if (pasteListener) {
      container.removeEventListener("paste", pasteListener, true);
      pasteListener = null;
    }
    disposeWebgl();
    try {
      fitAddon?.dispose();
    } catch {
      // Ignore addon teardown errors.
    }
    fitAddon = null;
    try {
      terminal?.dispose();
    } catch {
      // Ignore terminal teardown errors.
    }
    terminal = null;
    if (removeOwnedDom) {
      for (const child of Array.from(container.childNodes)) {
        if (!preexistingChildren.has(child)) {
          child.parentNode?.removeChild(child);
        }
      }
    }
    cspDoc.dispose();
  };

  try {
    terminal = new Terminal({
      cols: initialDims.cols,
      rows: initialDims.rows,
      scrollback: options.scrollback ?? 5000,
      cursorBlink: true,
      fontFamily: '"Paper Mono", ui-monospace, SFMono-Regular, monospace',
      fontSize: 12.5,
      lineHeight: 1.35,
      scrollOnUserInput: true,
      minimumContrastRatio: 4.5,
      theme: getTerminalTheme(options.theme ?? "dark"),
      documentOverride: cspDoc.document,
    });

    fitAddon = new FitAddon();
    terminal.loadAddon(fitAddon);
    terminal.open(container);
    attachTerminalKeyHandler(terminal, options.onEscapeFocus);

    // Intercept paste in capture phase before xterm's listener so embedded ESC / bracketed-paste
    // terminators (`\x1b[201~`) are stripped before reaching the PTY.
    const openedTerminal = terminal;
    pasteListener = (ev: Event): void => {
      const pasteEvent = ev as ClipboardEvent;
      if (!pasteEvent.clipboardData) {
        return;
      }
      pasteEvent.preventDefault();
      pasteEvent.stopImmediatePropagation();
      const raw = pasteEvent.clipboardData.getData("text/plain");
      const sanitized = sanitizeTerminalPaste(raw);
      if (sanitized.length > 0) {
        openedTerminal.paste(sanitized);
      }
    };
    container.addEventListener("paste", pasteListener, true);
  } catch (err) {
    teardownAll(true);
    throw err;
  }

  try {
    webglAddon = new WebglAddon();
    webglContextLossSub = webglAddon.onContextLoss(() => {
      disposeWebgl();
    });
    terminal.loadAddon(webglAddon);
  } catch {
    disposeWebgl();
  }

  const activeTerminal = terminal;
  const activeFitAddon = fitAddon;
  let disposed = false;

  return {
    get cols(): number {
      return activeTerminal.cols;
    },
    get rows(): number {
      return activeTerminal.rows;
    },
    write(data: string, onDone?: () => void): void {
      if (disposed || data.length === 0) {
        onDone?.();
        return;
      }
      activeTerminal.write(data, onDone);
    },
    writeln(data: string, onDone?: () => void): void {
      if (disposed) {
        onDone?.();
        return;
      }
      activeTerminal.writeln(data, onDone);
    },
    onData(listener: (data: string) => void): () => void {
      const sub = activeTerminal.onData((data) => {
        if (!disposed) {
          listener(data);
        }
      });
      return () => sub.dispose();
    },
    onResize(listener: (size: TerminalDimensions) => void): () => void {
      const sub = activeTerminal.onResize(({ cols, rows }) => {
        if (!disposed) {
          listener({ cols, rows });
        }
      });
      return () => sub.dispose();
    },
    fit(): TerminalDimensions | null {
      if (disposed || container.clientWidth <= 0 || container.clientHeight <= 0) {
        return null;
      }
      try {
        const proposed = activeFitAddon.proposeDimensions();
        if (
          !proposed ||
          !Number.isFinite(proposed.cols) ||
          !Number.isFinite(proposed.rows) ||
          proposed.cols < 2 ||
          proposed.rows < 1
        ) {
          return null;
        }
        const next = clampDims(proposed.cols, proposed.rows);
        if (next.cols !== activeTerminal.cols || next.rows !== activeTerminal.rows) {
          activeTerminal.resize(next.cols, next.rows);
        }
        return { cols: activeTerminal.cols, rows: activeTerminal.rows };
      } catch {
        return null;
      }
    },
    resize(cols: number, rows: number): void {
      if (disposed) {
        return;
      }
      const next = clampDims(cols, rows);
      if (next.cols !== activeTerminal.cols || next.rows !== activeTerminal.rows) {
        activeTerminal.resize(next.cols, next.rows);
      }
    },
    clear(): void {
      if (!disposed) {
        activeTerminal.clear();
      }
    },
    reset(): void {
      if (!disposed) {
        activeTerminal.reset();
      }
    },
    focus(): void {
      if (!disposed) {
        activeTerminal.focus();
      }
    },
    setTheme(theme: TerminalThemeName): void {
      if (!disposed) {
        activeTerminal.options.theme = getTerminalTheme(theme);
      }
    },
    isAtBottom(): boolean {
      const active = activeTerminal.buffer.active;
      return active.viewportY >= active.baseY;
    },
    scrollToBottom(): void {
      if (!disposed) {
        activeTerminal.scrollToBottom();
      }
    },
    dispose(): void {
      if (disposed) {
        return;
      }
      disposed = true;
      teardownAll(true);
    },
  };
}
