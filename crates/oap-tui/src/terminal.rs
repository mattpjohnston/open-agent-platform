//! RAII terminal lifecycle guard, reversible panic hook, and `OSC 52` clipboard encoder.

use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::panic::PanicHookInfo;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    DisableBracketedPaste, EnableBracketedPaste, KeyboardEnhancementFlags,
    PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
    supports_keyboard_enhancement,
};
use ratatui::backend::CrosstermBackend;
use ratatui::{Frame, Terminal};

type PanicHook = Box<dyn Fn(&PanicHookInfo<'_>) + Send + Sync + 'static>;

/// RAII guard that temporarily wraps the global panic hook to restore terminal state on panic,
/// restoring the prior hook on normal drop and disarming teardown during unwinding.
pub struct PanicHookGuard {
    saved_hook: Arc<Mutex<Option<PanicHook>>>,
    armed: Arc<AtomicBool>,
    keyboard_enhanced: Arc<AtomicBool>,
}

impl PanicHookGuard {
    /// Installs a panic hook wrapper that runs best-effort terminal teardown before delegating to
    /// the previously installed panic hook.
    pub fn install(keyboard_enhanced: Arc<AtomicBool>) -> Self {
        let previous = std::panic::take_hook();
        let saved_hook = Arc::new(Mutex::new(Some(previous)));
        let hook_ref = Arc::clone(&saved_hook);
        let enhanced_ref = Arc::clone(&keyboard_enhanced);
        let armed = Arc::new(AtomicBool::new(true));
        let hook_armed = Arc::clone(&armed);

        std::panic::set_hook(Box::new(move |info| {
            if hook_armed.swap(false, Ordering::AcqRel) {
                let was_enhanced = enhanced_ref.swap(false, Ordering::AcqRel);
                restore_terminal_best_effort(was_enhanced);
            }
            if let Ok(guard) = hook_ref.lock()
                && let Some(ref original) = *guard
            {
                original(info);
            }
        }));

        Self {
            saved_hook,
            armed,
            keyboard_enhanced,
        }
    }

    /// Returns whether Kitty keyboard enhancement teardown is currently armed.
    pub fn is_keyboard_enhanced(&self) -> bool {
        self.keyboard_enhanced.load(Ordering::Acquire)
    }
}

impl Drop for PanicHookGuard {
    fn drop(&mut self) {
        // `std::panic::set_hook` panics if called while unwinding; never re-enter the hook lock.
        self.armed.store(false, Ordering::Release);
        if std::thread::panicking() {
            return;
        }
        let original = self
            .saved_hook
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(original) = original {
            std::panic::set_hook(original);
        }
    }
}

impl fmt::Debug for PanicHookGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanicHookGuard")
            .field(
                "keyboard_enhanced",
                &self.keyboard_enhanced.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

/// RAII terminal guard owning raw mode, alternate screen, bracketed paste, optional Kitty
/// keyboard enhancement flags, and the Ratatui [`Terminal`] instance.
pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<io::Stdout>>,
    keyboard_enhanced: Arc<AtomicBool>,
    // Keep the hook active until terminal teardown finishes.
    _panic_hook: PanicHookGuard,
}

impl TerminalGuard {
    /// Enters raw mode, alternate screen, bracketed paste, and (when supported by the terminal)
    /// Kitty keyboard disambiguation flags, installing a reversible panic hook.
    pub fn enter() -> io::Result<Self> {
        enable_raw_mode()?;

        let mut stdout = io::stdout();
        if let Err(err) = enter_screen(&mut stdout) {
            let _ = disable_raw_mode();
            return Err(err);
        }

        let enhanced = supports_keyboard_enhancement().unwrap_or(false);
        if enhanced
            && let Err(err) = execute!(
                stdout,
                PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
            )
        {
            restore_terminal_best_effort(true);
            return Err(err);
        }
        let keyboard_enhanced = Arc::new(AtomicBool::new(enhanced));

        let backend = CrosstermBackend::new(io::stdout());
        let terminal = match Terminal::new(backend) {
            Ok(term) => term,
            Err(err) => {
                restore_terminal_best_effort(enhanced);
                return Err(err);
            }
        };

        let panic_hook = PanicHookGuard::install(Arc::clone(&keyboard_enhanced));

        Ok(Self {
            terminal,
            keyboard_enhanced,
            _panic_hook: panic_hook,
        })
    }

    /// Renders a single frame via Ratatui's double-buffered draw pass.
    pub fn draw<F>(&mut self, render_fn: F) -> io::Result<()>
    where
        F: FnOnce(&mut Frame<'_>),
    {
        self.terminal.draw(render_fn)?;
        Ok(())
    }

    /// Writes a raw terminal control sequence (such as `OSC 52` clipboard copy) and flushes.
    pub fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut stdout = io::stdout();
        stdout.write_all(bytes)?;
        stdout.flush()
    }

    /// Returns `true` if Kitty keyboard enhancement flags were pushed on entry.
    pub fn is_keyboard_enhanced(&self) -> bool {
        self.keyboard_enhanced.load(Ordering::Acquire)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let was_enhanced = self.keyboard_enhanced.swap(false, Ordering::AcqRel);
        restore_terminal_best_effort(was_enhanced);
    }
}

impl fmt::Debug for TerminalGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalGuard")
            .field(
                "keyboard_enhanced",
                &self.keyboard_enhanced.load(Ordering::Acquire),
            )
            .finish_non_exhaustive()
    }
}

fn enter_screen(writer: &mut impl Write) -> io::Result<()> {
    let result = execute!(writer, EnterAlternateScreen, EnableBracketedPaste, Hide);
    if result.is_err() {
        // A write or flush error can occur after earlier modes have already changed.
        let _ = restore_terminal_to_writer(writer, false);
    }
    result
}

/// Emits terminal restore escape sequences (`PopKeyboardEnhancementFlags`, `DisableBracketedPaste`,
/// `LeaveAlternateScreen`, `Show`) to `writer`.
pub fn restore_terminal_to_writer(
    writer: &mut impl Write,
    keyboard_enhanced: bool,
) -> io::Result<()> {
    let mut result = Ok(());
    if keyboard_enhanced {
        result = execute!(writer, PopKeyboardEnhancementFlags);
    }
    result
        .and(execute!(writer, DisableBracketedPaste))
        .and(execute!(writer, LeaveAlternateScreen))
        .and(execute!(writer, Show))
}

fn restore_terminal_best_effort(keyboard_enhanced: bool) {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    if stdout.is_terminal() {
        let _ = restore_terminal_to_writer(&mut stdout, keyboard_enhanced);
    }
}

/// Encodes `text` as an `OSC 52` clipboard write sequence (`\x1b]52;c;<base64>\x07`).
pub fn encode_osc52_clipboard(text: &str) -> String {
    let encoded = encode_base64(text.as_bytes());
    format!("\x1b]52;c;{encoded}\x07")
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        push_b64(&mut out, TABLE, b0 >> 2);
        push_b64(&mut out, TABLE, ((b0 & 0x03) << 4) | (b1 >> 4));
        push_b64(&mut out, TABLE, ((b1 & 0x0f) << 2) | (b2 >> 6));
        push_b64(&mut out, TABLE, b2 & 0x3f);
    }

    match remainder {
        [b0] => {
            push_b64(&mut out, TABLE, b0 >> 2);
            push_b64(&mut out, TABLE, (b0 & 0x03) << 4);
            out.push_str("==");
        }
        [b0, b1] => {
            push_b64(&mut out, TABLE, b0 >> 2);
            push_b64(&mut out, TABLE, ((b0 & 0x03) << 4) | (b1 >> 4));
            push_b64(&mut out, TABLE, (b1 & 0x0f) << 2);
            out.push('=');
        }
        _ => {}
    }

    out
}

fn push_b64(out: &mut String, table: &[u8; 64], idx: u8) {
    if let Some(&byte) = table.get(usize::from(idx & 0x3f)) {
        out.push(char::from(byte));
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    #[derive(Default)]
    struct FailFirstFlush {
        bytes: Vec<u8>,
        failed: bool,
    }

    impl Write for FailFirstFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            if std::mem::replace(&mut self.failed, true) {
                Ok(())
            } else {
                Err(io::Error::other("terminal flush failed"))
            }
        }
    }

    #[test]
    fn partial_entry_restores_screen_paste_and_cursor_on_flush_error() {
        let mut writer = FailFirstFlush::default();
        assert!(super::enter_screen(&mut writer).is_err());
        let bytes = String::from_utf8_lossy(&writer.bytes);
        assert!(bytes.contains("\x1b[?1049h"));
        assert!(bytes.ends_with("\x1b[?2004l\x1b[?1049l\x1b[?25h"));
    }
}
