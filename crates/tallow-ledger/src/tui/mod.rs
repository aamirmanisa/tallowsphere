//! Split-pane `ratatui` terminal user interface for `tallow-ledger`.

pub mod app;
pub mod theme;
pub mod views;

use std::io::{self, Stdout};
use std::time::{Duration, Instant};

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use thiserror::Error;

use crate::vault::Vault;

pub use app::{App, BudgetsFocus, Modal, StatusKind, StatusMessage, Tab};
pub use theme::{Theme, ThemeKind};

/// Interval between automatic `mtime` reload checks.
const AUTO_RELOAD_INTERVAL: Duration = Duration::from_millis(500);

/// Errors returned while running the interactive terminal UI.
#[derive(Debug, Error)]
pub enum TuiError {
    /// Terminal or event I/O failure.
    #[error("terminal I/O error: {0}")]
    Io(#[from] io::Error),
}

/// RAII guard that always restores terminal raw mode, alternate screen, and cursor visibility.
struct TerminalGuard {
    active: bool,
}

impl TerminalGuard {
    fn enter() -> Result<Self, TuiError> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, Hide) {
            let _ = disable_raw_mode();
            return Err(TuiError::Io(err));
        }
        Ok(Self { active: true })
    }

    fn restore(&mut self) {
        if self.active {
            let mut stdout = io::stdout();
            let _ = disable_raw_mode();
            let _ = execute!(stdout, LeaveAlternateScreen, Show);
            self.active = false;
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Launches the interactive 6-tab split-pane TUI bound to `vault`.
///
/// Enables raw mode and the alternate screen, installs a panic hook so the terminal
/// is restored cleanly even on panic, and polls filesystem `mtime` stamps every 500ms
/// for seamless live reload when the vault changes externally.
pub fn run_tui(vault: Vault) -> Result<(), TuiError> {
    let restore_on_panic = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let hook_flag = std::sync::Arc::clone(&restore_on_panic);
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if hook_flag.load(std::sync::atomic::Ordering::Relaxed) {
            let mut stdout = io::stdout();
            let _ = disable_raw_mode();
            let _ = execute!(stdout, LeaveAlternateScreen, Show);
        }
        prev_hook(info);
    }));

    let result = run_tui_inner(vault);
    restore_on_panic.store(false, std::sync::atomic::Ordering::Relaxed);
    result
}

fn run_tui_inner(vault: Vault) -> Result<(), TuiError> {
    let mut guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal: Terminal<CrosstermBackend<Stdout>> = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(vault);
    let mut last_poll = Instant::now();

    loop {
        terminal.draw(|frame| app.render(frame))?;

        let elapsed = last_poll.elapsed();
        let timeout = AUTO_RELOAD_INTERVAL.saturating_sub(elapsed);
        if event::poll(timeout)?
            && let Event::Key(key) = event::read()?
        {
            app.handle_key(key);
        }

        if last_poll.elapsed() >= AUTO_RELOAD_INTERVAL {
            app.reload_if_changed();
            last_poll = Instant::now();
        }

        if app.should_quit() {
            break;
        }
    }

    guard.restore();
    Ok(())
}
