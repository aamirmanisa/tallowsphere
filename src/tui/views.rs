//! Split-pane `ratatui` rendering for all 6 tabs and modal overlays.
//!
//! Designed to remain crisp and panic-free down to `80x24` terminals.
//! Zero floating-point (`f32`/`f64`) arithmetic is used anywhere in this module.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap,
};

use crate::budget::format_year_month;
use crate::money::Dec128;
use crate::tui::app::{
    AddTxnForm, App, ApproveForm, BudgetsFocus, LinkForm, LinkOrigin, Modal, StatusKind, Tab,
    doc_display_name,
};
use crate::tui::theme::Theme;
use crate::vault::DocStatus;

/// Renders the full TUI layout (header, split-pane body, footer, and active modal).
pub fn render(app: &App, frame: &mut Frame) {
    let theme = app.theme();
    let area = frame.area();

    // Paint the entire frame with the active theme background.
    frame.render_widget(Block::default().style(theme.base()), area);

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(4),
            Constraint::Length(2),
        ])
        .split(area);

    render_header(app, frame, root[0], theme);

    match app.active_tab() {
        Tab::Dashboard => render_dashboard(app, frame, root[1], theme),
        Tab::Register => render_register(app, frame, root[1], theme),
        Tab::Inbox => render_inbox(app, frame, root[1], theme),
        Tab::Vault => render_vault(app, frame, root[1], theme),
        Tab::Budgets => render_budgets(app, frame, root[1], theme),
        Tab::NetWorth => render_networth(app, frame, root[1], theme),
    }

    render_footer(app, frame, root[2], theme);

    if let Some(modal) = app.modal() {
        render_modal(modal, frame, area, theme);
    }
}

fn render_header(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    // Row 0: title + vault name + badges
    let q_count = app.quarantined_count();
    let integrity_badge = match &app.integrity {
        Some(rep) if rep.is_ok() => Span::styled(" OK ", theme.ok().add_modifier(Modifier::BOLD)),
        Some(_) => Span::styled(" ERR ", theme.err().add_modifier(Modifier::BOLD)),
        None => Span::styled(" -- ", theme.muted()),
    };
    let q_style = if q_count > 0 {
        theme.warn().add_modifier(Modifier::BOLD)
    } else {
        theme.muted()
    };

    let title_line = Line::from(vec![
        Span::styled(" tallow-ledger ", theme.accent()),
        Span::styled("│ ", theme.muted()),
        Span::styled(
            truncate_chars(&app.vault_name(), 24),
            Style::new().fg(theme.fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ", theme.surface()),
        Span::styled(format!("[Q:{q_count}]"), q_style),
        Span::styled(" │", theme.muted()),
        integrity_badge,
        Span::styled("│ ", theme.muted()),
        Span::styled(format!("[{}]", app.theme_kind().as_str()), theme.info()),
    ]);
    frame.render_widget(Paragraph::new(title_line).style(theme.surface()), rows[0]);

    // Row 1: 6 numbered tab pills
    let mut tab_spans = Vec::with_capacity(Tab::ALL.len() * 2 + 1);
    tab_spans.push(Span::styled(" ", theme.surface()));
    for (idx, tab) in Tab::ALL.iter().enumerate() {
        let label = format!(" {}:{} ", tab.number(), tab.title());
        let style = if *tab == app.active_tab() {
            theme.tab_active()
        } else {
            theme.tab_inactive()
        };
        tab_spans.push(Span::styled(label, style));
        if idx + 1 < Tab::ALL.len() {
            tab_spans.push(Span::styled(" ", theme.surface()));
        }
    }
    frame.render_widget(
        Paragraph::new(Line::from(tab_spans)).style(theme.surface()),
        rows[1],
    );
}

fn render_footer(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    let status = app.status();
    let status_style = match status.kind {
        StatusKind::Ok => theme.ok(),
        StatusKind::Warn => theme.warn(),
        StatusKind::Error => theme.err(),
        StatusKind::Info => theme.muted(),
    };
    let filter_prefix = if app.search_query().is_empty() {
        String::new()
    } else {
        format!("[/{}] ", app.search_query())
    };
    let status_line = Line::from(vec![
        Span::styled(" ", theme.surface()),
        Span::styled(filter_prefix, theme.accent()),
        Span::styled(
            truncate_chars(&status.text, area.width.saturating_sub(2) as usize),
            status_style,
        ),
    ]);
    frame.render_widget(Paragraph::new(status_line).style(theme.surface()), rows[0]);

    let hints = " 1-6:tab j/k:mv /:find a:add e:aprv l:link i:ing c:chk t:thm q:quit";
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(hints, theme.muted()))).style(theme.surface()),
        rows[1],
    );
}

fn split_body(area: Rect, left_pct: u16) -> (Rect, Option<Rect>) {
    if area.width < 52 {
        return (area, None);
    }
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(left_pct),
            Constraint::Percentage(100 - left_pct),
        ])
        .split(area);
    (chunks[0], Some(chunks[1]))
}

fn pane_block<'a>(title: impl Into<String>, theme: Theme, focused: bool) -> Block<'a> {
    let border_style = if focused {
        theme.border_focus()
    } else {
        theme.border()
    };
    let title_style = if focused {
        theme.accent()
    } else {
        Style::new().fg(theme.fg).add_modifier(Modifier::BOLD)
    };
    Block::default()
        .title(Span::styled(format!(" {} ", title.into()), title_style))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .style(theme.base())
}

fn render_dashboard(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let (left, right) = split_body(area, 56);

    // Left pane: KPI summary + net worth snapshot
    let mut left_lines = vec![
        Line::from(vec![
            Span::styled("Transactions : ", theme.muted()),
            Span::styled(app.txns.len().to_string(), theme.accent()),
        ]),
        Line::from(vec![
            Span::styled("Vault Docs   : ", theme.muted()),
            Span::styled(app.docs.len().to_string(), Style::new().fg(theme.fg)),
        ]),
        Line::from(vec![
            Span::styled("Quarantined  : ", theme.muted()),
            Span::styled(
                app.quarantined_count().to_string(),
                if app.quarantined_count() > 0 {
                    theme.warn().add_modifier(Modifier::BOLD)
                } else {
                    theme.ok()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Inbox Files  : ", theme.muted()),
            Span::styled(
                app.inbox_files.len().to_string(),
                if app.inbox_files.is_empty() {
                    theme.muted()
                } else {
                    theme.info().add_modifier(Modifier::BOLD)
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("Budgets      : ", theme.muted()),
            Span::styled(app.budgets.len().to_string(), Style::new().fg(theme.fg)),
            Span::styled("   Pending Rec: ", theme.muted()),
            Span::styled(
                app.pending_recurring.len().to_string(),
                if app.pending_recurring.is_empty() {
                    theme.ok()
                } else {
                    theme.warn()
                },
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled("Net Worth (per commodity)", theme.accent())),
    ];

    if app.net_worth.is_empty() {
        left_lines.push(Line::from(Span::styled(
            "  (no Asset/Liability balances yet)",
            theme.muted(),
        )));
    } else {
        for (comm, qty) in &app.net_worth {
            let style = if qty.value < 0 {
                theme.err()
            } else {
                theme.ok()
            };
            left_lines.push(Line::from(vec![
                Span::styled(format!("  {comm:<6} "), theme.muted()),
                Span::styled(
                    format!("{:>14}", qty.format_fixed()),
                    style.add_modifier(Modifier::BOLD),
                ),
            ]));
        }
    }

    if let Some(last_txn) = app.txns.last() {
        left_lines.push(Line::from(""));
        left_lines.push(Line::from(Span::styled("Latest Activity", theme.accent())));
        left_lines.push(Line::from(vec![
            Span::styled(format!("  {} ", last_txn.date), theme.muted()),
            Span::styled(
                truncate_chars(&last_txn.description, 20),
                Style::new().fg(theme.fg),
            ),
        ]));
        left_lines.push(Line::from(Span::styled(
            format!("    {}", last_txn.amount_display),
            theme.info(),
        )));
    }

    frame.render_widget(
        Paragraph::new(left_lines)
            .block(pane_block("Overview", theme, true))
            .wrap(Wrap { trim: false }),
        left,
    );

    // Right pane: integrity report + quick actions
    if let Some(right_area) = right {
        let mut right_lines = vec![Line::from(Span::styled("Integrity Check", theme.accent()))];
        match &app.integrity {
            None => {
                right_lines.push(Line::from(Span::styled(
                    "  Not run yet (press c to check)",
                    theme.muted(),
                )));
            }
            Some(rep) => {
                let status_span = if rep.is_ok() {
                    Span::styled("  STATUS: OK", theme.ok().add_modifier(Modifier::BOLD))
                } else {
                    Span::styled("  STATUS: FAILED", theme.err().add_modifier(Modifier::BOLD))
                };
                right_lines.push(Line::from(status_span));
                right_lines.push(Line::from(format!(
                    "  Txns: {}  Docs: {}",
                    rep.transaction_count, rep.document_count
                )));
                right_lines.push(Line::from(format!(
                    "  Unbalanced: {}  Missing: {}",
                    rep.unbalanced_transactions.len(),
                    rep.missing_blobs.len()
                )));
                right_lines.push(Line::from(format!(
                    "  Corrupted: {}  Bad tags: {}",
                    rep.corrupted_blobs.len(),
                    rep.invalid_receipt_tags.len()
                )));
                right_lines.push(Line::from(format!(
                    "  Orphans: {}  Perm warns: {}",
                    rep.orphan_docs.len(),
                    rep.permission_warnings.len()
                )));
            }
        }

        right_lines.push(Line::from(""));
        right_lines.push(Line::from(Span::styled("Quick Actions", theme.accent())));
        right_lines.push(Line::from(Span::styled(
            "  a  Add balanced transaction",
            Style::new().fg(theme.fg),
        )));
        right_lines.push(Line::from(Span::styled(
            "  i  Ingest vault/inbox/ files",
            Style::new().fg(theme.fg),
        )));
        right_lines.push(Line::from(Span::styled(
            "  e  Approve quarantined receipt",
            Style::new().fg(theme.fg),
        )));
        right_lines.push(Line::from(Span::styled(
            "  l  Link receipt <-> txn",
            Style::new().fg(theme.fg),
        )));
        right_lines.push(Line::from(Span::styled(
            "  c  Verify hashes & balances",
            Style::new().fg(theme.fg),
        )));
        right_lines.push(Line::from(Span::styled(
            "  t  Cycle Dark/Light/Solarized",
            Style::new().fg(theme.fg),
        )));

        if let Some(err) = app.load_error() {
            right_lines.push(Line::from(""));
            right_lines.push(Line::from(Span::styled(
                format!("! Reload paused: {}", truncate_chars(err, 28)),
                theme.warn(),
            )));
        }

        frame.render_widget(
            Paragraph::new(right_lines)
                .block(pane_block("Status & Help", theme, false))
                .wrap(Wrap { trim: false }),
            right_area,
        );
    }
}

fn render_register(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let (left, right) = split_body(area, 60);
    let txns = app.filtered_txns();
    let sel = app.selected_index().min(txns.len().saturating_sub(1));

    let title = format!("Register ({})", txns.len());
    if txns.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled("  No matching transactions.", theme.muted())),
                Line::from(Span::styled(
                    "  Press `a` to add a balanced transaction.",
                    theme.muted(),
                )),
            ])
            .block(pane_block(title, theme, true)),
            left,
        );
    } else {
        let header = Row::new(["Date", "Description", "Amount", "R"])
            .style(theme.accent())
            .bottom_margin(0);
        let rows: Vec<Row> = txns
            .iter()
            .map(|t| {
                let rcpt = if t.receipt_shas.is_empty() { "-" } else { "*" };
                Row::new([
                    Cell::from(t.date.to_string()).style(theme.muted()),
                    Cell::from(truncate_chars(&t.description, 22)),
                    Cell::from(truncate_chars(&t.amount_display, 14)).style(theme.info()),
                    Cell::from(rcpt).style(if t.receipt_shas.is_empty() {
                        theme.muted()
                    } else {
                        theme.ok()
                    }),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(10),
                Constraint::Min(10),
                Constraint::Length(14),
                Constraint::Length(1),
            ],
        )
        .header(header)
        .block(pane_block(title, theme, true))
        .row_highlight_style(theme.selected());

        let mut state = TableState::default();
        state.select(Some(sel));
        frame.render_stateful_widget(table, left, &mut state);
    }

    if let Some(right_area) = right {
        let mut lines = Vec::new();
        if let Some(row) = txns.get(sel) {
            lines.push(Line::from(Span::styled(
                truncate_chars(&row.description, 28),
                theme.accent(),
            )));
            lines.push(Line::from(vec![
                Span::styled("Date: ", theme.muted()),
                Span::styled(row.date.to_string(), Style::new().fg(theme.fg)),
                Span::styled(format!("  [{}]", row.status_char), theme.muted()),
            ]));
            if let Some(id) = &row.id {
                lines.push(Line::from(vec![
                    Span::styled("ID  : ", theme.muted()),
                    Span::styled(id.as_str(), theme.info()),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Postings", theme.accent())));
            for p in &row.txn.postings {
                let amt = p
                    .amount
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "(elided)".to_owned());
                lines.push(Line::from(Span::styled(
                    format!("  {}", truncate_chars(&p.account, 26)),
                    Style::new().fg(theme.fg),
                )));
                let amt_style = match p.amount.as_ref() {
                    Some(a) if a.qty.value < 0 => theme.err(),
                    Some(_) => theme.ok(),
                    None => theme.muted(),
                };
                lines.push(Line::from(Span::styled(format!("    {amt}"), amt_style)));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("Receipts ({})", row.receipt_shas.len()),
                theme.accent(),
            )));
            if row.receipt_shas.is_empty() {
                lines.push(Line::from(Span::styled(
                    "  None (press l to link)",
                    theme.muted(),
                )));
            } else {
                for sha in &row.receipt_shas {
                    lines.push(Line::from(Span::styled(
                        format!("  sha256:{}", truncate_chars(sha, 16)),
                        theme.ok(),
                    )));
                }
            }
            if !row.txn.tags.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("Tags", theme.accent())));
                for tag in &row.txn.tags {
                    if tag.key != "receipt" {
                        lines.push(Line::from(Span::styled(
                            format!("  {}:{}", tag.key, truncate_chars(&tag.value, 18)),
                            theme.muted(),
                        )));
                    }
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                "  Select a transaction.",
                theme.muted(),
            )));
        }

        frame.render_widget(
            Paragraph::new(lines)
                .block(pane_block("Detail", theme, false))
                .wrap(Wrap { trim: false }),
            right_area,
        );
    }
}

fn render_inbox(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let (left, right) = split_body(area, 56);
    let docs = app.filtered_inbox_docs();
    let sel = app.selected_index().min(docs.len().saturating_sub(1));

    let title = format!(
        "Inbox ({} docs, {} files)",
        docs.len(),
        app.inbox_files.len()
    );
    if docs.is_empty() {
        let mut lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "  No staged receipts to review.",
                theme.muted(),
            )),
        ];
        if !app.inbox_files.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "  {} file(s) waiting in inbox/ (press i)",
                    app.inbox_files.len()
                ),
                theme.info(),
            )));
            for path in app.inbox_files.iter().take(6) {
                let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("?");
                lines.push(Line::from(Span::styled(
                    format!("  • {}", truncate_chars(name, 34)),
                    Style::new().fg(theme.fg),
                )));
            }
        }
        frame.render_widget(
            Paragraph::new(lines).block(pane_block(title, theme, true)),
            left,
        );
    } else {
        let header = Row::new(["Stat", "Vendor/File", "Total"])
            .style(theme.accent())
            .bottom_margin(0);
        let rows: Vec<Row> = docs
            .iter()
            .map(|d| {
                let (badge, bstyle) = doc_status_badge(d.status, theme);
                let total = d
                    .total
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "?".to_owned());
                Row::new([
                    Cell::from(badge).style(bstyle),
                    Cell::from(truncate_chars(doc_display_name(d), 22)),
                    Cell::from(truncate_chars(&total, 12)).style(theme.info()),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(4),
                Constraint::Min(12),
                Constraint::Length(12),
            ],
        )
        .header(header)
        .block(pane_block(title, theme, true))
        .row_highlight_style(theme.selected());

        let mut state = TableState::default();
        state.select(Some(sel));
        frame.render_stateful_widget(table, left, &mut state);
    }

    if let Some(right_area) = right {
        let lines = match docs.get(sel) {
            Some(doc) => doc_detail_lines(doc, theme, true),
            None => vec![
                Line::from(Span::styled("  Press `i` to ingest inbox/.", theme.muted())),
                Line::from(Span::styled(
                    "  Press `e` to approve selected.",
                    theme.muted(),
                )),
                Line::from(Span::styled("  Press `l` to link to txn.", theme.muted())),
            ],
        };
        frame.render_widget(
            Paragraph::new(lines)
                .block(pane_block("Receipt Preview", theme, false))
                .wrap(Wrap { trim: false }),
            right_area,
        );
    }
}

fn render_vault(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let (left, right) = split_body(area, 58);
    let docs = app.filtered_vault_docs();
    let sel = app.selected_index().min(docs.len().saturating_sub(1));

    let title = format!("Vault ({})", docs.len());
    if docs.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled("  Vault archive is empty.", theme.muted())),
                Line::from(Span::styled(
                    "  Drop files in inbox/ and press `i` to ingest.",
                    theme.muted(),
                )),
            ])
            .block(pane_block(title, theme, true)),
            left,
        );
    } else {
        let header = Row::new(["Stat", "Vendor/File", "Date", "SHA"])
            .style(theme.accent())
            .bottom_margin(0);
        let rows: Vec<Row> = docs
            .iter()
            .map(|d| {
                let (badge, bstyle) = doc_status_badge(d.status, theme);
                let date = d
                    .date
                    .map(|dt| dt.to_string())
                    .unwrap_or_else(|| "----".to_owned());
                Row::new([
                    Cell::from(badge).style(bstyle),
                    Cell::from(truncate_chars(doc_display_name(d), 18)),
                    Cell::from(date).style(theme.muted()),
                    Cell::from(truncate_chars(&d.sha256, 8)).style(theme.info()),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Length(4),
                Constraint::Min(10),
                Constraint::Length(10),
                Constraint::Length(8),
            ],
        )
        .header(header)
        .block(pane_block(title, theme, true))
        .row_highlight_style(theme.selected());

        let mut state = TableState::default();
        state.select(Some(sel));
        frame.render_stateful_widget(table, left, &mut state);
    }

    if let Some(right_area) = right {
        let lines = match docs.get(sel) {
            Some(doc) => doc_detail_lines(doc, theme, false),
            None => vec![Line::from(Span::styled(
                "  Select a vault document.",
                theme.muted(),
            ))],
        };
        frame.render_widget(
            Paragraph::new(lines)
                .block(pane_block("Metadata", theme, false))
                .wrap(Wrap { trim: false }),
            right_area,
        );
    }
}

fn render_budgets(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let (left, right) = split_body(area, 58);
    let month_str = format_year_month(app.active_month);
    let title = format!("Budgets {month_str}");

    let left_split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(6)])
        .split(left);

    let budgets_focused = app.budgets_focus() == BudgetsFocus::Budgets;
    let recurring_focused = app.budgets_focus() == BudgetsFocus::Recurring;
    let budgets_sel = app
        .budgets_selected()
        .min(app.budgets.len().saturating_sub(1));

    if app.budgets.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled("  No budgets in budgets.toml.", theme.muted())),
            ])
            .block(pane_block(title, theme, budgets_focused)),
            left_split[0],
        );
    } else {
        let header = Row::new(["Account", "Spent/Avail", "Bar"])
            .style(theme.accent())
            .bottom_margin(0);
        let rows: Vec<Row> = app
            .budgets
            .iter()
            .map(|b| {
                let pct = ratio_percent_clamped(b.spent, b.available);
                let bar_style = if b.remaining.value < 0 {
                    theme.err()
                } else if pct >= 85 {
                    theme.warn()
                } else {
                    theme.ok()
                };
                Row::new([
                    Cell::from(truncate_chars(&b.account, 16)),
                    Cell::from(format!(
                        "{}/{}",
                        b.spent.format_fixed(),
                        b.available.format_fixed()
                    )),
                    Cell::from(render_bar(pct, 8)).style(bar_style),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Min(10),
                Constraint::Length(17),
                Constraint::Length(8),
            ],
        )
        .header(header)
        .block(pane_block(title, theme, budgets_focused))
        .row_highlight_style(theme.selected());

        let mut state = TableState::default();
        state.select(Some(budgets_sel));
        frame.render_stateful_widget(table, left_split[0], &mut state);
    }

    // Bottom-left: Pending Recurring queue (sliding window of 4 visible rows)
    let mut rec_lines = Vec::new();
    if app.pending_recurring.is_empty() {
        rec_lines.push(Line::from(Span::styled(
            "  No pending recurring items.",
            theme.muted(),
        )));
    } else {
        let rec_sel = app
            .recurring_selected()
            .min(app.pending_recurring.len().saturating_sub(1));
        let (start, end) = sliding_window(rec_sel, app.pending_recurring.len(), 4);
        for (offset, p) in app.pending_recurring[start..end].iter().enumerate() {
            let abs_idx = start + offset;
            let is_sel = abs_idx == rec_sel;
            let prefix = if is_sel { "> " } else { "  " };
            let label_style = if is_sel && recurring_focused {
                theme.selected()
            } else if is_sel {
                theme.accent()
            } else {
                theme.muted()
            };
            rec_lines.push(Line::from(vec![
                Span::styled(format!("{prefix}{}:{} ", p.id, p.period), label_style),
                Span::styled(
                    format!("{} {}", p.amount.format_fixed(), p.commodity),
                    theme.info(),
                ),
            ]));
        }
    }
    frame.render_widget(
        Paragraph::new(rec_lines).block(pane_block(
            format!("Recurring ({}) Space/Enter/x", app.pending_recurring.len()),
            theme,
            recurring_focused,
        )),
        left_split[1],
    );

    // Right pane: Selected budget breakdown + Virtual Savings Goals
    if let Some(right_area) = right {
        let mut lines = Vec::new();
        if let Some(b) = app.budgets.get(budgets_sel) {
            lines.push(Line::from(Span::styled(
                truncate_chars(&b.account, 28),
                theme.accent(),
            )));
            lines.push(Line::from(format!(
                "  Limit  : {} {}",
                b.monthly_limit.format_fixed(),
                b.commodity
            )));
            lines.push(Line::from(format!(
                "  Carried: {} {}",
                b.carried_in.format_fixed(),
                b.commodity
            )));
            lines.push(Line::from(format!(
                "  Avail  : {} {}",
                b.available.format_fixed(),
                b.commodity
            )));
            lines.push(Line::from(format!(
                "  Spent  : {} {}",
                b.spent.format_fixed(),
                b.commodity
            )));
            let rem_style = if b.remaining.value < 0 {
                theme.err()
            } else {
                theme.ok()
            };
            lines.push(Line::from(vec![
                Span::styled("  Rem    : ", Style::new().fg(theme.fg)),
                Span::styled(
                    format!("{} {}", b.remaining.format_fixed(), b.commodity),
                    rem_style.add_modifier(Modifier::BOLD),
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!("  Rollover: {}", b.rollover.as_str()),
                theme.muted(),
            )));
            lines.push(Line::from(""));
        }

        lines.push(Line::from(Span::styled(
            format!("Savings Goals ({})", app.goals.len()),
            theme.accent(),
        )));
        if app.goals.is_empty() {
            lines.push(Line::from(Span::styled(
                "  No goals configured.",
                theme.muted(),
            )));
        } else {
            for g in &app.goals {
                let pct = g.progress_bp / 100;
                lines.push(Line::from(Span::styled(
                    format!("  {}", truncate_chars(&g.name, 26)),
                    Style::new().fg(theme.fg).add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(vec![
                    Span::styled(format!("  {} ", render_bar(pct, 10)), theme.ok()),
                    Span::styled(
                        format!(
                            "{pct}% ({}/{})",
                            g.current.format_fixed(),
                            g.target.format_fixed()
                        ),
                        theme.muted(),
                    ),
                ]));
            }
        }

        frame.render_widget(
            Paragraph::new(lines)
                .block(pane_block("Breakdown & Goals", theme, false))
                .wrap(Wrap { trim: false }),
            right_area,
        );
    }
}

fn render_networth(app: &App, frame: &mut Frame, area: Rect, theme: Theme) {
    let (left, right) = split_body(area, 60);
    let bals: Vec<_> = app.balances.iter().collect();
    let sel = app.selected_index().min(bals.len().saturating_sub(1));

    let title = format!("Account Balances ({})", bals.len());
    if bals.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled("  No posted balances yet.", theme.muted())),
            ])
            .block(pane_block(title, theme, true)),
            left,
        );
    } else {
        let header = Row::new(["Account", "Balance", "Comm"])
            .style(theme.accent())
            .bottom_margin(0);
        let rows: Vec<Row> = bals
            .iter()
            .map(|((acct, comm), qty)| {
                let bal_style = account_style(acct, **qty, theme);
                Row::new([
                    Cell::from(truncate_chars(acct, 26)),
                    Cell::from(format!("{:>12}", qty.format_fixed())).style(bal_style),
                    Cell::from(comm.as_str()).style(theme.muted()),
                ])
            })
            .collect();

        let table = Table::new(
            rows,
            [
                Constraint::Min(12),
                Constraint::Length(12),
                Constraint::Length(5),
            ],
        )
        .header(header)
        .block(pane_block(title, theme, true))
        .row_highlight_style(theme.selected());

        let mut state = TableState::default();
        state.select(Some(sel));
        frame.render_stateful_widget(table, left, &mut state);
    }

    if let Some(right_area) = right {
        let mut lines = vec![Line::from(Span::styled("Net Worth Totals", theme.accent()))];
        if app.net_worth.is_empty() {
            lines.push(Line::from(Span::styled("  (empty)", theme.muted())));
        } else {
            for (comm, qty) in &app.net_worth {
                let style = if qty.value < 0 {
                    theme.err()
                } else {
                    theme.ok()
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("  {comm:<6} "), theme.muted()),
                    Span::styled(qty.format_fixed(), style.add_modifier(Modifier::BOLD)),
                ]));
            }
        }

        // Assets vs Liabilities breakdown per commodity
        let mut assets_by_comm: std::collections::BTreeMap<&str, Dec128> =
            std::collections::BTreeMap::new();
        let mut liab_by_comm: std::collections::BTreeMap<&str, Dec128> =
            std::collections::BTreeMap::new();
        for ((acct, comm), qty) in &app.balances {
            if is_top_account(acct, "Assets") {
                assets_by_comm
                    .entry(comm.as_str())
                    .and_modify(|cur| {
                        if let Ok(sum) = cur.add(*qty) {
                            *cur = sum;
                        }
                    })
                    .or_insert(*qty);
            } else if is_top_account(acct, "Liabilities") {
                liab_by_comm
                    .entry(comm.as_str())
                    .and_modify(|cur| {
                        if let Ok(sum) = cur.add(*qty) {
                            *cur = sum;
                        }
                    })
                    .or_insert(*qty);
            }
        }

        if !assets_by_comm.is_empty() || !liab_by_comm.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled("Assets", theme.ok())));
            for (comm, qty) in &assets_by_comm {
                lines.push(Line::from(format!("  {comm:<6} {}", qty.format_fixed())));
            }
            lines.push(Line::from(Span::styled("Liabilities", theme.err())));
            if liab_by_comm.is_empty() {
                lines.push(Line::from(Span::styled("  0.00", theme.muted())));
            } else {
                for (comm, qty) in &liab_by_comm {
                    lines.push(Line::from(format!("  {comm:<6} {}", qty.format_fixed())));
                }
            }
        }

        frame.render_widget(
            Paragraph::new(lines)
                .block(pane_block("Summary", theme, false))
                .wrap(Wrap { trim: false }),
            right_area,
        );
    }
}

fn doc_status_badge(status: DocStatus, theme: Theme) -> (&'static str, Style) {
    match status {
        DocStatus::Quarantined => ("QUAR", theme.warn().add_modifier(Modifier::BOLD)),
        DocStatus::Ready => ("REDY", theme.info().add_modifier(Modifier::BOLD)),
        DocStatus::Approved => ("APPR", theme.ok().add_modifier(Modifier::BOLD)),
    }
}

fn doc_detail_lines(
    doc: &crate::vault::DocMeta,
    theme: Theme,
    show_inbox_hints: bool,
) -> Vec<Line<'static>> {
    let (badge, bstyle) = doc_status_badge(doc.status, theme);
    let conf_whole = doc.confidence_bp / 100;
    let conf_frac = doc.confidence_bp % 100;
    let mut lines = vec![
        Line::from(vec![
            Span::styled(format!("[{badge}] "), bstyle),
            Span::styled(
                truncate_chars(doc_display_name(doc), 22),
                Style::new().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("File: ", theme.muted()),
            Span::styled(
                truncate_chars(&doc.orig_name, 24),
                Style::new().fg(theme.fg),
            ),
        ]),
        Line::from(vec![
            Span::styled("Date: ", theme.muted()),
            Span::styled(
                doc.date
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "(missing)".to_owned()),
                Style::new().fg(theme.fg),
            ),
        ]),
        Line::from(vec![
            Span::styled("Tot : ", theme.muted()),
            Span::styled(
                doc.total
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "(missing)".to_owned()),
                theme.info(),
            ),
        ]),
        Line::from(vec![
            Span::styled("Conf: ", theme.muted()),
            Span::styled(
                format!("{conf_whole}.{conf_frac:02}%"),
                if doc.confidence_bp >= 8000 {
                    theme.ok()
                } else {
                    theme.warn()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("SHA : ", theme.muted()),
            Span::styled(truncate_chars(&doc.sha256, 20), theme.muted()),
        ]),
    ];

    if !doc.reasons.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Reasons", theme.warn())));
        for r in doc.reasons.iter().take(3) {
            lines.push(Line::from(Span::styled(
                format!("  • {}", truncate_chars(r, 26)),
                theme.warn(),
            )));
        }
    }

    if !doc.snippet.trim().is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Snippet", theme.accent())));
        for sline in doc.snippet.lines().take(5) {
            lines.push(Line::from(Span::styled(
                format!("  {}", truncate_chars(sline.trim(), 28)),
                theme.muted(),
            )));
        }
    }

    if show_inbox_hints && doc.status != DocStatus::Approved {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "e:approve  l:link  i:ingest",
            theme.accent(),
        )));
    }

    lines
}

fn render_modal(modal: &Modal, frame: &mut Frame, area: Rect, theme: Theme) {
    match modal {
        Modal::Search { query } => {
            let popup = centered_rect(60, 3, area);
            frame.render_widget(Clear, popup);
            let line = Line::from(vec![
                Span::styled("/", theme.accent()),
                Span::styled(query.as_str(), Style::new().fg(theme.fg)),
                Span::styled("_", theme.accent()),
            ]);
            let block = Block::default()
                .title(Span::styled(
                    " Search (Enter keep / Esc clear) ",
                    theme.accent(),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .border_style(theme.border_focus())
                .style(theme.modal());
            frame.render_widget(Paragraph::new(line).block(block), popup);
        }
        Modal::AddTxn(form) => render_add_modal(form, frame, area, theme),
        Modal::Approve(form) => render_approve_modal(form, frame, area, theme),
        Modal::Link(form) => render_link_modal(form, frame, area, theme),
    }
}

fn render_add_modal(form: &AddTxnForm, frame: &mut Frame, area: Rect, theme: Theme) {
    let popup = centered_rect(64, 13, area);
    frame.render_widget(Clear, popup);

    let fields = [
        ("Date     ", &form.date),
        ("Desc     ", &form.description),
        ("Debit    ", &form.debit),
        ("Credit   ", &form.credit),
        ("Amount   ", &form.amount),
        ("Commodity", &form.commodity),
    ];

    let mut lines = Vec::new();
    for (idx, (label, value)) in fields.iter().enumerate() {
        let focused = idx == form.focused;
        let marker = if focused { "> " } else { "  " };
        let val_style = if focused {
            theme.selected()
        } else {
            Style::new().fg(theme.fg)
        };
        lines.push(Line::from(vec![
            Span::styled(marker, theme.accent()),
            Span::styled(format!("{label}: "), theme.muted()),
            Span::styled(
                format!("{value}{}", if focused { "_" } else { "" }),
                val_style,
            ),
        ]));
    }
    lines.push(Line::from(""));
    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!(
                "Error: {}",
                truncate_chars(err, popup.width.saturating_sub(10) as usize)
            ),
            theme.err().add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Tab/Up/Down: field  Enter: save  Esc: cancel",
            theme.muted(),
        )));
    }

    let block = Block::default()
        .title(Span::styled(" Quick-Add Transaction ", theme.accent()))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border_focus())
        .style(theme.modal());
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_approve_modal(form: &ApproveForm, frame: &mut Frame, area: Rect, theme: Theme) {
    let popup = centered_rect(64, 12, area);
    frame.render_widget(Clear, popup);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Receipt: ", theme.muted()),
            Span::styled(
                truncate_chars(&form.vendor, 26),
                Style::new().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Date   : ", theme.muted()),
            Span::styled(form.date.as_str(), Style::new().fg(theme.fg)),
            Span::styled("   Total: ", theme.muted()),
            Span::styled(form.total.as_str(), theme.info()),
        ]),
        Line::from(vec![
            Span::styled("SHA    : ", theme.muted()),
            Span::styled(truncate_chars(&form.sha256, 24), theme.muted()),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(if form.focused == 0 { "> " } else { "  " }, theme.accent()),
            Span::styled("Debit  : ", theme.muted()),
            Span::styled(
                format!(
                    "{}{}",
                    form.debit_account,
                    if form.focused == 0 { "_" } else { "" }
                ),
                if form.focused == 0 {
                    theme.selected()
                } else {
                    Style::new().fg(theme.fg)
                },
            ),
        ]),
        Line::from(vec![
            Span::styled(if form.focused == 1 { "> " } else { "  " }, theme.accent()),
            Span::styled("Offset : ", theme.muted()),
            Span::styled(
                format!(
                    "{}{}",
                    form.offset_account,
                    if form.focused == 1 { "_" } else { "" }
                ),
                if form.focused == 1 {
                    theme.selected()
                } else {
                    Style::new().fg(theme.fg)
                },
            ),
        ]),
        Line::from(""),
    ];

    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!(
                "Error: {}",
                truncate_chars(err, popup.width.saturating_sub(10) as usize)
            ),
            theme.err().add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Tab: switch  Enter: approve  Esc: cancel",
            theme.muted(),
        )));
    }

    let block = Block::default()
        .title(Span::styled(" Approve Receipt Draft ", theme.accent()))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border_focus())
        .style(theme.modal());
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn render_link_modal(form: &LinkForm, frame: &mut Frame, area: Rect, theme: Theme) {
    let popup = centered_rect(70, 14, area);
    frame.render_widget(Clear, popup);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Anchor: ", theme.muted()),
            Span::styled(
                truncate_chars(&form.anchor_summary, 54),
                Style::new().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
    ];

    if form.manual_mode {
        let (label, val) = match form.origin {
            LinkOrigin::FromReceipt => ("Txn ID ", &form.txn_id),
            LinkOrigin::FromTransaction => ("SHA-256", &form.sha256),
        };
        lines.push(Line::from(vec![
            Span::styled("> ", theme.accent()),
            Span::styled(format!("{label}: "), theme.muted()),
            Span::styled(format!("{val}_"), theme.selected()),
        ]));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Tab: back to list  Enter: link  Esc: cancel",
            theme.muted(),
        )));
    } else if form.candidates.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No link candidates found. Press `m` for manual entry.",
            theme.muted(),
        )));
    } else {
        let sel = form.selected.min(form.candidates.len().saturating_sub(1));
        let (start, end) = sliding_window(sel, form.candidates.len(), 7);
        for (offset, cand) in form.candidates[start..end].iter().enumerate() {
            let abs_idx = start + offset;
            let selected = abs_idx == sel;
            let score_pct = cand.score_bp / 100;
            let line_style = if selected {
                theme.selected()
            } else {
                Style::new().fg(theme.fg)
            };
            let v_style = match cand.verdict.as_str() {
                "match" => theme.ok(),
                "probable" => theme.warn(),
                "possible" => theme.info(),
                _ => theme.muted(),
            };
            lines.push(Line::from(vec![
                Span::styled(if selected { "> " } else { "  " }, theme.accent()),
                Span::styled(format!("[{:<8} {score_pct:>3}%] ", cand.verdict), v_style),
                Span::styled(truncate_chars(&cand.label, 38), line_style),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "j/k: select  m: manual  Enter: link  Esc: cancel",
            theme.muted(),
        )));
    }

    if let Some(err) = &form.error {
        lines.push(Line::from(Span::styled(
            format!(
                "Error: {}",
                truncate_chars(err, popup.width.saturating_sub(10) as usize)
            ),
            theme.err().add_modifier(Modifier::BOLD),
        )));
    }

    let block = Block::default()
        .title(Span::styled(
            " Link Receipt <-> Transaction ",
            theme.accent(),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(theme.border_focus())
        .style(theme.modal());
    frame.render_widget(
        Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false }),
        popup,
    );
}

fn sliding_window(selected: usize, total: usize, window: usize) -> (usize, usize) {
    if total <= window {
        return (0, total);
    }
    let max_start = total.saturating_sub(window);
    let start = selected
        .saturating_sub(window.saturating_sub(1))
        .min(max_start);
    (start, start + window)
}

fn centered_rect(max_width: u16, max_height: u16, area: Rect) -> Rect {
    let width = max_width.min(area.width.saturating_sub(2)).max(10);
    let height = max_height.min(area.height.saturating_sub(2)).max(3);
    let x = area.x + area.width.saturating_sub(width) / 2;
    let y = area.y + area.height.saturating_sub(height) / 2;
    Rect::new(x, y, width, height)
}

/// Computes an integer percentage `0..=100` using pure `i128` arithmetic (no floats).
fn ratio_percent_clamped(numer: Dec128, denom: Dec128) -> u16 {
    if denom.value <= 0 || numer.value <= 0 {
        return 0;
    }
    let max_scale = numer.scale.max(denom.scale);
    let Some(n_rescaled) = numer.rescale(max_scale).ok() else {
        return 0;
    };
    let Some(d_rescaled) = denom.rescale(max_scale).ok() else {
        return 0;
    };
    if d_rescaled.value <= 0 {
        return 0;
    }
    let pct = (n_rescaled.value.saturating_mul(100)) / d_rescaled.value;
    pct.clamp(0, 100) as u16
}

fn render_bar(pct: u16, width: usize) -> String {
    let clamped = pct.min(100) as usize;
    let filled = (clamped * width) / 100;
    let empty = width.saturating_sub(filled);
    let mut out = String::with_capacity(width * 3);
    for _ in 0..filled {
        out.push('█');
    }
    for _ in 0..empty {
        out.push('░');
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    if max_chars <= 1 {
        return "…".to_owned();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn is_top_account(account: &str, root: &str) -> bool {
    account == root
        || account
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with(':'))
}

fn account_style(account: &str, qty: Dec128, theme: Theme) -> Style {
    if is_top_account(account, "Assets") || is_top_account(account, "Liabilities") {
        if qty.value < 0 {
            theme.err()
        } else {
            theme.ok()
        }
    } else if is_top_account(account, "Income") {
        theme.info()
    } else if is_top_account(account, "Expenses") {
        theme.warn()
    } else {
        Style::new().fg(theme.fg)
    }
}
