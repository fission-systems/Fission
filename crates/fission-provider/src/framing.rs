//! Reading a provider's output: one JSON object per line, within caps.

use std::io::BufRead;
use std::sync::mpsc::SyncSender;

/// What the reader thread hands to the session.
pub(crate) enum Incoming {
    /// One line, without its newline.
    Frame(Vec<u8>),
    /// A line longer than the frame cap.
    Oversized,
    /// More bytes than the session budget.
    BudgetExceeded,
    /// End of output, or a read error.
    Closed(Option<String>),
}

/// Forward lines until the output ends, a cap is passed or the session is
/// gone. The channel is bounded, so a provider that floods a session nobody is
/// reading blocks instead of filling memory.
pub(crate) fn read_frames(
    mut output: impl BufRead,
    max_frame: usize,
    budget: u64,
    session: &SyncSender<Incoming>,
) {
    let mut line = Vec::new();
    let mut total = 0u64;
    loop {
        let available = match output.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                let _ = session.send(Incoming::Closed(Some(error.to_string())));
                return;
            }
        };
        if available.is_empty() {
            let _ = session.send(Incoming::Closed(None));
            return;
        }
        let newline = available.iter().position(|&byte| byte == b'\n');
        let take = newline.unwrap_or(available.len());
        let consumed = newline.map_or(take, |at| at + 1);
        total = total.saturating_add(consumed as u64);
        if total > budget {
            let _ = session.send(Incoming::BudgetExceeded);
            return;
        }
        // The newline counts towards the frame.
        if line.len() + take >= max_frame {
            let _ = session.send(Incoming::Oversized);
            return;
        }
        line.extend_from_slice(&available[..take]);
        output.consume(consumed);
        if newline.is_some()
            && session
                .send(Incoming::Frame(std::mem::take(&mut line)))
                .is_err()
        {
            return;
        }
    }
}
