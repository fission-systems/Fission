//! Events and timers of the UEFI boot services (UEFI 2.70 §7.1).
//!
//! An event is signaled by `SignalEvent`, by its timer, or by the firmware
//! (`ExitBootServices`, `SetVirtualAddressMap`), and polled by `CheckEvent` and
//! `WaitForEvent`. Timers run on the machine's time, which `WaitForEvent`
//! advances to the next one that is due.
//!
//! **Notification functions are not called**: the firmware runs no guest code
//! of its own accord. An event may have one, but a call after which the
//! function would have to run is [`EventError::Notify`], which stops the run. A
//! timer cannot be set on an event that notifies when it is signaled: the
//! function would be due between two instructions of the guest. Nor on one in a
//! group, whose other events may notify.

use std::collections::BTreeMap;

use crate::system::boot::uefi_services::{
    EFI_INVALID_PARAMETER, EFI_NOT_READY, EFI_OUT_OF_RESOURCES, EFI_UNSUPPORTED,
};

/// Event types (UEFI 2.70 §7.1, `CreateEvent`).
pub const EVT_TIMER: u32 = 0x8000_0000;
pub const EVT_RUNTIME: u32 = 0x4000_0000;
pub const EVT_NOTIFY_WAIT: u32 = 0x0000_0100;
pub const EVT_NOTIFY_SIGNAL: u32 = 0x0000_0200;
pub const EVT_SIGNAL_EXIT_BOOT_SERVICES: u32 = 0x0000_0201;
pub const EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE: u32 = 0x6000_0202;

/// `EFI_EVENT_GROUP_EXIT_BOOT_SERVICES` (`27ABF055-B1B8-4C26-8048-748F37BAA2DF`).
pub const EFI_EVENT_GROUP_EXIT_BOOT_SERVICES: [u8; 16] = [
    0x55, 0xF0, 0xAB, 0x27, 0xB8, 0xB1, 0x26, 0x4C, 0x80, 0x48, 0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF,
];
/// `EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE` (`13FA7698-C831-49C7-87EA-8F43FCC25196`).
pub const EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE: [u8; 16] = [
    0x98, 0x76, 0xFA, 0x13, 0x31, 0xC8, 0xC7, 0x49, 0x87, 0xEA, 0x8F, 0x43, 0xFC, 0xC2, 0x51, 0x96,
];
/// `EFI_EVENT_GROUP_MEMORY_MAP_CHANGE` (`78BEE926-692F-48FD-9EDB-01422EF0D7AB`).
const EFI_EVENT_GROUP_MEMORY_MAP_CHANGE: [u8; 16] = [
    0x26, 0xE9, 0xBE, 0x78, 0x2F, 0x69, 0xFD, 0x48, 0x9E, 0xDB, 0x01, 0x42, 0x2E, 0xF0, 0xD7, 0xAB,
];

pub(super) const TPL_APPLICATION: u64 = 4;
const TPL_HIGH_LEVEL: u64 = 31;

/// Nanoseconds in the unit of `SetTimer`.
const TIMER_UNIT: u64 = 100;
/// The period of a periodic timer that asks for "every timer tick". The
/// firmware has no tick of its own; 10 ms is the one of EDK II.
const TIMER_TICK: u64 = 10_000_000;

/// `EFI_EVENT` values: no address of RAM, and no other handle.
const FIRST_EVENT: u64 = 0xE7E4_7000_0000_0000;
/// `EFI_SIMPLE_TEXT_INPUT_PROTOCOL.WaitForKey`.
pub(super) const KEY_EVENT: u64 = FIRST_EVENT;
/// More events than any boot loader has, few enough for the host.
pub(super) const MAX_EVENTS: usize = 4096;

/// Why a call did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EventError {
    /// The guest gets an `EFI_STATUS`.
    Status(u64),
    /// The notification function at `function` is due.
    Notify { function: u64 },
    /// `WaitForEvent` with nothing left that could signal an event.
    WaitsForever,
}

impl From<u64> for EventError {
    fn from(status: u64) -> Self {
        Self::Status(status)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Timer {
    /// Machine time in nanoseconds.
    deadline: u64,
    period: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Event {
    event_type: u32,
    /// `None` if the type has none.
    notify: Option<u64>,
    group: Option<[u8; 16]>,
    signaled: bool,
    timer: Option<Timer>,
}

/// What `CreateEvent` and `CreateEventEx` are called with.
#[derive(Clone, Copy, Debug)]
pub(super) struct NewEvent {
    pub event_type: u32,
    pub notify_tpl: u64,
    pub notify_function: u64,
    pub group: Option<[u8; 16]>,
}

/// The events of one firmware.
#[derive(Debug)]
pub(super) struct Events {
    events: BTreeMap<u64, Event>,
    next: u64,
}

impl Default for Events {
    fn default() -> Self {
        Self {
            events: BTreeMap::new(),
            next: KEY_EVENT + 0x10,
        }
    }
}

impl Events {
    pub fn create(&mut self, new: NewEvent) -> Result<u64, u64> {
        const TYPES: [u32; 8] = [
            0,
            EVT_TIMER,
            EVT_NOTIFY_WAIT,
            EVT_NOTIFY_SIGNAL,
            EVT_TIMER | EVT_NOTIFY_WAIT,
            EVT_TIMER | EVT_NOTIFY_SIGNAL,
            EVT_SIGNAL_EXIT_BOOT_SERVICES,
            EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE,
        ];
        let NewEvent {
            event_type,
            notify_tpl,
            notify_function,
            group,
        } = new;
        // `EVT_RUNTIME` asks for memory the operating system keeps mapped.
        let known =
            TYPES.contains(&event_type) || TYPES[..6].contains(&(event_type & !EVT_RUNTIME));
        let by_firmware = matches!(
            event_type,
            EVT_SIGNAL_EXIT_BOOT_SERVICES | EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE
        );
        // The types the firmware signals are what the group names replace.
        if !known || (by_firmware && group.is_some()) {
            return Err(EFI_INVALID_PARAMETER);
        }
        let notifies = event_type & (EVT_NOTIFY_WAIT | EVT_NOTIFY_SIGNAL) != 0;
        let callable =
            notify_function != 0 && (TPL_APPLICATION + 1..TPL_HIGH_LEVEL).contains(&notify_tpl);
        if notifies && !callable {
            return Err(EFI_INVALID_PARAMETER);
        }
        // Nothing here signals this group.
        if group == Some(EFI_EVENT_GROUP_MEMORY_MAP_CHANGE) {
            return Err(EFI_UNSUPPORTED);
        }
        if self.events.len() >= MAX_EVENTS {
            return Err(EFI_OUT_OF_RESOURCES);
        }
        let handle = self.next;
        self.next += 0x10;
        self.events.insert(
            handle,
            Event {
                event_type,
                notify: notifies.then_some(notify_function),
                group: match event_type {
                    EVT_SIGNAL_EXIT_BOOT_SERVICES => Some(EFI_EVENT_GROUP_EXIT_BOOT_SERVICES),
                    EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE => {
                        Some(EFI_EVENT_GROUP_VIRTUAL_ADDRESS_CHANGE)
                    }
                    _ => group,
                },
                signaled: false,
                timer: None,
            },
        );
        Ok(handle)
    }

    pub fn close(&mut self, event: u64) -> Result<(), u64> {
        self.events
            .remove(&event)
            .map(drop)
            .ok_or(EFI_INVALID_PARAMETER)
    }

    /// `SetTimer` at machine time `now`: `trigger_time` is in units of 100 ns.
    pub fn set_timer(
        &mut self,
        event: u64,
        timer_type: u32,
        trigger_time: u64,
        now: u64,
    ) -> Result<(), u64> {
        self.expire(now);
        let event = self.events.get_mut(&event).ok_or(EFI_INVALID_PARAMETER)?;
        if event.event_type & EVT_TIMER == 0 {
            return Err(EFI_INVALID_PARAMETER);
        }
        let delay = trigger_time.saturating_mul(TIMER_UNIT);
        let (delay, period) = match timer_type {
            0 => {
                event.timer = None;
                return Ok(());
            }
            1 if delay == 0 => (TIMER_TICK, Some(TIMER_TICK)),
            1 => (delay, Some(delay)),
            2 => (delay, None),
            _ => return Err(EFI_INVALID_PARAMETER),
        };
        if event.event_type & EVT_NOTIFY_SIGNAL != 0 || event.group.is_some() {
            return Err(EFI_UNSUPPORTED);
        }
        event.timer = Some(Timer {
            deadline: now.saturating_add(delay),
            period,
        });
        Ok(())
    }

    /// Signal the events whose timers are due.
    fn expire(&mut self, now: u64) {
        for event in self.events.values_mut() {
            let Some(timer) = &mut event.timer else {
                continue;
            };
            if timer.deadline > now {
                continue;
            }
            event.signaled = true;
            match timer.period {
                None => event.timer = None,
                // The periods that passed unseen signaled an event that was
                // signaled already.
                Some(period) => {
                    let late = (now - timer.deadline) % period;
                    timer.deadline = now.saturating_add(period - late);
                }
            }
        }
    }

    /// `SignalEvent`, which signals the whole group the event is in.
    pub fn signal(&mut self, event: u64) -> Result<(), EventError> {
        let group = self.events.get(&event).ok_or(EFI_INVALID_PARAMETER)?.group;
        match group {
            Some(group) => self.signal_group(&group),
            None => self.signal_where(|handle, _| handle == event),
        }
    }

    /// Signal every event of `group`.
    pub fn signal_group(&mut self, group: &[u8; 16]) -> Result<(), EventError> {
        self.signal_where(|_, event| event.group.as_ref() == Some(group))
    }

    fn signal_where(&mut self, chosen: impl Fn(u64, &Event) -> bool) -> Result<(), EventError> {
        for (_, event) in self.events.iter_mut().filter(|(at, e)| chosen(**at, e)) {
            if event.event_type & EVT_NOTIFY_SIGNAL != 0
                && let Some(function) = event.notify
            {
                return Err(EventError::Notify { function });
            }
            event.signaled = true;
        }
        Ok(())
    }

    /// `CheckEvent` at machine time `now`: whether the event was signaled, which
    /// it no longer is afterwards.
    pub fn check(&mut self, handle: u64, now: u64, key_ready: bool) -> Result<(), EventError> {
        if handle == KEY_EVENT {
            return if key_ready {
                Ok(())
            } else {
                Err(EFI_NOT_READY.into())
            };
        }
        self.expire(now);
        let event = self.events.get_mut(&handle).ok_or(EFI_INVALID_PARAMETER)?;
        if event.event_type & EVT_NOTIFY_SIGNAL != 0 {
            return Err(EFI_INVALID_PARAMETER.into());
        }
        if std::mem::take(&mut event.signaled) {
            return Ok(());
        }
        // Its function gets the chance to signal it.
        match event.notify {
            Some(function) => Err(EventError::Notify { function }),
            None => Err(EFI_NOT_READY.into()),
        }
    }

    /// When the first of `handles` is signaled by its timer, if one is set.
    pub fn next_deadline(&self, handles: &[u64]) -> Option<u64> {
        handles
            .iter()
            .filter_map(|handle| Some(self.events.get(handle)?.timer?.deadline))
            .min()
    }

    /// Whether `event` is signaled; `None` if there is no such event.
    pub fn is_signaled(&self, event: u64) -> Option<bool> {
        self.events.get(&event).map(|event| event.signaled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FUNCTION: u64 = 0x10_1000;

    fn event(event_type: u32) -> NewEvent {
        NewEvent {
            event_type,
            notify_tpl: 8,
            notify_function: 0,
            group: None,
        }
    }

    #[test]
    fn a_periodic_timer_signals_once_per_period_however_late_it_is_seen() {
        let mut events = Events::default();
        let timer = events.create(event(EVT_TIMER)).unwrap();
        // 1 ms from 500 ns on.
        events.set_timer(timer, 1, 10_000, 500).unwrap();
        let mut signaled_at = Vec::new();
        for now in (0..10_000_000).step_by(100_000) {
            if events.check(timer, now, false).is_ok() {
                signaled_at.push(now);
            }
        }
        let expected: Vec<u64> = (1..10).map(|n| n * 1_000_000 + 100_000).collect();
        assert_eq!(signaled_at, expected);
        // Three periods missed are one signal, and the fourth is on time.
        assert_eq!(events.check(timer, 13_100_000, false), Ok(()));
        assert_eq!(events.next_deadline(&[timer]), Some(14_000_500));
    }

    #[test]
    fn types_and_notification_functions_are_checked() {
        let mut events = Events::default();
        for (event_type, notify_function) in [
            (EVT_NOTIFY_SIGNAL | EVT_NOTIFY_WAIT, FUNCTION),
            (EVT_TIMER | EVT_SIGNAL_EXIT_BOOT_SERVICES, FUNCTION),
            (1, FUNCTION),
            (0x1000_0000, FUNCTION),
            (EVT_NOTIFY_SIGNAL, 0),
            (EVT_NOTIFY_WAIT, 0),
            (EVT_SIGNAL_EXIT_BOOT_SERVICES, 0),
        ] {
            let new = NewEvent {
                notify_function,
                ..event(event_type)
            };
            assert_eq!(
                events.create(new),
                Err(EFI_INVALID_PARAMETER),
                "type 0x{event_type:X}"
            );
        }
        for (notify_tpl, result) in [(4, false), (5, true), (8, true), (30, true), (31, false)] {
            let new = NewEvent {
                notify_tpl,
                notify_function: FUNCTION,
                ..event(EVT_NOTIFY_SIGNAL)
            };
            assert_eq!(events.create(new).is_ok(), result, "TPL {notify_tpl}");
        }
        let mut grouped = event(0);
        grouped.group = Some(EFI_EVENT_GROUP_MEMORY_MAP_CHANGE);
        assert_eq!(events.create(grouped), Err(EFI_UNSUPPORTED));
    }

    #[test]
    fn a_due_notification_function_is_never_skipped() {
        let mut events = Events::default();
        let mut create = |event_type| {
            events
                .create(NewEvent {
                    notify_function: FUNCTION,
                    ..event(event_type)
                })
                .unwrap()
        };
        let on_signal = create(EVT_TIMER | EVT_NOTIFY_SIGNAL);
        let on_wait = create(EVT_NOTIFY_WAIT);
        let on_exit = create(EVT_SIGNAL_EXIT_BOOT_SERVICES);
        let due = Err(EventError::Notify { function: FUNCTION });
        assert_eq!(events.signal(on_signal), due);
        assert_eq!(events.check(on_wait, 0, false), due);
        assert_eq!(events.signal(on_exit), due);
        assert_eq!(
            events.signal_group(&EFI_EVENT_GROUP_EXIT_BOOT_SERVICES),
            due
        );
        assert_eq!(events.set_timer(on_signal, 2, 0, 0), Err(EFI_UNSUPPORTED));
        // A signal that is already there needs no function.
        assert_eq!(events.signal(on_wait), Ok(()));
        assert_eq!(events.check(on_wait, 0, false), Ok(()));
    }

    #[test]
    fn a_signal_reaches_every_event_of_the_group() {
        let mut events = Events::default();
        let mut create = |group| events.create(NewEvent { group, ..event(0) }).unwrap();
        let (first, second) = (create(Some([1; 16])), create(Some([1; 16])));
        let (other, alone) = (create(Some([2; 16])), create(None));
        events.signal(first).unwrap();
        let signaled = |events: &Events| {
            [first, second, other, alone].map(|event| events.is_signaled(event).unwrap())
        };
        assert_eq!(signaled(&events), [true, true, false, false]);
        events.signal(alone).unwrap();
        assert_eq!(signaled(&events), [true, true, false, true]);

        // A timer would have to signal the group too.
        let mut grouped = event(EVT_TIMER);
        grouped.group = Some([1; 16]);
        let grouped = events.create(grouped).unwrap();
        assert_eq!(events.set_timer(grouped, 2, 0, 0), Err(EFI_UNSUPPORTED));
    }

    #[test]
    fn a_guest_cannot_create_events_without_end() {
        let mut events = Events::default();
        for _ in 0..MAX_EVENTS {
            events.create(event(0)).unwrap();
        }
        assert_eq!(events.create(event(0)), Err(EFI_OUT_OF_RESOURCES));
    }
}
