//! Deterministic, zero-I/O VM lifecycle and cost-control state machine ([`VmSleepMachine`]).
//!
//! The machine models two-stage idle power management for a managed cloud VM:
//!
//! 1. **Display sleep** (default 2 minutes with zero viewers): stops display encoding while the VM
//!    and running agent tasks stay warm.
//! 2. **VM hibernation** (default 15 minutes of true idle): suspends compute only when no active
//!    task, attached viewer, or scheduled pre-wake hold is active. Passive reads and polls do not
//!    reset the idle timers.
//!
//! Every transition is pure: callers pass explicit events and monotonic timestamps (`now`), and
//! execute the returned [`VmCommand`]s (`SleepDisplay`, `SuspendVm`, `ResumeVm`, `KeepWarm`,
//! `EmitNotice`) at the I/O boundary.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{ValidationError, VmSleepError};

/// Default idle interval before a running virtual display goes to sleep (2 minutes).
pub const DEFAULT_DISPLAY_IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// Default true-idle interval before a VM hibernates (15 minutes).
pub const DEFAULT_TRUE_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Default lead time before a scheduled job triggers pre-wake (60 seconds).
pub const DEFAULT_PRE_WAKE_LEAD: Duration = Duration::from_secs(60);

/// Lifecycle state of a managed cloud VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmState {
    /// Initial creation and bootstrap in progress.
    Provisioning,
    /// Compute and display are awake.
    Running,
    /// Compute is awake, while virtual display encoding is suspended.
    DisplayAsleep,
    /// Snapshot or suspend operation is in progress.
    Hibernating,
    /// Compute is suspended; persistent storage remains intact.
    Hibernated,
    /// Resume operation is in progress.
    Waking,
    /// Shutdown and teardown are in progress.
    Stopping,
    /// Terminal state after destruction completes.
    Destroyed,
}

impl VmState {
    /// Stable snake-case state name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Running => "running",
            Self::DisplayAsleep => "display_asleep",
            Self::Hibernating => "hibernating",
            Self::Hibernated => "hibernated",
            Self::Waking => "waking",
            Self::Stopping => "stopping",
            Self::Destroyed => "destroyed",
        }
    }

    /// Whether the state is terminal (`Destroyed`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Destroyed)
    }

    /// Whether the VM is currently ready to run tasks (`Running` or `DisplayAsleep`).
    pub const fn is_awake(self) -> bool {
        matches!(self, Self::Running | Self::DisplayAsleep)
    }

    /// Whether display encoding is currently active.
    pub const fn is_display_active(self) -> bool {
        matches!(self, Self::Running)
    }

    /// Whether active VM compute is consuming runtime billing.
    pub const fn is_billed_compute(self) -> bool {
        !matches!(self, Self::Hibernated | Self::Destroyed)
    }

    /// Legal state transitions enforced by [`VmSleepMachine`].
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Provisioning | Self::Waking,
                Self::Running | Self::Stopping
            ) | (
                Self::Running,
                Self::DisplayAsleep | Self::Hibernating | Self::Stopping
            ) | (
                Self::DisplayAsleep,
                Self::Running | Self::Hibernating | Self::Stopping
            ) | (
                Self::Hibernating,
                Self::Hibernated | Self::Waking | Self::Stopping
            ) | (Self::Hibernated, Self::Waking | Self::Stopping)
                | (Self::Stopping, Self::Destroyed)
        )
    }
}

impl fmt::Display for VmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Timeout and capability configuration for [`VmSleepMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VmSleepConfig {
    /// Idle interval before stopping display encoding when no viewers are attached (default 2 min).
    pub display_idle_timeout: Duration,
    /// True-idle interval before hibernating the VM (default 15 min).
    pub true_idle_timeout: Duration,
    /// How far ahead of a scheduled run the VM should pre-wake (default 60 s).
    pub pre_wake_lead: Duration,
    /// Whether this VM runs a virtual display sidecar.
    pub has_display: bool,
}

impl Default for VmSleepConfig {
    fn default() -> Self {
        Self {
            display_idle_timeout: DEFAULT_DISPLAY_IDLE_TIMEOUT,
            true_idle_timeout: DEFAULT_TRUE_IDLE_TIMEOUT,
            pre_wake_lead: DEFAULT_PRE_WAKE_LEAD,
            has_display: true,
        }
    }
}

impl VmSleepConfig {
    /// Validates timeout ordering and positivity.
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidSleepConfig`] if `true_idle_timeout` is zero, or when
    /// `has_display` is set and `display_idle_timeout` is zero or exceeds `true_idle_timeout`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.true_idle_timeout.is_zero() {
            return Err(ValidationError::InvalidSleepConfig {
                reason: "true_idle_timeout must be greater than zero",
            });
        }
        if self.has_display {
            if self.display_idle_timeout.is_zero() {
                return Err(ValidationError::InvalidSleepConfig {
                    reason: "display_idle_timeout must be greater than zero when has_display is true",
                });
            }
            if self.display_idle_timeout > self.true_idle_timeout {
                return Err(ValidationError::InvalidSleepConfig {
                    reason: "display_idle_timeout must not exceed true_idle_timeout",
                });
            }
        }
        Ok(())
    }
}

/// Classification of incoming activity for idle-timer accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    /// Mutating user or agent work. Resets the VM hibernation timer without waking a sleeping
    /// display.
    Mutating,
    /// Interactive screen input. Resets both timers and wakes a sleeping display.
    DisplayInteraction,
    /// Passive read or status poll. Never resets either idle timer.
    BackgroundPoll,
}

/// Why a VM is waking or queued to wake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WakeReason {
    /// Relay knock arrived for a hibernated VM.
    KnockToWake,
    /// Upcoming scheduled job entered its pre-wake lead window.
    ScheduledPreWake,
    /// An active task or turn began and needs compute.
    ActiveTask,
    /// A live screen viewer attached.
    ViewerAttached,
}

/// Why a VM or its display was kept warm instead of sleeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum KeepWarmReason {
    /// One or more active tasks or turns are still running.
    ActiveTasks {
        /// Number of active tasks.
        count: u32,
    },
    /// At least one live screen viewer is attached.
    ViewerAttached,
    /// A scheduled pre-wake hold window is active.
    ScheduledPreWake,
    /// A knock-to-wake signal refreshed the active window.
    KnockToWake,
    /// Interactive display activity woke or kept the display awake.
    DisplayActivity,
}

/// Operator- or client-facing notice emitted alongside lifecycle transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "notice", rename_all = "snake_case")]
pub enum VmNotice {
    /// The VM is running and ready.
    Ready,
    /// Display encoding paused due to idle timeout.
    DisplayAsleep,
    /// Display encoding resumed.
    DisplayWoke,
    /// VM hibernation started.
    Hibernating,
    /// VM hibernation finished.
    Hibernated,
    /// VM resume started.
    Waking {
        /// What triggered the wake.
        reason: WakeReason,
    },
    /// A wake request arrived during hibernation and will fire as soon as suspension completes.
    WakeQueued {
        /// What requested the wake.
        reason: WakeReason,
    },
    /// A hibernation attempt was deferred by an active guard.
    HibernationDeferred {
        /// Guard preventing hibernation.
        reason: KeepWarmReason,
    },
    /// Shutdown started.
    Stopping,
    /// Destruction finished.
    Destroyed,
}

/// Side-effect command returned by [`VmSleepMachine::handle`] for the caller to execute.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum VmCommand {
    /// Pause virtual display encoding while leaving compute alive.
    SleepDisplay,
    /// Suspend or snapshot the VM to stop active compute billing.
    SuspendVm,
    /// Resume the VM from hibernation.
    ResumeVm {
        /// Why the VM is being resumed.
        reason: WakeReason,
    },
    /// Keep compute (or the display) warm instead of suspending.
    KeepWarm {
        /// Guard or event keeping the VM warm.
        reason: KeepWarmReason,
    },
    /// Emit a structured lifecycle notice.
    EmitNotice(VmNotice),
}

/// Input event driving [`VmSleepMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum VmEvent {
    /// Initial provisioning and bootstrap completed.
    Provisioned,
    /// Activity sample classified by whether it mutates state, touches the display, or merely
    /// polls.
    Activity(ActivityKind),
    /// Monotonic clock tick allowing timeouts and scheduled pre-wakes to fire.
    Tick,
    /// Explicit signal that the display idle timeout expired.
    DisplayIdleTimeout,
    /// Explicit signal that the VM true-idle timeout expired.
    TrueIdleTimeout,
    /// Upcoming scheduled job requiring the VM awake; `None` wakes immediately.
    ScheduledPreWake {
        /// Target job start time (`None` wakes immediately and holds for `pre_wake_lead`).
        wake_for: Option<Duration>,
    },
    /// Inbound relay knock requesting the VM wake up or stay warm.
    KnockToWake,
    /// An active task or turn started on the VM.
    ActiveTaskStarted,
    /// An active task or turn finished on the VM.
    ActiveTaskFinished,
    /// A live screen viewer attached.
    ViewerAttached,
    /// A live screen viewer detached.
    ViewerDetached,
    /// The edge finished executing [`VmCommand::SuspendVm`].
    HibernationCompleted,
    /// The edge finished executing [`VmCommand::ResumeVm`].
    WakeCompleted,
    /// Graceful shutdown and teardown requested.
    Shutdown,
    /// The edge finished destroying the VM.
    DestroyCompleted,
}

impl VmEvent {
    /// Stable snake-case event name used in error reporting.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Provisioned => "provisioned",
            Self::Activity(ActivityKind::Mutating) => "activity_mutating",
            Self::Activity(ActivityKind::DisplayInteraction) => "activity_display_interaction",
            Self::Activity(ActivityKind::BackgroundPoll) => "activity_background_poll",
            Self::Tick => "tick",
            Self::DisplayIdleTimeout => "display_idle_timeout",
            Self::TrueIdleTimeout => "true_idle_timeout",
            Self::ScheduledPreWake { .. } => "scheduled_pre_wake",
            Self::KnockToWake => "knock_to_wake",
            Self::ActiveTaskStarted => "active_task_started",
            Self::ActiveTaskFinished => "active_task_finished",
            Self::ViewerAttached => "viewer_attached",
            Self::ViewerDetached => "viewer_detached",
            Self::HibernationCompleted => "hibernation_completed",
            Self::WakeCompleted => "wake_completed",
            Self::Shutdown => "shutdown",
            Self::DestroyCompleted => "destroy_completed",
        }
    }
}

/// Result of applying one [`VmEvent`] to [`VmSleepMachine`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VmTransition {
    /// State before the event.
    pub previous: VmState,
    /// State after the event.
    pub current: VmState,
    /// Ordered commands the caller must execute.
    pub commands: Vec<VmCommand>,
}

impl VmTransition {
    /// Whether the event changed [`VmState`].
    pub const fn state_changed(&self) -> bool {
        !matches!(
            (self.previous, self.current),
            (VmState::Provisioning, VmState::Provisioning)
                | (VmState::Running, VmState::Running)
                | (VmState::DisplayAsleep, VmState::DisplayAsleep)
                | (VmState::Hibernating, VmState::Hibernating)
                | (VmState::Hibernated, VmState::Hibernated)
                | (VmState::Waking, VmState::Waking)
                | (VmState::Stopping, VmState::Stopping)
                | (VmState::Destroyed, VmState::Destroyed)
        )
    }
}

/// Pure, deterministic lifecycle and cost-control state machine for one managed cloud VM.
///
/// The machine never reads a wall clock or executes I/O. Feed monotonic timestamps from the
/// caller's clock into [`VmSleepMachine::handle`] and execute the returned [`VmCommand`]s at the
/// edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSleepMachine {
    config: VmSleepConfig,
    state: VmState,
    last_now: Duration,
    last_true_activity: Duration,
    last_display_activity: Duration,
    active_tasks: u32,
    active_viewers: u32,
    scheduled_wake_at: Option<Duration>,
    keep_warm_until: Option<Duration>,
    pending_wake: Option<WakeReason>,
}

impl VmSleepMachine {
    /// Creates a machine starting in [`VmState::Provisioning`].
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidSleepConfig`] when `config` fails validation.
    pub fn new(config: VmSleepConfig, created_at: Duration) -> Result<Self, ValidationError> {
        config.validate()?;
        Ok(Self {
            config,
            state: VmState::Provisioning,
            last_now: created_at,
            last_true_activity: created_at,
            last_display_activity: created_at,
            active_tasks: 0,
            active_viewers: 0,
            scheduled_wake_at: None,
            keep_warm_until: None,
            pending_wake: None,
        })
    }

    /// Creates a machine starting directly in [`VmState::Running`].
    ///
    /// # Errors
    ///
    /// [`ValidationError::InvalidSleepConfig`] when `config` fails validation.
    pub fn running(config: VmSleepConfig, started_at: Duration) -> Result<Self, ValidationError> {
        let mut machine = Self::new(config, started_at)?;
        machine.state = VmState::Running;
        Ok(machine)
    }

    /// Current lifecycle state.
    pub const fn state(&self) -> VmState {
        self.state
    }

    /// Sleep timeout configuration.
    pub const fn config(&self) -> &VmSleepConfig {
        &self.config
    }

    /// Number of active tasks or turns currently guarding hibernation.
    pub const fn active_tasks(&self) -> u32 {
        self.active_tasks
    }

    /// Number of live screen viewers currently guarding both display sleep and hibernation.
    pub const fn active_viewers(&self) -> u32 {
        self.active_viewers
    }

    /// Last monotonic timestamp accepted by [`VmSleepMachine::handle`].
    pub const fn last_now(&self) -> Duration {
        self.last_now
    }

    /// Earliest pending scheduled job time waiting for pre-wake, if any.
    pub const fn scheduled_wake_at(&self) -> Option<Duration> {
        self.scheduled_wake_at
    }

    /// Whether the machine may legally enter hibernation at `now`.
    pub fn can_hibernate(&self, now: Duration) -> bool {
        self.state.is_awake() && self.keep_warm_reason(now).is_none()
    }

    /// Next monotonic timestamp when a timer or scheduled pre-wake becomes due, if any.
    pub fn next_deadline(&self, now: Duration) -> Option<Duration> {
        let wake_trigger = self
            .scheduled_wake_at
            .map(|target| target.saturating_sub(self.config.pre_wake_lead).max(now));
        match self.state {
            VmState::Stopping | VmState::Destroyed => None,
            VmState::Provisioning
            | VmState::Hibernating
            | VmState::Hibernated
            | VmState::Waking => wake_trigger,
            VmState::Running | VmState::DisplayAsleep => {
                let mut earliest = wake_trigger;
                if self.state == VmState::Running
                    && self.config.has_display
                    && self.active_viewers == 0
                {
                    let display_due = self
                        .last_display_activity
                        .saturating_add(self.config.display_idle_timeout)
                        .max(now);
                    earliest = Some(earliest.map_or(display_due, |cur| cur.min(display_due)));
                }
                if self.active_tasks == 0 && self.active_viewers == 0 {
                    let idle_due = self
                        .last_true_activity
                        .saturating_add(self.config.true_idle_timeout);
                    let hibernate_due = self
                        .keep_warm_until
                        .filter(|until| *until > now)
                        .map_or(idle_due, |until| idle_due.max(until))
                        .max(now);
                    earliest = Some(earliest.map_or(hibernate_due, |cur| cur.min(hibernate_due)));
                }
                earliest
            }
        }
    }

    /// Applies `event` at monotonic timestamp `now` and returns the transition plus side-effect
    /// commands.
    ///
    /// Every event after [`VmState::Destroyed`] returns [`VmSleepError::AlreadyDestroyed`].
    ///
    /// # Errors
    ///
    /// [`VmSleepError`] if the VM is destroyed, `now` regressed, an active counter would overflow
    /// or underflow, or `event` is invalid in the current state.
    pub fn handle(&mut self, event: VmEvent, now: Duration) -> Result<VmTransition, VmSleepError> {
        if self.state == VmState::Destroyed {
            return Err(VmSleepError::AlreadyDestroyed);
        }
        if now < self.last_now {
            return Err(VmSleepError::ClockRegression {
                previous_ms: duration_ms(self.last_now),
                now_ms: duration_ms(now),
            });
        }

        let previous = self.state;
        let mut commands = Vec::new();

        // Advance clock and keep idle anchors pinned while guards remain active.
        self.last_now = now;
        if self.active_tasks > 0 || self.active_viewers > 0 {
            self.last_true_activity = now;
        }
        if self.active_viewers > 0 {
            self.last_display_activity = now;
        }
        if self.keep_warm_until.is_some_and(|until| now >= until) {
            self.keep_warm_until = None;
        }

        match event {
            VmEvent::Provisioned => self.on_provisioned(now, &mut commands)?,
            VmEvent::Activity(kind) => self.on_activity(kind, now, &mut commands)?,
            VmEvent::Tick => self.on_tick(now, &mut commands),
            VmEvent::DisplayIdleTimeout => self.on_display_idle_timeout(&mut commands),
            VmEvent::TrueIdleTimeout => self.on_true_idle_timeout(now, &mut commands),
            VmEvent::ScheduledPreWake { wake_for } => {
                self.on_scheduled_pre_wake(wake_for, now, &mut commands)?;
            }
            VmEvent::KnockToWake => self.on_knock_to_wake(now, &mut commands)?,
            VmEvent::ActiveTaskStarted => self.on_active_task_started(now, &mut commands)?,
            VmEvent::ActiveTaskFinished => self.on_active_task_finished(now)?,
            VmEvent::ViewerAttached => self.on_viewer_attached(now, &mut commands)?,
            VmEvent::ViewerDetached => self.on_viewer_detached(now)?,
            VmEvent::HibernationCompleted => self.on_hibernation_completed(&mut commands)?,
            VmEvent::WakeCompleted => self.on_wake_completed(now, &mut commands)?,
            VmEvent::Shutdown => self.on_shutdown(&mut commands),
            VmEvent::DestroyCompleted => self.on_destroy_completed(&mut commands)?,
        }

        debug_assert!(
            previous == self.state || previous.can_transition_to(self.state),
            "illegal VM transition {previous} -> {}",
            self.state
        );
        Ok(VmTransition {
            previous,
            current: self.state,
            commands,
        })
    }

    fn keep_warm_reason(&self, now: Duration) -> Option<KeepWarmReason> {
        if self.active_tasks > 0 {
            Some(KeepWarmReason::ActiveTasks {
                count: self.active_tasks,
            })
        } else if self.active_viewers > 0 {
            Some(KeepWarmReason::ViewerAttached)
        } else if self.keep_warm_until.is_some_and(|until| now < until) {
            Some(KeepWarmReason::ScheduledPreWake)
        } else {
            None
        }
    }

    fn queue_or_resume(&mut self, reason: WakeReason, commands: &mut Vec<VmCommand>) {
        match self.state {
            VmState::Hibernated => {
                self.state = VmState::Waking;
                commands.push(VmCommand::ResumeVm { reason });
                commands.push(VmCommand::EmitNotice(VmNotice::Waking { reason }));
            }
            VmState::Hibernating => {
                if self.pending_wake.is_none() {
                    self.pending_wake = Some(reason);
                }
                commands.push(VmCommand::EmitNotice(VmNotice::WakeQueued { reason }));
            }
            _ => {}
        }
    }

    fn begin_hibernation(&mut self, commands: &mut Vec<VmCommand>) {
        if self.state == VmState::Running && self.config.has_display {
            commands.push(VmCommand::SleepDisplay);
        }
        self.state = VmState::Hibernating;
        commands.push(VmCommand::SuspendVm);
        commands.push(VmCommand::EmitNotice(VmNotice::Hibernating));
    }

    fn on_provisioned(
        &mut self,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        if self.state != VmState::Provisioning {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::Provisioned.name(),
            });
        }
        self.state = VmState::Running;
        self.last_true_activity = now;
        self.last_display_activity = now;
        commands.push(VmCommand::EmitNotice(VmNotice::Ready));
        Ok(())
    }

    fn on_activity(
        &mut self,
        kind: ActivityKind,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        match kind {
            ActivityKind::BackgroundPoll => Ok(()),
            ActivityKind::Mutating => {
                if matches!(
                    self.state,
                    VmState::Hibernating | VmState::Hibernated | VmState::Stopping
                ) {
                    return Err(VmSleepError::InvalidTransition {
                        state: self.state,
                        event: VmEvent::Activity(kind).name(),
                    });
                }
                self.last_true_activity = now;
                Ok(())
            }
            ActivityKind::DisplayInteraction => {
                if matches!(
                    self.state,
                    VmState::Hibernating | VmState::Hibernated | VmState::Stopping
                ) {
                    return Err(VmSleepError::InvalidTransition {
                        state: self.state,
                        event: VmEvent::Activity(kind).name(),
                    });
                }
                self.last_true_activity = now;
                self.last_display_activity = now;
                if self.state == VmState::DisplayAsleep {
                    self.state = VmState::Running;
                    commands.push(VmCommand::KeepWarm {
                        reason: KeepWarmReason::DisplayActivity,
                    });
                    commands.push(VmCommand::EmitNotice(VmNotice::DisplayWoke));
                }
                Ok(())
            }
        }
    }

    fn on_tick(&mut self, now: Duration, commands: &mut Vec<VmCommand>) {
        if self.state == VmState::Stopping {
            return;
        }
        let mut fired_pre_wake = false;
        if let Some(target) = self.scheduled_wake_at
            && now >= target.saturating_sub(self.config.pre_wake_lead)
        {
            self.scheduled_wake_at = None;
            let hold_until = target.max(now);
            self.keep_warm_until = Some(
                self.keep_warm_until
                    .map_or(hold_until, |existing| existing.max(hold_until)),
            );
            fired_pre_wake = true;
            if matches!(self.state, VmState::Hibernated | VmState::Hibernating) {
                self.queue_or_resume(WakeReason::ScheduledPreWake, commands);
            } else {
                commands.push(VmCommand::KeepWarm {
                    reason: KeepWarmReason::ScheduledPreWake,
                });
            }
        }

        if fired_pre_wake || !self.state.is_awake() {
            return;
        }
        let idle_elapsed = now.saturating_sub(self.last_true_activity);
        if self.keep_warm_reason(now).is_none() && idle_elapsed >= self.config.true_idle_timeout {
            self.begin_hibernation(commands);
            return;
        }
        if self.state == VmState::Running
            && self.config.has_display
            && self.active_viewers == 0
            && now.saturating_sub(self.last_display_activity) >= self.config.display_idle_timeout
        {
            self.state = VmState::DisplayAsleep;
            commands.push(VmCommand::SleepDisplay);
            commands.push(VmCommand::EmitNotice(VmNotice::DisplayAsleep));
        }
    }

    fn on_display_idle_timeout(&mut self, commands: &mut Vec<VmCommand>) {
        if self.state != VmState::Running || !self.config.has_display {
            return;
        }
        if self.active_viewers > 0 {
            commands.push(VmCommand::KeepWarm {
                reason: KeepWarmReason::ViewerAttached,
            });
            return;
        }
        self.state = VmState::DisplayAsleep;
        commands.push(VmCommand::SleepDisplay);
        commands.push(VmCommand::EmitNotice(VmNotice::DisplayAsleep));
    }

    fn on_true_idle_timeout(&mut self, now: Duration, commands: &mut Vec<VmCommand>) {
        if !self.state.is_awake() {
            return;
        }
        if let Some(reason) = self.keep_warm_reason(now) {
            commands.push(VmCommand::KeepWarm { reason });
            commands.push(VmCommand::EmitNotice(VmNotice::HibernationDeferred {
                reason,
            }));
            return;
        }
        self.begin_hibernation(commands);
    }

    fn on_scheduled_pre_wake(
        &mut self,
        wake_for: Option<Duration>,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        if self.state == VmState::Stopping {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::ScheduledPreWake { wake_for }.name(),
            });
        }
        let (trigger_at, hold_until) = match wake_for {
            None => (now, now.saturating_add(self.config.pre_wake_lead)),
            Some(target) => (
                target.saturating_sub(self.config.pre_wake_lead),
                target.max(now),
            ),
        };
        if now >= trigger_at {
            if self
                .scheduled_wake_at
                .is_some_and(|existing| existing <= hold_until)
            {
                self.scheduled_wake_at = None;
            }
            self.keep_warm_until = Some(
                self.keep_warm_until
                    .map_or(hold_until, |existing| existing.max(hold_until)),
            );
            if matches!(self.state, VmState::Hibernated | VmState::Hibernating) {
                self.queue_or_resume(WakeReason::ScheduledPreWake, commands);
            } else {
                commands.push(VmCommand::KeepWarm {
                    reason: KeepWarmReason::ScheduledPreWake,
                });
            }
        } else if let Some(target) = wake_for {
            self.scheduled_wake_at = Some(
                self.scheduled_wake_at
                    .map_or(target, |existing| existing.min(target)),
            );
        }
        Ok(())
    }

    fn on_knock_to_wake(
        &mut self,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        match self.state {
            VmState::Stopping => Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::KnockToWake.name(),
            }),
            VmState::Hibernated | VmState::Hibernating => {
                self.queue_or_resume(WakeReason::KnockToWake, commands);
                Ok(())
            }
            VmState::Provisioning | VmState::Running | VmState::DisplayAsleep | VmState::Waking => {
                self.last_true_activity = now;
                commands.push(VmCommand::KeepWarm {
                    reason: KeepWarmReason::KnockToWake,
                });
                Ok(())
            }
            VmState::Destroyed => Err(VmSleepError::AlreadyDestroyed),
        }
    }

    fn on_active_task_started(
        &mut self,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        if self.state == VmState::Stopping {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::ActiveTaskStarted.name(),
            });
        }
        let next_count = self
            .active_tasks
            .checked_add(1)
            .ok_or(VmSleepError::CounterOverflow {
                counter: "active_tasks",
            })?;
        self.active_tasks = next_count;
        self.last_true_activity = now;
        if matches!(self.state, VmState::Hibernated | VmState::Hibernating) {
            self.queue_or_resume(WakeReason::ActiveTask, commands);
        } else {
            commands.push(VmCommand::KeepWarm {
                reason: KeepWarmReason::ActiveTasks { count: next_count },
            });
        }
        Ok(())
    }

    fn on_active_task_finished(&mut self, now: Duration) -> Result<(), VmSleepError> {
        let next_count =
            self.active_tasks
                .checked_sub(1)
                .ok_or(VmSleepError::CounterUnderflow {
                    counter: "active_tasks",
                })?;
        self.active_tasks = next_count;
        if next_count == 0 {
            self.last_true_activity = now;
        }
        Ok(())
    }

    fn on_viewer_attached(
        &mut self,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        if self.state == VmState::Stopping {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::ViewerAttached.name(),
            });
        }
        let next_count =
            self.active_viewers
                .checked_add(1)
                .ok_or(VmSleepError::CounterOverflow {
                    counter: "active_viewers",
                })?;
        self.active_viewers = next_count;
        self.last_true_activity = now;
        self.last_display_activity = now;
        match self.state {
            VmState::DisplayAsleep => {
                self.state = VmState::Running;
                commands.push(VmCommand::KeepWarm {
                    reason: KeepWarmReason::ViewerAttached,
                });
                commands.push(VmCommand::EmitNotice(VmNotice::DisplayWoke));
            }
            VmState::Hibernated | VmState::Hibernating => {
                self.queue_or_resume(WakeReason::ViewerAttached, commands);
            }
            _ => commands.push(VmCommand::KeepWarm {
                reason: KeepWarmReason::ViewerAttached,
            }),
        }
        Ok(())
    }

    fn on_viewer_detached(&mut self, now: Duration) -> Result<(), VmSleepError> {
        let next_count =
            self.active_viewers
                .checked_sub(1)
                .ok_or(VmSleepError::CounterUnderflow {
                    counter: "active_viewers",
                })?;
        self.active_viewers = next_count;
        self.last_display_activity = now;
        self.last_true_activity = now;
        Ok(())
    }

    fn on_hibernation_completed(
        &mut self,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        if self.state != VmState::Hibernating {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::HibernationCompleted.name(),
            });
        }
        commands.push(VmCommand::EmitNotice(VmNotice::Hibernated));
        if let Some(reason) = self.pending_wake.take() {
            self.state = VmState::Waking;
            commands.push(VmCommand::ResumeVm { reason });
            commands.push(VmCommand::EmitNotice(VmNotice::Waking { reason }));
        } else {
            self.state = VmState::Hibernated;
        }
        Ok(())
    }

    fn on_wake_completed(
        &mut self,
        now: Duration,
        commands: &mut Vec<VmCommand>,
    ) -> Result<(), VmSleepError> {
        if self.state != VmState::Waking {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::WakeCompleted.name(),
            });
        }
        self.state = VmState::Running;
        self.last_true_activity = now;
        self.last_display_activity = now;
        commands.push(VmCommand::EmitNotice(VmNotice::Ready));
        Ok(())
    }

    fn on_shutdown(&mut self, commands: &mut Vec<VmCommand>) {
        if self.state == VmState::Stopping {
            return;
        }
        self.pending_wake = None;
        self.scheduled_wake_at = None;
        self.keep_warm_until = None;
        if self.state == VmState::Running && self.config.has_display {
            commands.push(VmCommand::SleepDisplay);
        }
        self.state = VmState::Stopping;
        commands.push(VmCommand::EmitNotice(VmNotice::Stopping));
    }

    fn on_destroy_completed(&mut self, commands: &mut Vec<VmCommand>) -> Result<(), VmSleepError> {
        if self.state != VmState::Stopping {
            return Err(VmSleepError::InvalidTransition {
                state: self.state,
                event: VmEvent::DestroyCompleted.name(),
            });
        }
        self.active_tasks = 0;
        self.active_viewers = 0;
        self.pending_wake = None;
        self.scheduled_wake_at = None;
        self.keep_warm_until = None;
        self.state = VmState::Destroyed;
        commands.push(VmCommand::EmitNotice(VmNotice::Destroyed));
        Ok(())
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
