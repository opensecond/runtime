//! State-transition and edge-execution tests for `VmSleepMachine`.
#![allow(clippy::unwrap_used, reason = "a failed unwrap is a failed test")]

use std::time::Duration;

use opensecond_provisioner::fake::{FakeProvider, ProviderCall, block_on};
use opensecond_provisioner::{
    ActivityKind, DEFAULT_DISPLAY_IDLE_TIMEOUT, DEFAULT_PRE_WAKE_LEAD, DEFAULT_TRUE_IDLE_TIMEOUT,
    KeepWarmReason, ProviderKind, ValidationError, VmCommand, VmEvent, VmNotice, VmPowerControl,
    VmSleepConfig, VmSleepError, VmSleepMachine, VmState, WakeReason,
};

const fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

const fn mins(m: u64) -> Duration {
    Duration::from_secs(m * 60)
}

#[test]
fn defaults_and_config_validation() {
    let cfg = VmSleepConfig::default();
    assert_eq!(cfg.display_idle_timeout, secs(120));
    assert_eq!(cfg.true_idle_timeout, secs(900));
    assert_eq!(cfg.pre_wake_lead, secs(60));
    assert_eq!(cfg.display_idle_timeout, DEFAULT_DISPLAY_IDLE_TIMEOUT);
    assert_eq!(cfg.true_idle_timeout, DEFAULT_TRUE_IDLE_TIMEOUT);
    assert_eq!(cfg.pre_wake_lead, DEFAULT_PRE_WAKE_LEAD);
    assert!(cfg.has_display);
    cfg.validate().unwrap();

    let zero_true = VmSleepConfig {
        true_idle_timeout: Duration::ZERO,
        ..cfg
    };
    assert!(matches!(
        VmSleepMachine::new(zero_true, Duration::ZERO),
        Err(ValidationError::InvalidSleepConfig { .. })
    ));

    let zero_display = VmSleepConfig {
        display_idle_timeout: Duration::ZERO,
        ..cfg
    };
    assert!(matches!(
        VmSleepMachine::new(zero_display, Duration::ZERO),
        Err(ValidationError::InvalidSleepConfig { .. })
    ));

    let inverted = VmSleepConfig {
        display_idle_timeout: mins(20),
        true_idle_timeout: mins(15),
        ..cfg
    };
    assert!(matches!(
        VmSleepMachine::new(inverted, Duration::ZERO),
        Err(ValidationError::InvalidSleepConfig { .. })
    ));

    // When headless, display_idle_timeout is ignored.
    let headless = VmSleepConfig {
        display_idle_timeout: Duration::ZERO,
        has_display: false,
        ..cfg
    };
    headless.validate().unwrap();
}

#[test]
fn full_lifecycle_walks_all_eight_states() {
    let mut vm = VmSleepMachine::new(VmSleepConfig::default(), secs(0)).unwrap();
    assert_eq!(vm.state(), VmState::Provisioning);
    assert!(vm.state().is_billed_compute());
    assert!(!vm.state().is_awake());

    let t = vm.handle(VmEvent::Provisioned, secs(10)).unwrap();
    assert_eq!(t.current, VmState::Running);
    assert!(t.state_changed());
    assert_eq!(t.commands, vec![VmCommand::EmitNotice(VmNotice::Ready)]);
    assert!(vm.state().is_display_active());

    let t = vm.handle(VmEvent::Tick, secs(130)).unwrap();
    assert_eq!(t.current, VmState::DisplayAsleep);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::SleepDisplay,
            VmCommand::EmitNotice(VmNotice::DisplayAsleep),
        ]
    );
    assert!(vm.state().is_awake());
    assert!(!vm.state().is_display_active());

    let t = vm.handle(VmEvent::Tick, secs(910)).unwrap();
    assert_eq!(t.current, VmState::Hibernating);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::SuspendVm,
            VmCommand::EmitNotice(VmNotice::Hibernating),
        ]
    );

    let t = vm.handle(VmEvent::HibernationCompleted, secs(915)).unwrap();
    assert_eq!(t.current, VmState::Hibernated);
    assert!(!vm.state().is_billed_compute());
    assert_eq!(
        t.commands,
        vec![VmCommand::EmitNotice(VmNotice::Hibernated)]
    );

    let t = vm.handle(VmEvent::KnockToWake, secs(1200)).unwrap();
    assert_eq!(t.current, VmState::Waking);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::ResumeVm {
                reason: WakeReason::KnockToWake
            },
            VmCommand::EmitNotice(VmNotice::Waking {
                reason: WakeReason::KnockToWake
            }),
        ]
    );

    let t = vm.handle(VmEvent::WakeCompleted, secs(1201)).unwrap();
    assert_eq!(t.current, VmState::Running);
    assert_eq!(t.commands, vec![VmCommand::EmitNotice(VmNotice::Ready)]);

    let t = vm.handle(VmEvent::Shutdown, secs(1210)).unwrap();
    assert_eq!(t.current, VmState::Stopping);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::SleepDisplay,
            VmCommand::EmitNotice(VmNotice::Stopping),
        ]
    );

    let t = vm.handle(VmEvent::DestroyCompleted, secs(1215)).unwrap();
    assert_eq!(t.current, VmState::Destroyed);
    assert!(vm.state().is_terminal());
    assert!(!vm.state().is_billed_compute());
    assert_eq!(t.commands, vec![VmCommand::EmitNotice(VmNotice::Destroyed)]);
}

#[test]
fn display_sleep_and_hibernation_respect_exact_boundaries_and_large_ticks() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    assert_eq!(vm.next_deadline(secs(0)), Some(mins(2)));

    assert_eq!(
        vm.handle(VmEvent::Tick, secs(119)).unwrap().current,
        VmState::Running
    );
    let t = vm.handle(VmEvent::Tick, secs(120)).unwrap();
    assert_eq!(t.current, VmState::DisplayAsleep);
    assert_eq!(vm.next_deadline(secs(120)), Some(mins(15)));

    assert_eq!(
        vm.handle(VmEvent::Tick, secs(899)).unwrap().current,
        VmState::DisplayAsleep
    );
    let t = vm.handle(VmEvent::Tick, secs(900)).unwrap();
    assert_eq!(t.current, VmState::Hibernating);

    // Jumping past both timeouts in one Tick sleeps display first and suspends the VM.
    let mut jumped = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    let t = jumped.handle(VmEvent::Tick, mins(20)).unwrap();
    assert_eq!(t.current, VmState::Hibernating);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::SleepDisplay,
            VmCommand::SuspendVm,
            VmCommand::EmitNotice(VmNotice::Hibernating),
        ]
    );
}

#[test]
fn active_tasks_block_hibernation_while_allowing_display_sleep() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();

    vm.handle(VmEvent::ActiveTaskStarted, secs(10)).unwrap();
    vm.handle(VmEvent::ActiveTaskStarted, secs(20)).unwrap();
    assert_eq!(vm.active_tasks(), 2);
    assert!(!vm.can_hibernate(mins(5)));

    // Display still sleeps at 2 min with zero viewers.
    let t = vm.handle(VmEvent::Tick, secs(120)).unwrap();
    assert_eq!(t.current, VmState::DisplayAsleep);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::SleepDisplay,
            VmCommand::EmitNotice(VmNotice::DisplayAsleep)
        ]
    );

    // Even past 15 min, active tasks prevent hibernation (both on Tick and explicit TrueIdleTimeout).
    let t = vm.handle(VmEvent::Tick, mins(30)).unwrap();
    assert_eq!(t.current, VmState::DisplayAsleep);
    assert_eq!(t.commands, Vec::<VmCommand>::new());

    let t = vm.handle(VmEvent::TrueIdleTimeout, mins(31)).unwrap();
    assert_eq!(t.current, VmState::DisplayAsleep);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::KeepWarm {
                reason: KeepWarmReason::ActiveTasks { count: 2 }
            },
            VmCommand::EmitNotice(VmNotice::HibernationDeferred {
                reason: KeepWarmReason::ActiveTasks { count: 2 }
            }),
        ]
    );

    // Finishing only one task still keeps hibernation blocked.
    vm.handle(VmEvent::ActiveTaskFinished, mins(32)).unwrap();
    assert_eq!(vm.active_tasks(), 1);
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(60)).unwrap().current,
        VmState::DisplayAsleep
    );

    // Finishing the final task starts a fresh 15-minute countdown.
    vm.handle(VmEvent::ActiveTaskFinished, mins(61)).unwrap();
    assert_eq!(vm.active_tasks(), 0);
    assert!(vm.can_hibernate(mins(61)));
    assert_eq!(vm.next_deadline(mins(61)), Some(mins(76)));
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(75)).unwrap().current,
        VmState::DisplayAsleep
    );
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(76)).unwrap().current,
        VmState::Hibernating
    );
}

#[test]
fn attached_viewers_guard_display_and_vm_and_wake_when_attaching() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    vm.handle(VmEvent::ViewerAttached, secs(5)).unwrap();
    vm.handle(VmEvent::ViewerAttached, secs(10)).unwrap();
    assert_eq!(vm.active_viewers(), 2);

    // Neither display sleep nor VM hibernation fires while viewers remain attached.
    let t = vm.handle(VmEvent::Tick, mins(30)).unwrap();
    assert_eq!(t.current, VmState::Running);
    assert_eq!(t.commands, Vec::<VmCommand>::new());

    let t = vm.handle(VmEvent::DisplayIdleTimeout, mins(30)).unwrap();
    assert_eq!(
        t.commands,
        vec![VmCommand::KeepWarm {
            reason: KeepWarmReason::ViewerAttached
        }]
    );
    let t = vm.handle(VmEvent::TrueIdleTimeout, mins(30)).unwrap();
    assert_eq!(
        t.commands,
        vec![
            VmCommand::KeepWarm {
                reason: KeepWarmReason::ViewerAttached
            },
            VmCommand::EmitNotice(VmNotice::HibernationDeferred {
                reason: KeepWarmReason::ViewerAttached
            }),
        ]
    );

    // Detaching one viewer leaves the second guarding.
    vm.handle(VmEvent::ViewerDetached, mins(31)).unwrap();
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(60)).unwrap().current,
        VmState::Running
    );

    // Detaching the last viewer restarts both timers fresh.
    vm.handle(VmEvent::ViewerDetached, mins(61)).unwrap();
    assert_eq!(vm.next_deadline(mins(61)), Some(mins(63)));
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(63)).unwrap().current,
        VmState::DisplayAsleep
    );

    // Attaching a viewer wakes a sleeping display immediately.
    let t = vm.handle(VmEvent::ViewerAttached, mins(64)).unwrap();
    assert_eq!(t.current, VmState::Running);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::KeepWarm {
                reason: KeepWarmReason::ViewerAttached
            },
            VmCommand::EmitNotice(VmNotice::DisplayWoke),
        ]
    );
}

#[test]
fn true_activity_ignores_background_polls_and_mutating_keeps_display_asleep() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();

    // Background polls never reset either timer.
    vm.handle(VmEvent::Activity(ActivityKind::BackgroundPoll), secs(100))
        .unwrap();
    assert_eq!(
        vm.handle(VmEvent::Tick, secs(120)).unwrap().current,
        VmState::DisplayAsleep
    );
    vm.handle(VmEvent::Activity(ActivityKind::BackgroundPoll), mins(14))
        .unwrap();
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(15)).unwrap().current,
        VmState::Hibernating
    );

    // Mutating activity resets the VM timer without waking the sleeping display.
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    vm.handle(VmEvent::Tick, mins(2)).unwrap();
    let t = vm
        .handle(VmEvent::Activity(ActivityKind::Mutating), mins(10))
        .unwrap();
    assert_eq!(t.current, VmState::DisplayAsleep);
    assert_eq!(t.commands, Vec::<VmCommand>::new());
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(24)).unwrap().current,
        VmState::DisplayAsleep
    );
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(25)).unwrap().current,
        VmState::Hibernating
    );

    // Display interaction wakes a sleeping display and resets both timers.
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    vm.handle(VmEvent::Tick, mins(2)).unwrap();
    let t = vm
        .handle(VmEvent::Activity(ActivityKind::DisplayInteraction), mins(3))
        .unwrap();
    assert_eq!(t.current, VmState::Running);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::KeepWarm {
                reason: KeepWarmReason::DisplayActivity
            },
            VmCommand::EmitNotice(VmNotice::DisplayWoke),
        ]
    );
    assert_eq!(vm.next_deadline(mins(3)), Some(mins(5)));
}

#[test]
fn knock_to_wake_handles_hibernated_hibernating_race_and_awake_states() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    let t = vm.handle(VmEvent::KnockToWake, mins(10)).unwrap();
    assert_eq!(t.current, VmState::Running);
    assert_eq!(
        t.commands,
        vec![VmCommand::KeepWarm {
            reason: KeepWarmReason::KnockToWake
        }]
    );

    // Hibernation starts after fresh 15 min idle (at 25m).
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(25)).unwrap().current,
        VmState::Hibernating
    );

    // Knock arriving mid-suspend queues a wake that fires immediately on HibernationCompleted.
    let t = vm.handle(VmEvent::KnockToWake, mins(25) + secs(2)).unwrap();
    assert_eq!(t.current, VmState::Hibernating);
    assert_eq!(
        t.commands,
        vec![VmCommand::EmitNotice(VmNotice::WakeQueued {
            reason: WakeReason::KnockToWake
        })]
    );

    let t = vm
        .handle(VmEvent::HibernationCompleted, mins(25) + secs(5))
        .unwrap();
    assert_eq!(t.current, VmState::Waking);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::EmitNotice(VmNotice::Hibernated),
            VmCommand::ResumeVm {
                reason: WakeReason::KnockToWake
            },
            VmCommand::EmitNotice(VmNotice::Waking {
                reason: WakeReason::KnockToWake
            }),
        ]
    );
}

#[test]
fn scheduled_pre_wake_triggers_early_and_holds_warm_until_job_time() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    vm.handle(VmEvent::Tick, mins(15)).unwrap();
    vm.handle(VmEvent::HibernationCompleted, mins(15) + secs(5))
        .unwrap();
    assert_eq!(vm.state(), VmState::Hibernated);

    // Schedule two future jobs; the earlier one must win.
    vm.handle(
        VmEvent::ScheduledPreWake {
            wake_for: Some(mins(40)),
        },
        mins(20),
    )
    .unwrap();
    vm.handle(
        VmEvent::ScheduledPreWake {
            wake_for: Some(mins(30)),
        },
        mins(20),
    )
    .unwrap();
    assert_eq!(vm.scheduled_wake_at(), Some(mins(30)));
    assert_eq!(vm.next_deadline(mins(20)), Some(mins(29)));

    // Before the 60s lead window, stays hibernated.
    assert_eq!(
        vm.handle(VmEvent::Tick, mins(28) + secs(59))
            .unwrap()
            .current,
        VmState::Hibernated
    );

    // At T-60s, wakes automatically.
    let t = vm.handle(VmEvent::Tick, mins(29)).unwrap();
    assert_eq!(t.current, VmState::Waking);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::ResumeVm {
                reason: WakeReason::ScheduledPreWake
            },
            VmCommand::EmitNotice(VmNotice::Waking {
                reason: WakeReason::ScheduledPreWake
            }),
        ]
    );

    // Immediate ScheduledPreWake with None wakes immediately from Hibernated.
    let mut immediate = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
    immediate.handle(VmEvent::Tick, mins(15)).unwrap();
    immediate
        .handle(VmEvent::HibernationCompleted, mins(15) + secs(5))
        .unwrap();
    let t = immediate
        .handle(VmEvent::ScheduledPreWake { wake_for: None }, mins(20))
        .unwrap();
    assert_eq!(t.current, VmState::Waking);
    assert_eq!(
        t.commands[0],
        VmCommand::ResumeVm {
            reason: WakeReason::ScheduledPreWake
        }
    );
}

#[test]
fn headless_mode_skips_display_asleep() {
    let cfg = VmSleepConfig {
        has_display: false,
        ..VmSleepConfig::default()
    };
    let mut vm = VmSleepMachine::running(cfg, secs(0)).unwrap();
    assert_eq!(vm.next_deadline(secs(0)), Some(mins(15)));

    let t = vm.handle(VmEvent::DisplayIdleTimeout, mins(2)).unwrap();
    assert_eq!(t.current, VmState::Running);
    assert_eq!(t.commands, Vec::<VmCommand>::new());

    let t = vm.handle(VmEvent::Tick, mins(15)).unwrap();
    assert_eq!(t.current, VmState::Hibernating);
    assert_eq!(
        t.commands,
        vec![
            VmCommand::SuspendVm,
            VmCommand::EmitNotice(VmNotice::Hibernating),
        ]
    );
}

#[test]
fn shutdown_errors_and_serialization_invariants() {
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(10)).unwrap();
    assert_eq!(
        vm.handle(VmEvent::Tick, secs(5)).unwrap_err(),
        VmSleepError::ClockRegression {
            previous_ms: 10_000,
            now_ms: 5_000
        }
    );
    assert_eq!(vm.last_now(), secs(10));
    assert_eq!(
        vm.handle(VmEvent::ActiveTaskFinished, secs(10))
            .unwrap_err(),
        VmSleepError::CounterUnderflow {
            counter: "active_tasks"
        }
    );
    assert_eq!(
        vm.handle(VmEvent::ViewerDetached, secs(10)).unwrap_err(),
        VmSleepError::CounterUnderflow {
            counter: "active_viewers"
        }
    );
    assert!(matches!(
        vm.handle(VmEvent::WakeCompleted, secs(10)),
        Err(VmSleepError::InvalidTransition {
            state: VmState::Running,
            event: "wake_completed",
        })
    ));

    // JSON round-trip preserves exact state and subsequent behavior.
    let json = serde_json::to_string(&vm).unwrap();
    let mut restored: VmSleepMachine = serde_json::from_str(&json).unwrap();
    assert_eq!(restored, vm);

    // Shutdown is valid from every non-terminal state and idempotent in Stopping.
    for start_state in [
        VmState::Provisioning,
        VmState::Running,
        VmState::DisplayAsleep,
        VmState::Hibernating,
        VmState::Hibernated,
        VmState::Waking,
    ] {
        let mut machine = match start_state {
            VmState::Provisioning => {
                VmSleepMachine::new(VmSleepConfig::default(), secs(0)).unwrap()
            }
            VmState::Running => VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap(),
            VmState::DisplayAsleep => {
                let mut m = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
                m.handle(VmEvent::Tick, mins(2)).unwrap();
                m
            }
            VmState::Hibernating => {
                let mut m = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
                m.handle(VmEvent::Tick, mins(15)).unwrap();
                m
            }
            VmState::Hibernated => {
                let mut m = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
                m.handle(VmEvent::Tick, mins(15)).unwrap();
                m.handle(VmEvent::HibernationCompleted, mins(15) + secs(5))
                    .unwrap();
                m
            }
            VmState::Waking => {
                let mut m = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();
                m.handle(VmEvent::Tick, mins(15)).unwrap();
                m.handle(VmEvent::HibernationCompleted, mins(15) + secs(5))
                    .unwrap();
                m.handle(VmEvent::KnockToWake, mins(20)).unwrap();
                m
            }
            VmState::Stopping | VmState::Destroyed => continue,
        };
        assert_eq!(machine.state(), start_state);
        assert_eq!(
            machine.handle(VmEvent::Shutdown, mins(21)).unwrap().current,
            VmState::Stopping
        );
        assert_eq!(
            machine
                .handle(VmEvent::Shutdown, mins(22))
                .unwrap()
                .commands,
            Vec::<VmCommand>::new()
        );
        assert_eq!(
            machine
                .handle(VmEvent::DestroyCompleted, mins(23))
                .unwrap()
                .current,
            VmState::Destroyed
        );
        assert_eq!(
            machine.handle(VmEvent::Tick, mins(24)).unwrap_err(),
            VmSleepError::AlreadyDestroyed
        );
    }

    restored.handle(VmEvent::Shutdown, secs(12)).unwrap();
    assert_eq!(restored.next_deadline(secs(12)), None);
}

#[test]
fn edge_executor_dispatches_suspend_and_resume_through_power_control_trait() {
    let provider = FakeProvider::new(ProviderKind::Hetzner);
    let id = FakeProvider::default_id();
    let mut vm = VmSleepMachine::running(VmSleepConfig::default(), secs(0)).unwrap();

    for cmd in vm.handle(VmEvent::Tick, mins(15)).unwrap().commands {
        match cmd {
            VmCommand::SuspendVm => block_on(provider.suspend_server(&id)).unwrap(),
            VmCommand::ResumeVm { .. } => block_on(provider.resume_server(&id)).unwrap(),
            _ => {}
        }
    }
    vm.handle(VmEvent::HibernationCompleted, mins(15) + secs(5))
        .unwrap();
    for cmd in vm.handle(VmEvent::KnockToWake, mins(20)).unwrap().commands {
        match cmd {
            VmCommand::SuspendVm => block_on(provider.suspend_server(&id)).unwrap(),
            VmCommand::ResumeVm { .. } => block_on(provider.resume_server(&id)).unwrap(),
            _ => {}
        }
    }
    assert_eq!(
        provider.calls(),
        vec![ProviderCall::Suspend(id.clone()), ProviderCall::Resume(id)]
    );
}
