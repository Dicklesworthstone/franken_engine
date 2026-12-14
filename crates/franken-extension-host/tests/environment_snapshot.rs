//! Bounded environment snapshots are explicit host authority; these tests never
//! consult or modify the test process environment.

#![forbid(unsafe_code)]

use std::sync::Arc;

use frankenengine_extension_host::host_io::{
    DenyAllHostIo, ENVIRONMENT_NAME_MAX_BYTES, ENVIRONMENT_SNAPSHOT_MAX_BYTES,
    ENVIRONMENT_SNAPSHOT_MAX_ENTRIES, ENVIRONMENT_VALUE_MAX_BYTES, EnvironmentSnapshotHostIo,
    HostIoCapability, HostIoControl, HostIoError, HostIoProvider, HostIoRequest, HostIoResponse,
    SandboxedHostIo, UnrestrictedHostIoControl,
};

#[test]
fn environment_snapshot_is_explicit_capability_checked_and_redacted_bd_omckp() {
    let provider = EnvironmentSnapshotHostIo::new(
        [
            ("NODE_ENV".to_string(), "production".to_string()),
            ("EMPTY".to_string(), String::new()),
            (
                "PRIVATE_KEY".to_string(),
                "private-value-never-in-debug".to_string(),
            ),
        ]
        .into_iter()
        .collect(),
    )
    .expect("bounded snapshot");
    let request = HostIoRequest::EnvRead {
        name: "NODE_ENV".to_string(),
    };
    assert_eq!(
        provider.perform(&request, &[]),
        Err(HostIoError::CapabilityMissing {
            capability: HostIoCapability::EnvRead,
        })
    );
    for (name, expected) in [
        ("NODE_ENV", Some("production")),
        ("EMPTY", Some("")),
        ("NOT_IN_SNAPSHOT", None),
    ] {
        assert_eq!(
            provider.perform(
                &HostIoRequest::EnvRead {
                    name: name.to_string()
                },
                &[HostIoCapability::EnvRead],
            ),
            Ok(HostIoResponse::EnvRead {
                value: expected.map(str::to_string),
            })
        );
    }
    let debug = format!("{provider:?}");
    assert!(!debug.contains("PRIVATE_KEY"));
    assert!(!debug.contains("private-value-never-in-debug"));
    assert!(matches!(
        provider.perform(
            &HostIoRequest::FsRead {
                path: "outside.txt".to_string()
            },
            &[HostIoCapability::EnvRead, HostIoCapability::FsRead],
        ),
        Err(HostIoError::Denied { .. })
    ));
}

#[test]
fn environment_snapshot_bounds_names_values_and_aggregate_bd_omckp() {
    for (name, value) in [
        ("BAD=NAME".to_string(), "x".to_string()),
        ("BAD\0NAME".to_string(), "x".to_string()),
        ("x".repeat(ENVIRONMENT_NAME_MAX_BYTES + 1), "x".to_string()),
        (
            "NAME".to_string(),
            "x".repeat(ENVIRONMENT_VALUE_MAX_BYTES + 1),
        ),
        ("NAME".to_string(), "bad\0value".to_string()),
    ] {
        assert!(matches!(
            EnvironmentSnapshotHostIo::new([(name, value)].into_iter().collect()),
            Err(HostIoError::SandboxViolation { .. })
        ));
    }
    let too_many = (0..=ENVIRONMENT_SNAPSHOT_MAX_ENTRIES)
        .map(|index| (format!("NAME_{index}"), String::new()))
        .collect();
    assert!(EnvironmentSnapshotHostIo::new(too_many).is_err());
    let too_large = (0..=ENVIRONMENT_SNAPSHOT_MAX_BYTES / ENVIRONMENT_VALUE_MAX_BYTES)
        .map(|index| {
            (
                format!("NAME_{index}"),
                "x".repeat(ENVIRONMENT_VALUE_MAX_BYTES),
            )
        })
        .collect();
    assert!(EnvironmentSnapshotHostIo::new(too_large).is_err());

    let provider = EnvironmentSnapshotHostIo::new(Default::default()).unwrap();
    assert!(matches!(
        provider.perform(
            &HostIoRequest::EnvRead {
                name: "x".repeat(ENVIRONMENT_NAME_MAX_BYTES + 1),
            },
            &[HostIoCapability::EnvRead],
        ),
        Err(HostIoError::SandboxViolation { .. })
    ));
}

#[test]
fn environment_snapshot_keeps_each_operations_supervisor_control_bd_omckp() {
    #[derive(Debug)]
    struct Cancelled;

    impl HostIoControl for Cancelled {
        fn checkpoint(&self) -> Result<(), HostIoError> {
            Err(HostIoError::Denied {
                reason: "private-supervisor-diagnostic".to_string(),
            })
        }
    }

    let provider = EnvironmentSnapshotHostIo::with_provider(
        [("NODE_ENV".to_string(), "production".to_string())]
            .into_iter()
            .collect(),
        Arc::new(DenyAllHostIo),
    )
    .unwrap();
    for request in [
        HostIoRequest::EnvRead {
            name: "NODE_ENV".to_string(),
        },
        HostIoRequest::FsRead {
            path: "outside.txt".to_string(),
        },
    ] {
        assert_eq!(
            provider.perform_controlled(
                &request,
                &[HostIoCapability::EnvRead, HostIoCapability::FsRead],
                Arc::new(Cancelled),
            ),
            Err(HostIoError::Denied {
                reason: "HOST_IO_EXECUTION_CANCELLED".to_string(),
            }),
        );
    }

    // One operation's cancellation cannot revoke another caller's snapshot.
    assert_eq!(
        provider.perform_controlled(
            &HostIoRequest::EnvRead {
                name: "NODE_ENV".to_string(),
            },
            &[HostIoCapability::EnvRead],
            Arc::new(UnrestrictedHostIoControl),
        ),
        Ok(HostIoResponse::EnvRead {
            value: Some("production".to_string()),
        }),
    );
}

#[test]
fn environment_snapshot_preserves_network_scope_through_clones_and_nested_wrappers() {
    use std::net::TcpListener;

    let without_network = EnvironmentSnapshotHostIo::new(Default::default()).unwrap();
    assert!(without_network.network_revocation().is_none());

    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    std::fs::write(root.path().join("kept.txt"), b"retained").unwrap();
    let native = Arc::new(SandboxedHostIo::with_root(root.path()).unwrap());
    let native_scope = native.network_revocation();
    let wrapped = EnvironmentSnapshotHostIo::with_provider(Default::default(), native).unwrap();
    let cloned = wrapped.clone();
    let nested = EnvironmentSnapshotHostIo::with_provider(
        [("NODE_ENV".to_string(), "production".to_string())]
            .into_iter()
            .collect(),
        Arc::new(wrapped),
    )
    .unwrap();
    let scope = nested
        .network_revocation()
        .expect("environment snapshots must retain the installed provider's kill switch");
    assert!(scope.same_scope(&native_scope));
    assert!(scope.same_scope(&cloned.network_revocation().unwrap()));
    scope.revoke();
    assert!(native_scope.is_revoked());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let requests = [
        HostIoRequest::NetworkSend {
            endpoint: endpoint.clone(),
            payload: b"forbidden".to_vec(),
        },
        HostIoRequest::NetworkRecv {
            endpoint: endpoint.clone(),
            max_len: 1,
        },
        HostIoRequest::NetworkRequest {
            endpoint: endpoint.clone(),
            payload: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            max_len: 1024,
            use_tls: false,
        },
        HostIoRequest::NetworkRequest {
            endpoint,
            payload: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
            max_len: 1024,
            use_tls: true,
        },
    ];
    for provider in [&cloned, &nested] {
        for request in &requests {
            let granted = [request.required_capability()];
            assert!(matches!(
                provider.perform(request, &[]),
                Err(HostIoError::CapabilityMissing { .. })
            ));
            assert!(matches!(
                provider.perform(request, &granted),
                Err(HostIoError::Denied { .. })
            ));
            assert!(matches!(
                provider.perform_controlled(
                    request,
                    &granted,
                    Arc::new(UnrestrictedHostIoControl),
                ),
                Err(HostIoError::Denied { .. })
            ));
        }
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "revoked wrapped providers must not open a socket"
    );

    // Network containment must not manufacture broader revocation authority.
    // Descriptor-relative filesystem effects are supported on Unix.
    #[cfg(unix)]
    assert_eq!(
        nested.perform(
            &HostIoRequest::FsRead {
                path: "kept.txt".to_string(),
            },
            &[HostIoCapability::FsRead],
        ),
        Ok(HostIoResponse::FsRead {
            bytes: b"retained".to_vec(),
        }),
    );
    assert_eq!(
        nested.perform(
            &HostIoRequest::EnvRead {
                name: "NODE_ENV".to_string(),
            },
            &[HostIoCapability::EnvRead],
        ),
        Ok(HostIoResponse::EnvRead {
            value: Some("production".to_string()),
        }),
    );
}

#[test]
fn environment_snapshot_revocation_interrupts_real_io_without_revoking_another_scope() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let root = tempfile::tempdir().unwrap();
    let mut pending = Vec::new();
    for _ in 0..2 {
        let native = SandboxedHostIo::with_root(root.path())
            .unwrap()
            .with_network_timeout(Duration::from_secs(10))
            .unwrap();
        let provider =
            EnvironmentSnapshotHostIo::with_provider(Default::default(), Arc::new(native))
                .unwrap();
        let scope = provider.network_revocation().expect("live network scope");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let (completed, result) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let outcome = provider.perform_controlled(
                &HostIoRequest::NetworkRecv {
                    endpoint,
                    max_len: 1,
                },
                &[HostIoCapability::NetworkRecv],
                Arc::new(UnrestrictedHostIoControl),
            );
            let _ = completed.send(outcome);
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let peer = loop {
            match listener.accept() {
                Ok((peer, _)) => break peer,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "provider never connected");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        pending.push((scope, peer, result, worker));
    }
    assert!(!pending[0].0.same_scope(&pending[1].0));
    pending[0].0.revoke();

    for (index, (scope, mut peer, result, worker)) in pending.into_iter().enumerate() {
        if index == 0 {
            // The peer remains open without sending bytes. A typed denial
            // before the ten-second deadline proves live revocation reached it.
            let outcome = result.recv_timeout(Duration::from_secs(2));
            drop(peer);
            worker.join().unwrap();
            assert!(matches!(outcome.unwrap(), Err(HostIoError::Denied { .. })));
        } else {
            assert!(!scope.is_revoked());
            assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));
            peer.write_all(b"x").unwrap();
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(
                result.recv_timeout(Duration::from_secs(2)).unwrap(),
                Ok(HostIoResponse::NetworkRecv { bytes: vec![b'x'] }),
            );
            worker.join().unwrap();
            assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
        }
    }
}
