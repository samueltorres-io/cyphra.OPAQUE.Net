use super::*;

#[test]
fn server_rejects_a_finalization_from_another_session() {
    let reg = register(PASSWORD);
    let run = || {
        let start = internal_start_client_login(z(PASSWORD)).ok().unwrap();
        let server = server_start(&reg, &start.start_login_request, Some(&reg.record))
            .ok()
            .unwrap();
        let client = client_finish(&start.client_login_state, &server.login_response, PASSWORD);
        (server, client)
    };
    let (server_a, _client_a) = run();
    let (_server_b, client_b) = run();

    assert!(server_finish(
        &reg,
        &server_a.server_login_state,
        &client_b.finish_login_request
    )
    .is_err());
}

#[test]
fn tampered_messages_are_rejected_not_accepted() {
    let reg = register(PASSWORD);
    let start = internal_start_client_login(z(PASSWORD)).ok().unwrap();
    let server = server_start(&reg, &start.start_login_request, Some(&reg.record))
        .ok()
        .unwrap();
    let client = client_finish(&start.client_login_state, &server.login_response, PASSWORD);

    let flip = |s: &str| {
        let mut bytes = BASE64.decode(s).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        BASE64.encode(bytes)
    };

    assert!(server_finish(
        &reg,
        &server.server_login_state,
        &flip(&client.finish_login_request)
    )
    .is_err());
    let tampered = client_finish(
        &start.client_login_state,
        &flip(&server.login_response),
        PASSWORD,
    );
    assert!(tampered.session_key.is_empty());
}

#[test]
fn hostile_garbage_never_panics_or_succeeds() {
    let reg = register(PASSWORD);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for len in (0..300).step_by(7) {
        let garbage: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let g = BASE64.encode(&garbage);
        assert!(server_start(&reg, &g, Some(&reg.record)).is_err());
        assert!(server_start(&reg, &g, Some(&g)).is_err());
        assert!(server_finish(&reg, &g, &g).is_err());
        assert!(internal_get_server_public_key(&g).is_err());
        assert!(
            internal_finish_client_login(types::FinishClientLoginParams {
                client_login_state: z(&g),
                login_response: z(&g),
                password: z(PASSWORD),
                identifiers: None,
                key_stretching_function_config: ksf(),
            })
            .is_err()
        );
    }
}

#[test]
fn registration_request_must_be_exact_length() {
    let setup = internal_create_server_setup();
    let start = internal_start_client_registration(z("pw")).ok().unwrap();
    let mut bytes = BASE64.decode(&start.registration_request).unwrap();
    let call = |b: &[u8]| {
        internal_create_server_registration_response(
            types::CreateServerRegistrationResponseParams {
                server_setup: z(&setup),
                user_identifier: USER.to_owned(),
                registration_request: z(&BASE64.encode(b)),
            },
        )
    };
    assert!(call(&bytes).is_ok());
    bytes.push(0);
    assert!(call(&bytes).is_err());
}

#[test]
fn sealed_login_rejects_expired_foreign_setup_and_tampered_state() {
    let reg = register(PASSWORD);
    let other = register(PASSWORD);
    let start = internal_start_client_login(z(PASSWORD)).ok().unwrap();
    let server = server_start(&reg, &start.start_login_request, Some(&reg.record))
        .ok()
        .unwrap();
    let client = client_finish(&start.client_login_state, &server.login_response, PASSWORD);
    let finish = |setup: &str, state: &str, now: u64| {
        internal_finish_server_login_sealed(setup, USER, state, &client.finish_login_request, now)
    };

    assert!(finish(
        &reg.setup,
        &server.server_login_state,
        1_000 + seal::STATE_TTL_SECS
    )
    .is_ok());
    assert!(finish(
        &reg.setup,
        &server.server_login_state,
        1_000 + seal::STATE_TTL_SECS + 1
    )
    .is_err());
    assert!(finish(&other.setup, &server.server_login_state, 1_000).is_err());
    assert!(internal_finish_server_login_sealed(
        &reg.setup,
        "victim@example.test",
        &server.server_login_state,
        &client.finish_login_request,
        1_000
    )
    .is_err());

    let mut bytes = BASE64.decode(&*server.server_login_state).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    assert!(finish(&reg.setup, &BASE64.encode(bytes), 1_000).is_err());
}
