use super::*;

#[test]
fn full_round_trip_agrees_on_session_and_export_keys() {
    let reg = register(PASSWORD);
    let start = internal_start_client_login(z(PASSWORD)).ok().unwrap();
    let server = server_start(&reg, &start.start_login_request, Some(&reg.record))
        .ok()
        .unwrap();
    let client = client_finish(&start.client_login_state, &server.login_response, PASSWORD);

    assert!(!client.finish_login_request.is_empty());
    assert_eq!(*client.export_key, *reg.export_key);
    let server_key = server_finish(
        &reg,
        &server.server_login_state,
        &client.finish_login_request,
    )
    .ok()
    .unwrap();
    assert_eq!(*server_key, *client.session_key);
}

#[test]
fn wrong_password_yields_empty_result_without_secrets() {
    let reg = register(PASSWORD);
    let start = internal_start_client_login(z("not the password"))
        .ok()
        .unwrap();
    let server = server_start(&reg, &start.start_login_request, Some(&reg.record))
        .ok()
        .unwrap();
    let client = client_finish(
        &start.client_login_state,
        &server.login_response,
        "not the password",
    );

    assert!(client.finish_login_request.is_empty());
    assert!(client.session_key.is_empty());
    assert!(client.export_key.is_empty());
    assert!(client.server_static_public_key.is_empty());
}

#[test]
fn unknown_user_still_gets_a_response_but_cannot_finish() {
    let reg = register(PASSWORD);
    let start = internal_start_client_login(z(PASSWORD)).ok().unwrap();
    let server = server_start(&reg, &start.start_login_request, None)
        .ok()
        .unwrap();
    assert!(!server.login_response.is_empty());
    let client = client_finish(&start.client_login_state, &server.login_response, PASSWORD);
    assert!(client.session_key.is_empty());
}

#[test]
fn undecodable_record_looks_like_an_unknown_user() {
    let reg = register(PASSWORD);
    let start = internal_start_client_login(z(PASSWORD)).ok().unwrap();
    let truncated = &reg.record[..reg.record.len() / 2];
    let trailing = format!("{}AAAA", reg.record);
    for record in ["-", "null", " ", truncated, &trailing] {
        let server = server_start(&reg, &start.start_login_request, Some(record))
            .ok()
            .unwrap();
        assert!(!server.login_response.is_empty());
        let client = client_finish(&start.client_login_state, &server.login_response, PASSWORD);
        assert!(client.session_key.is_empty());
    }
}
