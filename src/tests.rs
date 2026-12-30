use crate::client::*;
use crate::ffi::*;
use crate::ksf::*;
use crate::server::*;
use crate::*;
use libc::c_char;
use std::ffi::CString;
use zeroize::Zeroizing;

fn custom_ksf(iterations: u32, memory: u32, parallelism: u32) -> KeyStretchingFunctionConfig {
    KeyStretchingFunctionConfig::Custom {
        iterations,
        memory,
        parallelism,
    }
}

#[test]
fn rejects_malformed_base64() {
    assert!(base64_decode("%%%not-base64%%%").is_err());
}

#[test]
fn enforces_encoded_message_size_limit() {
    let allowed = "A".repeat(MAX_ENCODED_PROTOCOL_MESSAGE_LEN);
    let oversized = "A".repeat(MAX_ENCODED_PROTOCOL_MESSAGE_LEN + 1);

    assert!(base64_decode(&allowed).is_ok());
    assert!(base64_decode(&oversized).is_err());
}

#[test]
fn rejects_unsafe_custom_ksf_parameters() {
    assert!(get_custom_ksf(custom_ksf(0, MIN_CUSTOM_MEMORY_KIB, 1)).is_err());
    assert!(get_custom_ksf(custom_ksf(1, MIN_CUSTOM_MEMORY_KIB - 1, 1)).is_err());
    assert!(get_custom_ksf(custom_ksf(1, MAX_CUSTOM_MEMORY_KIB + 1, 1)).is_err());
    assert!(get_custom_ksf(custom_ksf(1, MIN_CUSTOM_MEMORY_KIB, 0)).is_err());
    assert!(get_custom_ksf(custom_ksf(
        1,
        MIN_CUSTOM_MEMORY_KIB,
        MAX_CUSTOM_PARALLELISM + 1
    ))
    .is_err());
}

#[test]
fn accepts_bounded_custom_ksf_parameters() {
    assert!(get_custom_ksf(custom_ksf(1, MIN_CUSTOM_MEMORY_KIB, 1)).is_ok());
    assert!(get_custom_ksf(custom_ksf(
        MAX_CUSTOM_ITERATIONS,
        MAX_CUSTOM_MEMORY_KIB,
        MAX_CUSTOM_PARALLELISM,
    ))
    .is_ok());
}

#[test]
fn named_ksf_profiles_build_and_unknown_profile_is_rejected() {
    let rfc = get_custom_ksf(KeyStretchingFunctionConfig::RfcDraftRecommended)
        .ok()
        .unwrap();
    assert_eq!(rfc.argon.params().m_cost(), 1 << 21);
    assert_eq!(rfc.argon.params().t_cost(), 1);
    assert_eq!(rfc.argon.params().p_cost(), 4);
    assert!(get_custom_ksf(KeyStretchingFunctionConfig::MemoryConstrained).is_ok());

    assert!(try_create_ksf_config(3, 0, 0, 0).is_err());
    assert!(try_create_ksf_config(-1, 0, 0, 0).is_err());
    let custom = try_create_ksf_config(2, 0, 0, 0).ok().unwrap();
    assert!(get_custom_ksf(custom).is_err());
}

#[test]
fn argon2_memory_that_cannot_be_allocated_is_an_error_not_an_abort() {
    assert_eq!(allocate_blocks(8).ok().unwrap().len(), 8);
    assert!(allocate_blocks(usize::MAX).is_err());
}

#[test]
fn encode_secret_wipes_its_source() {
    let mut secret = [7u8; 32];
    let encoded = encode_secret(&mut secret);
    assert_eq!(BASE64.decode(&*encoded).unwrap(), [7u8; 32]);
    assert_eq!(secret, [0u8; 32]);
}

#[test]
fn identifiers_are_optional_individually_and_length_limited() {
    let c = |s: &str| CString::new(s).unwrap();
    let ids = |client: &CString, server: &CString| {
        try_create_identifiers(
            client.as_ptr() as *mut c_char,
            server.as_ptr() as *mut c_char,
        )
    };
    let (empty, alice, srv) = (c(""), c("alice"), c("srv"));

    assert!(ids(&empty, &empty).ok().unwrap().is_none());
    let only_server = ids(&empty, &srv).ok().unwrap().unwrap();
    assert!(only_server.client.is_none() && only_server.server.as_deref() == Some("srv"));
    let only_client = ids(&alice, &empty).ok().unwrap().unwrap();
    assert!(only_client.client.as_deref() == Some("alice") && only_client.server.is_none());

    let too_long = c(&"x".repeat(MAX_IDENTIFIER_LEN + 1));
    assert!(ids(&too_long, &empty).is_err());
    assert!(ids(&empty, &too_long).is_err());
}

#[test]
fn rejects_null_and_invalid_utf8_ffi_input() {
    assert!(ffi_string(std::ptr::null()).is_err());
    let invalid = [0xff_u8, 0];
    assert!(ffi_string(invalid.as_ptr() as *const c_char).is_err());
    let unterminated = vec![b'x'; csharp::MAX_FFI_STRING_LEN + 1];
    assert!(ffi_string(unterminated.as_ptr() as *const c_char).is_err());
}

#[test]
fn rejects_oversized_password_before_protocol_processing() {
    let password = CString::new("x".repeat(MAX_PASSWORD_LEN + 1)).unwrap();
    assert!(start_client_login(password.as_ptr() as *mut c_char).is_null());
}

#[test]
fn string_handles_ignore_double_free() {
    let handle = csharp::rust_string_to_csharp_string_handle("test");
    assert!(!handle.is_null());
    csharp::free_string(handle);
    csharp::free_string(handle);
}

const USER: &str = "user@example.test";
const PASSWORD: &str = "correct horse battery staple";
const NOW: u64 = 1_000;

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

fn ksf() -> KeyStretchingFunctionConfig {
    custom_ksf(1, MIN_CUSTOM_MEMORY_KIB, 1)
}

struct Registered {
    setup: String,
    record: String,
    export_key: Zeroizing<String>,
}

fn register(password: &str) -> Registered {
    let setup = internal_create_server_setup().to_string();
    let start = internal_start_client_registration(z(password))
        .ok()
        .unwrap();
    let response = internal_create_server_registration_response(
        types::CreateServerRegistrationResponseParams {
            server_setup: z(&setup),
            user_identifier: USER.to_owned(),
            registration_request: z(&start.registration_request),
        },
    )
    .ok()
    .unwrap();
    let finish = internal_finish_client_registration(types::FinishClientRegistrationParams {
        password: z(password),
        registration_response: z(&response),
        client_registration_state: start.client_registration_state.clone(),
        identifiers: None,
        key_stretching_function_config: ksf(),
    })
    .ok()
    .unwrap();
    Registered {
        setup,
        record: finish.registration_record.to_string(),
        export_key: finish.export_key,
    }
}

fn server_start(
    reg: &Registered,
    request: &str,
    record: Option<&str>,
) -> Result<types::StartServerLoginResult, Error> {
    internal_start_server_login_sealed(
        types::StartServerLoginParams {
            server_setup: z(&reg.setup),
            registration_record: record.map(z),
            start_login_request: z(request),
            user_identifier: USER.to_owned(),
            identifiers: None,
        },
        NOW,
    )
}

fn client_finish(
    state: &Zeroizing<String>,
    response: &str,
    password: &str,
) -> types::FinishClientLoginResult {
    internal_finish_client_login(types::FinishClientLoginParams {
        client_login_state: state.clone(),
        login_response: z(response),
        password: z(password),
        identifiers: None,
        key_stretching_function_config: ksf(),
    })
    .ok()
    .unwrap()
}

fn server_finish(
    reg: &Registered,
    state: &str,
    finalization: &str,
) -> Result<Zeroizing<String>, Error> {
    internal_finish_server_login_sealed(&reg.setup, USER, state, finalization, NOW)
}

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
fn rejects_non_base64_and_empty_protocol_input() {
    let reg = register(PASSWORD);
    assert!(server_start(&reg, "", Some(&reg.record)).is_err());
    assert!(server_start(&reg, "!!!", Some(&reg.record)).is_err());
    assert!(internal_get_server_public_key("").is_err());
}

#[test]
fn ffi_boundary_contains_panics() {
    let value = csharp::ffi_boundary(|| -> i32 { panic!("boom") }, 7);
    assert_eq!(value, 7);
}

#[test]
fn extern_entry_points_return_null_or_empty_for_hostile_pointers() {
    let null = std::ptr::null_mut::<c_char>();
    assert!(start_client_registration(null).is_null());
    assert!(start_client_login(null).is_null());
    assert!(get_server_public_key(null).is_null());
    assert!(create_server_registration_response(null, null, null).is_null());
    assert!(start_server_login_sealed(null, null, null, null, null, null).is_null());
    assert!(finish_server_login_sealed(null, null, null, null).is_null());
    assert!(finish_client_login(null, null, null, null, null, 0, 0, 0, 0).is_null());
    assert!(finish_client_registration(null, null, null, null, null, 0, 0, 0, 0).is_null());
}

#[test]
fn rejects_oversized_identifier_before_protocol_processing() {
    let setup = CString::new(internal_create_server_setup().as_str()).unwrap();
    let user = CString::new("u".repeat(MAX_IDENTIFIER_LEN + 1)).unwrap();
    let request = CString::new("AAAA").unwrap();
    assert!(create_server_registration_response(
        setup.as_ptr() as *mut c_char,
        user.as_ptr() as *mut c_char,
        request.as_ptr() as *mut c_char,
    )
    .is_null());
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

/// RFC 9807, appendix C.1.1 (ristretto255-SHA512), finished from a sealed state in the frozen v2 format.
/// The same sealed state is opened from C# in .Net/Test/CompatibilityTests.cs. All values are public test data.
#[cfg(not(feature = "p256"))]
#[test]
fn frozen_sealed_state_finishes_the_rfc_9807_login() {
    const SETUP: &str = "9DPQInsLndVPfEQitgDnZOR_tQPx-aDwpHxmBrBUp_3GU0fxoI8nfiI1i7q-Jvgj_KgseEjpp1Zh9OxdXBmJ70dFGoU3L4s1N-JJ17VBiAkfsY7d54CUtD4rpCteuJ8NR0UahTcvizU34knXtUGICR-xjt3ngJS0PiukK164nw0";
    const KE3: &str =
        "RFXfT4EKwxpnSINYiFZLU25tpdmUTf6p403vuVdf5eJmHvYdKuOSm89X5T1GQRPTZDZet9Gle2KXB8pI2hjkQg";
    const SESSION_KEY: &str =
        "Qq_eb1rKDPpcFjdj-61V5zpB22tBvIe457YiFKju3Gcx-jy4V9ZXq5s3ZLiahOkevLR4UWb7sCzt_L39ohW5bw";
    // Sealed at t = 1000 for user "1234".
    const SEALED: &str = "AhBdcSGELSVH1UfEU9BuzCBP-RkftLgGQ6v43UpK8fVqoUfo5q0LxKOUmuIpZ8H6Nq-fL0ZobyHXsBa4lYv7Xm2FwwyW2-M8DJaH08KWq6TKucpOwBL6vra_gxiKGcgXKR4tOT-Lvn7ga1GcMwu7DBJV7dHlzNkeZnW8L68RHBKSNd41l1SmOcBjke7eLSmPhO7KALpSno8oCFBvmUronAQbCmvo5_-xyGq_IdGgPwBAXmDLUK8ij4zcoYwA8PuGt9x_z4GMwhzUFKBSRKO4Z9n8sBRMPWaHUmAyny6ENnGmX-KvkOh3LrDboPbM7-gTeg";

    let finish =
        |ke3: &str, now| internal_finish_server_login_sealed(SETUP, "1234", SEALED, ke3, now);
    assert_eq!(finish(KE3, 1_000).ok().unwrap().as_str(), SESSION_KEY);
    assert!(finish(KE3, 1_000 + seal::STATE_TTL_SECS + 1).is_err());
    assert!(finish(&KE3.replacen('R', "S", 1), 1_000).is_err());
}
