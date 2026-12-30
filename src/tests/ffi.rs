use super::*;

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
