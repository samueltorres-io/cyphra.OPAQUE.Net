use crate::client::*;
use crate::ksf::try_create_ksf_config;
use crate::server::*;
use crate::{csharp, seal, types, Error};
use libc::c_char;
use zeroize::Zeroizing;

pub(crate) const MAX_PASSWORD_LEN: usize = 1024;
pub(crate) const MAX_IDENTIFIER_LEN: usize = 1024;

/// Runs an entry point: unusable input (`Err`) and panics become a null pointer.
fn export<T>(action: impl FnOnce() -> Result<*mut T, Error>) -> *mut T {
    csharp::ffi_boundary(
        || action().unwrap_or(std::ptr::null_mut()),
        std::ptr::null_mut(),
    )
}

pub(crate) fn ffi_string(ptr: *const c_char) -> Result<Zeroizing<String>, Error> {
    csharp::csharp_string_to_rust_string(ptr).map_err(|_| Error)
}

fn bounded_string(ptr: *const c_char, limit: usize) -> Result<Zeroizing<String>, Error> {
    ffi_string(ptr).and_then(|value| (value.len() <= limit).then_some(value).ok_or(Error))
}

fn password(ptr: *const c_char) -> Result<Zeroizing<String>, Error> {
    bounded_string(ptr, MAX_PASSWORD_LEN)
}

fn identifier(ptr: *const c_char) -> Result<String, Error> {
    bounded_string(ptr, MAX_IDENTIFIER_LEN).map(|value| String::clone(&value))
}

pub(crate) fn try_create_identifiers(
    csharp_client: *mut c_char,
    csharp_server: *mut c_char,
) -> Result<Option<types::CustomIdentifiers>, Error> {
    let non_empty = |value: String| (!value.is_empty()).then_some(value);
    let client = non_empty(identifier(csharp_client)?);
    let server = non_empty(identifier(csharp_server)?);
    if client.is_none() && server.is_none() {
        return Ok(None);
    }
    Ok(Some(types::CustomIdentifiers { client, server }))
}

#[no_mangle]
pub extern "C" fn finish_client_registration(
    csharp_password: *mut c_char,
    csharp_registration_response: *mut c_char,
    csharp_client_registration_state: *mut c_char,
    csharp_client_identifier: *mut c_char,
    csharp_server_identifier: *mut c_char,
    csharp_config_type: i32,
    csharp_config_iterations: u32,
    csharp_config_memory: u32,
    csharp_config_parallelism: u32,
) -> *mut types::FinishClientRegistrationResult {
    export(|| {
        let password = password(csharp_password)?;
        let registration_response = ffi_string(csharp_registration_response)?;
        let client_registration_state = ffi_string(csharp_client_registration_state)?;
        let identifiers =
            try_create_identifiers(csharp_client_identifier, csharp_server_identifier)?;

        let result = try_create_ksf_config(
            csharp_config_type,
            csharp_config_iterations,
            csharp_config_memory,
            csharp_config_parallelism,
        )
        .and_then(|ksf| {
            internal_finish_client_registration(types::FinishClientRegistrationParams {
                password,
                registration_response,
                client_registration_state,
                identifiers,
                key_stretching_function_config: ksf,
            })
        });
        Ok(types::into_result_handle(result.unwrap_or_default()))
    })
}

#[no_mangle]
pub extern "C" fn create_server_setup() -> *mut c_char {
    export(|| {
        Ok(csharp::rust_string_to_csharp_string_handle(
            &internal_create_server_setup(),
        ))
    })
}

#[no_mangle]
pub extern "C" fn get_server_public_key(data: *mut c_char) -> *mut c_char {
    export(|| {
        let public_key = internal_get_server_public_key(&ffi_string(data)?);
        Ok(csharp::rust_string_to_csharp_string_handle(
            &public_key.unwrap_or_default(),
        ))
    })
}

#[no_mangle]
pub extern "C" fn create_server_registration_response(
    csharp_server_setup: *mut c_char,
    csharp_user_identifier: *mut c_char,
    csharp_registration_request: *mut c_char,
) -> *mut c_char {
    export(|| {
        let response = internal_create_server_registration_response(
            types::CreateServerRegistrationResponseParams {
                server_setup: ffi_string(csharp_server_setup)?,
                user_identifier: identifier(csharp_user_identifier)?,
                registration_request: ffi_string(csharp_registration_request)?,
            },
        );
        Ok(csharp::rust_string_to_csharp_string_handle(
            &response.unwrap_or_default(),
        ))
    })
}

#[no_mangle]
pub extern "C" fn start_server_login_sealed(
    csharp_server_setup: *mut c_char,
    csharp_start_login_request: *mut c_char,
    csharp_user_identifier: *mut c_char,
    csharp_registration_record: *mut c_char,
    csharp_client_identifier: *mut c_char,
    csharp_server_identifier: *mut c_char,
) -> *mut types::StartServerLoginResult {
    export(|| {
        let registration_record = ffi_string(csharp_registration_record)?;
        let params = types::StartServerLoginParams {
            server_setup: ffi_string(csharp_server_setup)?,
            registration_record: (!registration_record.is_empty()).then_some(registration_record),
            start_login_request: ffi_string(csharp_start_login_request)?,
            user_identifier: identifier(csharp_user_identifier)?,
            identifiers: try_create_identifiers(
                csharp_client_identifier,
                csharp_server_identifier,
            )?,
        };
        let started = seal::unix_now()
            .map_err(|_| Error)
            .and_then(|now| internal_start_server_login_sealed(params, now));
        Ok(types::into_result_handle(started.unwrap_or_default()))
    })
}

#[no_mangle]
pub extern "C" fn finish_server_login_sealed(
    csharp_server_setup: *mut c_char,
    csharp_user_identifier: *mut c_char,
    csharp_sealed_login_state: *mut c_char,
    csharp_finish_login_request: *mut c_char,
) -> *mut c_char {
    export(|| {
        let server_setup = ffi_string(csharp_server_setup)?;
        let user_identifier = identifier(csharp_user_identifier)?;
        let sealed_state = ffi_string(csharp_sealed_login_state)?;
        let finish_login_request = ffi_string(csharp_finish_login_request)?;

        let session_key = seal::unix_now().map_err(|_| Error).and_then(|now| {
            internal_finish_server_login_sealed(
                &server_setup,
                &user_identifier,
                &sealed_state,
                &finish_login_request,
                now,
            )
        });
        Ok(csharp::rust_string_to_csharp_string_handle(
            &session_key.unwrap_or_default(),
        ))
    })
}

#[no_mangle]
pub extern "C" fn start_client_login(
    csharp_password: *mut c_char,
) -> *mut types::StartClientLoginResult {
    export(|| {
        let started = internal_start_client_login(password(csharp_password)?);
        Ok(types::into_result_handle(started.unwrap_or_default()))
    })
}

#[no_mangle]
pub extern "C" fn finish_client_login(
    csharp_client_login_state: *mut c_char,
    csharp_login_response: *mut c_char,
    csharp_password: *mut c_char,
    csharp_client_identifier: *mut c_char,
    csharp_server_identifier: *mut c_char,
    csharp_config_type: i32,
    csharp_config_iterations: u32,
    csharp_config_memory: u32,
    csharp_config_parallelism: u32,
) -> *mut types::FinishClientLoginResult {
    export(|| {
        let client_login_state = ffi_string(csharp_client_login_state)?;
        let login_response = ffi_string(csharp_login_response)?;
        let password = password(csharp_password)?;
        let identifiers =
            try_create_identifiers(csharp_client_identifier, csharp_server_identifier)?;

        let result = try_create_ksf_config(
            csharp_config_type,
            csharp_config_iterations,
            csharp_config_memory,
            csharp_config_parallelism,
        )
        .and_then(|ksf| {
            internal_finish_client_login(types::FinishClientLoginParams {
                client_login_state,
                login_response,
                password,
                identifiers,
                key_stretching_function_config: ksf,
            })
        });
        Ok(types::into_result_handle(result.unwrap_or_default()))
    })
}

#[no_mangle]
pub extern "C" fn start_client_registration(
    csharp_password: *mut c_char,
) -> *mut types::StartClientRegistrationResult {
    export(|| {
        let started = internal_start_client_registration(password(csharp_password)?);
        Ok(types::into_result_handle(started.unwrap_or_default()))
    })
}
