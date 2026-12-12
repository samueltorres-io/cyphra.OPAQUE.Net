use crate::client::*;
use crate::ksf::try_create_ksf_config;
use crate::server::*;
use crate::{csharp, seal, types, Error};
use libc::c_char;
use zeroize::Zeroizing;

pub(crate) const MAX_PASSWORD_LEN: usize = 1024;
pub(crate) const MAX_IDENTIFIER_LEN: usize = 1024;

pub(crate) fn ffi_string(ptr: *const c_char) -> Result<Zeroizing<String>, Error> {
    csharp::csharp_string_to_rust_string(ptr).map_err(|_| Error)
}

macro_rules! ffi_input {
    ($ptr:expr, $fallback:expr) => {{
        match ffi_string($ptr) {
            Ok(value) => value,
            Err(_) => return $fallback,
        }
    }};
}

fn checked_input(value: Zeroizing<String>, limit: usize) -> Result<String, Error> {
    if value.len() > limit {
        Err(Error)
    } else {
        Ok(String::clone(&value))
    }
}

pub(crate) fn try_create_identifiers(
    csharp_client: *mut c_char,
    csharp_server: *mut c_char,
) -> Result<Option<types::CustomIdentifiers>, Error> {
    let rust_client = checked_input(ffi_string(csharp_client)?, MAX_IDENTIFIER_LEN)?;
    let rust_server = checked_input(ffi_string(csharp_server)?, MAX_IDENTIFIER_LEN)?;

    let non_empty = |value: String| (!value.is_empty()).then_some(value);
    let (client, server) = (non_empty(rust_client), non_empty(rust_server));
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
    csharp::ffi_boundary(
        || {
            let rust_password = ffi_input!(csharp_password, std::ptr::null_mut());
            if rust_password.len() > MAX_PASSWORD_LEN {
                return std::ptr::null_mut();
            }
            let rust_registration_response =
                ffi_input!(csharp_registration_response, std::ptr::null_mut());
            let rust_client_registration_state =
                ffi_input!(csharp_client_registration_state, std::ptr::null_mut());
            let identifiers =
                match try_create_identifiers(csharp_client_identifier, csharp_server_identifier) {
                    Ok(value) => value,
                    Err(_) => return std::ptr::null_mut(),
                };

            let ksf_config = try_create_ksf_config(
                csharp_config_type,
                csharp_config_iterations,
                csharp_config_memory,
                csharp_config_parallelism,
            );

            let result = ksf_config
                .and_then(|ksf| {
                    internal_finish_client_registration(types::FinishClientRegistrationParams {
                        password: rust_password,
                        registration_response: rust_registration_response,
                        client_registration_state: rust_client_registration_state,
                        identifiers,
                        key_stretching_function_config: ksf,
                    })
                })
                .unwrap_or_default();
            types::into_result_handle(result)
        },
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub extern "C" fn create_server_setup() -> *mut c_char {
    csharp::ffi_boundary(
        || csharp::rust_string_to_csharp_string_handle(&internal_create_server_setup()),
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub extern "C" fn get_server_public_key(data: *mut c_char) -> *mut c_char {
    csharp::ffi_boundary(
        || {
            let secret = ffi_input!(data, std::ptr::null_mut());
            csharp::rust_string_to_csharp_string_handle(
                &internal_get_server_public_key(&secret).unwrap_or_default(),
            )
        },
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub extern "C" fn create_server_registration_response(
    csharp_server_setup: *mut c_char,
    csharp_user_identifier: *mut c_char,
    csharp_registration_request: *mut c_char,
) -> *mut c_char {
    csharp::ffi_boundary(
        || {
            let rust_server_setup = ffi_input!(csharp_server_setup, std::ptr::null_mut());
            let rust_user_identifier = ffi_input!(csharp_user_identifier, std::ptr::null_mut());
            if rust_user_identifier.len() > MAX_IDENTIFIER_LEN {
                return std::ptr::null_mut();
            }
            let rust_registration_request =
                ffi_input!(csharp_registration_request, std::ptr::null_mut());

            let response = internal_create_server_registration_response(
                types::CreateServerRegistrationResponseParams {
                    server_setup: rust_server_setup,
                    user_identifier: String::clone(&rust_user_identifier),
                    registration_request: rust_registration_request,
                },
            );
            csharp::rust_string_to_csharp_string_handle(&response.unwrap_or_default())
        },
        std::ptr::null_mut(),
    )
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
    csharp::ffi_boundary(
        || {
            let rust_server_setup = ffi_input!(csharp_server_setup, std::ptr::null_mut());
            let rust_start_login_request =
                ffi_input!(csharp_start_login_request, std::ptr::null_mut());
            let rust_user_identifier = ffi_input!(csharp_user_identifier, std::ptr::null_mut());
            if rust_user_identifier.len() > MAX_IDENTIFIER_LEN {
                return std::ptr::null_mut();
            }

            let potentially_empty_registration_record =
                ffi_input!(csharp_registration_record, std::ptr::null_mut());
            let rust_registration_record: Option<Zeroizing<String>> =
                if potentially_empty_registration_record.is_empty() {
                    None
                } else {
                    Some(potentially_empty_registration_record)
                };

            let identifiers =
                match try_create_identifiers(csharp_client_identifier, csharp_server_identifier) {
                    Ok(value) => value,
                    Err(_) => return std::ptr::null_mut(),
                };

            let params = types::StartServerLoginParams {
                server_setup: rust_server_setup,
                registration_record: rust_registration_record,
                start_login_request: rust_start_login_request,
                user_identifier: String::clone(&rust_user_identifier),
                identifiers,
            };
            let started = seal::unix_now()
                .map_err(|_| Error)
                .and_then(|now| internal_start_server_login_sealed(params, now));
            types::into_result_handle(started.unwrap_or_default())
        },
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub extern "C" fn finish_server_login_sealed(
    csharp_server_setup: *mut c_char,
    csharp_user_identifier: *mut c_char,
    csharp_sealed_login_state: *mut c_char,
    csharp_finish_login_request: *mut c_char,
) -> *mut c_char {
    csharp::ffi_boundary(
        || {
            let rust_server_setup = ffi_input!(csharp_server_setup, std::ptr::null_mut());
            let rust_user_identifier = ffi_input!(csharp_user_identifier, std::ptr::null_mut());
            if rust_user_identifier.len() > MAX_IDENTIFIER_LEN {
                return std::ptr::null_mut();
            }
            let rust_sealed_state = ffi_input!(csharp_sealed_login_state, std::ptr::null_mut());
            let rust_finish_login_request =
                ffi_input!(csharp_finish_login_request, std::ptr::null_mut());

            let session_key = seal::unix_now().map_err(|_| Error).and_then(|now| {
                internal_finish_server_login_sealed(
                    &rust_server_setup,
                    &rust_user_identifier,
                    &rust_sealed_state,
                    &rust_finish_login_request,
                    now,
                )
            });
            csharp::rust_string_to_csharp_string_handle(&session_key.unwrap_or_default())
        },
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub extern "C" fn start_client_login(
    csharp_password: *mut c_char,
) -> *mut types::StartClientLoginResult {
    csharp::ffi_boundary(
        || {
            let rust_password = ffi_input!(csharp_password, std::ptr::null_mut());
            if rust_password.len() > MAX_PASSWORD_LEN {
                return std::ptr::null_mut();
            }
            types::into_result_handle(
                internal_start_client_login(rust_password).unwrap_or_default(),
            )
        },
        std::ptr::null_mut(),
    )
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
    csharp::ffi_boundary(
        || {
            let rust_client_login_state =
                ffi_input!(csharp_client_login_state, std::ptr::null_mut());
            let rust_login_response = ffi_input!(csharp_login_response, std::ptr::null_mut());
            let rust_password = ffi_input!(csharp_password, std::ptr::null_mut());
            if rust_password.len() > MAX_PASSWORD_LEN {
                return std::ptr::null_mut();
            }
            let identifiers =
                match try_create_identifiers(csharp_client_identifier, csharp_server_identifier) {
                    Ok(value) => value,
                    Err(_) => return std::ptr::null_mut(),
                };

            let ksf_config = try_create_ksf_config(
                csharp_config_type,
                csharp_config_iterations,
                csharp_config_memory,
                csharp_config_parallelism,
            );

            let result = ksf_config
                .and_then(|ksf| {
                    internal_finish_client_login(types::FinishClientLoginParams {
                        client_login_state: rust_client_login_state,
                        login_response: rust_login_response,
                        password: rust_password,
                        identifiers,
                        key_stretching_function_config: ksf,
                    })
                })
                .unwrap_or_default();
            types::into_result_handle(result)
        },
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub extern "C" fn start_client_registration(
    csharp_password: *mut c_char,
) -> *mut types::StartClientRegistrationResult {
    csharp::ffi_boundary(
        || {
            let rust_password = ffi_input!(csharp_password, std::ptr::null_mut());
            if rust_password.len() > MAX_PASSWORD_LEN {
                return std::ptr::null_mut();
            }
            types::into_result_handle(
                internal_start_client_registration(rust_password).unwrap_or_default(),
            )
        },
        std::ptr::null_mut(),
    )
}
