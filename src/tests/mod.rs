use crate::client::*;
use crate::ffi::*;
use crate::ksf::*;
use crate::server::*;
use crate::*;
use libc::c_char;
use std::ffi::CString;
use zeroize::Zeroizing;

mod encoding;
mod ffi;
mod hostile_input;
mod ksf;
mod login;
mod rfc_9807;

fn custom_ksf(iterations: u32, memory: u32, parallelism: u32) -> KeyStretchingFunctionConfig {
    KeyStretchingFunctionConfig::Custom {
        iterations,
        memory,
        parallelism,
    }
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
