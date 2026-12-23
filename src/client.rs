use crate::ksf::get_custom_ksf;
use crate::{
    base64_decode, encode_secret, get_identifiers, protocol_error, types, DefaultCipherSuite,
    Error, BASE64,
};
use base64::Engine as _;
use opaque_ke::rand::rngs::OsRng;
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
};
use zeroize::Zeroizing;

pub(crate) fn internal_start_client_login(
    password: Zeroizing<String>,
) -> Result<types::StartClientLoginResult, Error> {
    let mut client_rng = OsRng;
    let client_login_start_result =
        ClientLogin::<DefaultCipherSuite>::start(&mut client_rng, password.as_bytes())
            .map_err(protocol_error)?;

    Ok(types::StartClientLoginResult {
        client_login_state: encode_secret(&mut client_login_start_result.state.serialize()),
        start_login_request: BASE64.encode(client_login_start_result.message.serialize()),
    })
}

pub(crate) fn internal_finish_client_login(
    params: types::FinishClientLoginParams,
) -> Result<types::FinishClientLoginResult, Error> {
    let custom_ksf = get_custom_ksf(params.key_stretching_function_config)?;
    let credential_response_bytes = base64_decode(&params.login_response)?;
    let state_bytes = base64_decode(&params.client_login_state)?;
    let state =
        ClientLogin::<DefaultCipherSuite>::deserialize(&state_bytes).map_err(protocol_error)?;

    let finish_params = ClientLoginFinishParameters::new(
        None,
        get_identifiers(&params.identifiers),
        Some(&custom_ksf),
    );

    let result = state.finish(
        params.password.as_bytes(),
        CredentialResponse::deserialize(&credential_response_bytes).map_err(protocol_error)?,
        finish_params,
    );

    let Ok(mut client_login_finish_result) = result else {
        return Ok(types::FinishClientLoginResult::default());
    };

    Ok(types::FinishClientLoginResult {
        finish_login_request: BASE64.encode(client_login_finish_result.message.serialize()),
        session_key: encode_secret(&mut client_login_finish_result.session_key),
        export_key: encode_secret(&mut client_login_finish_result.export_key),
        server_static_public_key: BASE64.encode(client_login_finish_result.server_s_pk.serialize()),
    })
}

pub(crate) fn internal_start_client_registration(
    password: Zeroizing<String>,
) -> Result<types::StartClientRegistrationResult, Error> {
    let mut client_rng = OsRng;

    let client_registration_start_result =
        ClientRegistration::<DefaultCipherSuite>::start(&mut client_rng, password.as_bytes())
            .map_err(protocol_error)?;

    Ok(types::StartClientRegistrationResult {
        client_registration_state: encode_secret(
            &mut client_registration_start_result.state.serialize(),
        ),
        registration_request: BASE64.encode(client_registration_start_result.message.serialize()),
    })
}

pub(crate) fn internal_finish_client_registration(
    params: types::FinishClientRegistrationParams,
) -> Result<types::FinishClientRegistrationResult, Error> {
    let custom_ksf = get_custom_ksf(params.key_stretching_function_config)?;

    let registration_response_bytes = base64_decode(&params.registration_response)?;
    let mut rng: OsRng = OsRng;
    let client_registration = base64_decode(&params.client_registration_state)?;
    let state = ClientRegistration::<DefaultCipherSuite>::deserialize(&client_registration)
        .map_err(protocol_error)?;

    let finish_params = ClientRegistrationFinishParameters::new(
        get_identifiers(&params.identifiers),
        Some(&custom_ksf),
    );

    let mut client_finish_registration_result = state
        .finish(
            &mut rng,
            params.password.as_bytes(),
            RegistrationResponse::deserialize(&registration_response_bytes)
                .map_err(protocol_error)?,
            finish_params,
        )
        .map_err(protocol_error)?;

    Ok(types::FinishClientRegistrationResult {
        registration_record: encode_secret(
            &mut client_finish_registration_result.message.serialize(),
        ),
        export_key: encode_secret(&mut client_finish_registration_result.export_key),
        server_static_public_key: BASE64
            .encode(client_finish_registration_result.server_s_pk.serialize()),
    })
}
