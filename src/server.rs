use crate::{
    base64_decode, get_identifiers, protocol_error, seal, types, DefaultCipherSuite, Error, BASE64,
};
use base64::Engine as _;
use generic_array::typenum::Unsigned;
use opaque_ke::rand::rngs::OsRng;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, ServerLogin,
    ServerLoginStartParameters, ServerRegistration, ServerRegistrationLen, ServerSetup,
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) fn internal_create_server_setup() -> String {
    let mut rng: OsRng = OsRng;
    let setup = ServerSetup::<DefaultCipherSuite>::new(&mut rng);
    BASE64.encode(setup.serialize())
}

fn decode_server_setup(data: &str) -> Result<ServerSetup<DefaultCipherSuite>, Error> {
    base64_decode(data).and_then(|bytes| {
        ServerSetup::<DefaultCipherSuite>::deserialize(&bytes).map_err(protocol_error)
    })
}

pub(crate) fn internal_get_server_public_key(data: &str) -> Result<String, Error> {
    let server_setup = decode_server_setup(data)?;
    let pub_key = server_setup.keypair().public().serialize();
    Ok(BASE64.encode(pub_key))
}

pub(crate) fn internal_create_server_registration_response(
    params: types::CreateServerRegistrationResponseParams,
) -> Result<String, Error> {
    let server_setup = decode_server_setup(&params.server_setup)?;
    let registration_request_bytes = base64_decode(&params.registration_request)?;
    let registration_request =
        RegistrationRequest::deserialize(&registration_request_bytes).map_err(protocol_error)?;
    if registration_request.serialize().len() != registration_request_bytes.len() {
        return Err(Error);
    }
    let server_registration_start_result = ServerRegistration::<DefaultCipherSuite>::start(
        &server_setup,
        registration_request,
        params.user_identifier.as_bytes(),
    )
    .map_err(protocol_error)?;
    let registration_response_bytes = server_registration_start_result.message.serialize();
    Ok(BASE64.encode(registration_response_bytes))
}

fn start_server_login_raw(
    setup_bytes: &[u8],
    params: types::StartServerLoginParams,
) -> Result<(Zeroizing<Vec<u8>>, String), Error> {
    let server_setup =
        ServerSetup::<DefaultCipherSuite>::deserialize(setup_bytes).map_err(protocol_error)?;
    let credential_request_bytes = base64_decode(&params.start_login_request)?;

    let mut rng: OsRng = OsRng;

    let registration_record = params.registration_record.as_ref().and_then(|record| {
        let bytes = base64_decode(record).ok().filter(|bytes| {
            bytes.len() == <ServerRegistrationLen<DefaultCipherSuite> as Unsigned>::USIZE
        })?;
        ServerRegistration::<DefaultCipherSuite>::deserialize(&bytes).ok()
    });

    let start_params = ServerLoginStartParameters {
        identifiers: get_identifiers(&params.identifiers),
        context: None,
    };

    let server_login_start_result = ServerLogin::start(
        &mut rng,
        &server_setup,
        registration_record,
        CredentialRequest::deserialize(&credential_request_bytes).map_err(protocol_error)?,
        params.user_identifier.as_bytes(),
        start_params,
    )
    .map_err(protocol_error)?;

    let login_response = BASE64.encode(server_login_start_result.message.serialize());
    let mut state_bytes = server_login_start_result.state.serialize();
    let state = Zeroizing::new(state_bytes.to_vec());
    state_bytes.zeroize();
    Ok((state, login_response))
}

fn finish_server_login_from_bytes(
    state_bytes: &[u8],
    finish_login_request: &str,
) -> Result<Zeroizing<String>, Error> {
    let credential_finalization_bytes = base64_decode(finish_login_request)?;
    let state =
        ServerLogin::<DefaultCipherSuite>::deserialize(state_bytes).map_err(protocol_error)?;
    let mut server_login_finish_result = state
        .finish(
            CredentialFinalization::deserialize(&credential_finalization_bytes)
                .map_err(protocol_error)?,
        )
        .map_err(protocol_error)?;
    let session_key = Zeroizing::new(BASE64.encode(&server_login_finish_result.session_key[..]));
    server_login_finish_result.session_key.zeroize();
    Ok(session_key)
}

pub(crate) fn internal_start_server_login_sealed(
    params: types::StartServerLoginParams,
    now: u64,
) -> Result<types::StartServerLoginResult, Error> {
    let setup_bytes = base64_decode(&params.server_setup)?;
    let user = params.user_identifier.clone();
    let (state, login_response) = start_server_login_raw(&setup_bytes, params)?;
    let sealed = seal::seal(&setup_bytes, user.as_bytes(), &state, now).map_err(|_| Error)?;
    Ok(types::StartServerLoginResult {
        server_login_state: Zeroizing::new(BASE64.encode(sealed)),
        login_response,
    })
}

pub(crate) fn internal_finish_server_login_sealed(
    server_setup: &str,
    user_identifier: &str,
    sealed_state: &str,
    finish_login_request: &str,
    now: u64,
) -> Result<Zeroizing<String>, Error> {
    let setup_bytes = base64_decode(server_setup)?;
    let sealed = base64_decode(sealed_state)?;
    let state_bytes =
        seal::open(&setup_bytes, user_identifier.as_bytes(), &sealed, now).map_err(|_| Error)?;
    finish_server_login_from_bytes(&state_bytes, finish_login_request)
}
