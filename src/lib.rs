use base64::{engine::general_purpose as b64, Engine as _};
use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::errors::ProtocolError;
use opaque_ke::Identifiers;
use zeroize::{Zeroize, Zeroizing};

mod client;
mod csharp;
mod ffi;
mod ksf;
mod seal;
mod server;
#[cfg(test)]
mod tests;
mod types;

const BASE64: b64::GeneralPurpose = b64::URL_SAFE_NO_PAD;
const MAX_ENCODED_PROTOCOL_MESSAGE_LEN: usize = csharp::MAX_FFI_STRING_LEN;

struct Error;

fn protocol_error(_: ProtocolError) -> Error {
    Error
}

struct DefaultCipherSuite;

#[cfg(not(feature = "p256"))]
impl CipherSuite for DefaultCipherSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeGroup = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::key_exchange::tripledh::TripleDh;
    type Ksf = ksf::CustomKsf;
}

#[cfg(feature = "p256")]
impl CipherSuite for DefaultCipherSuite {
    type OprfCs = p256::NistP256;
    type KeGroup = p256::NistP256;
    type KeyExchange = opaque_ke::key_exchange::tripledh::TripleDh;
    type Ksf = ksf::CustomKsf;
}

fn base64_decode(input: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    if input.len() > MAX_ENCODED_PROTOCOL_MESSAGE_LEN {
        return Err(Error);
    }
    BASE64.decode(input).map(Zeroizing::new).map_err(|_| Error)
}

/// Encodes a secret and wipes it in place. Takes a reference because a move would leave a copy behind.
fn encode_secret(secret: &mut [u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(BASE64.encode(&*secret));
    secret.zeroize();
    encoded
}

fn get_identifiers(idents: &Option<types::CustomIdentifiers>) -> Identifiers<'_> {
    Identifiers {
        client: idents
            .as_ref()
            .and_then(|idents| idents.client.as_ref().map(|val| val.as_bytes())),
        server: idents
            .as_ref()
            .and_then(|idents| idents.server.as_ref().map(|val| val.as_bytes())),
    }
}
