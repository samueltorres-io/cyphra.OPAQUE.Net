using OPAQUE.Net.Helpers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace OPAQUE.Net.Protocol
{
    /// <summary>
    /// The last server step of a login: opens the state sealed by <c>src/seal.rs</c> and checks the client's MAC
    /// (RFC 9807, section 6.4.4, ServerFinish). The format is in docs/security/secure-use.md.
    /// </summary>
    internal static class SealedLogin
    {
        private const byte Version = 2;
        private const int NonceLength = 24;
        private const int TagLength = 16;
        private const int KeyLength = 32;
        private const int ExpiryLength = 8;
        private const int HashLength = HMACSHA512.HashSizeInBytes;
        private const int PlaintextLength = ExpiryLength + 3 * HashLength;
        private const int SealedLength = 1 + NonceLength + PlaintextLength + TagLength;
        private const long MaximumSecondsToExpiry = 120 + 30;

        private static ReadOnlySpan<byte> KeyInfo => "cyphra-opaque/login-state/v1"u8;

        /// <summary>Returns the session key, or null for any state or finish message that must be refused.</summary>
        public static string? Finish(string serverSetup, string userIdentifier, string sealedLoginState, string finishLoginRequest, long unixTimeSeconds)
        {
            byte[]? sealedState = StrictBase64Url.Decode(sealedLoginState);
            byte[]? clientMac = StrictBase64Url.Decode(finishLoginRequest);
            if (sealedState?.Length != SealedLength || sealedState[0] != Version || clientMac?.Length != HashLength)
            {
                return null;
            }

            byte[] plaintext = StrictBase64Url.AllocatePinned(PlaintextLength);
            byte[] expectedMac = StrictBase64Url.AllocatePinned(HashLength);
            try
            {
                if (!TryOpen(serverSetup, userIdentifier, sealedState, plaintext)
                    || !IsCurrent(BinaryPrimitives.ReadUInt64BigEndian(plaintext), unixTimeSeconds))
                {
                    return null;
                }

                ReadOnlySpan<byte> state = plaintext.AsSpan(ExpiryLength);
                ReadOnlySpan<byte> clientMacKey = state[..HashLength];
                ReadOnlySpan<byte> transcriptHash = state.Slice(HashLength, HashLength);
                ReadOnlySpan<byte> sessionKey = state[(2 * HashLength)..];

                HMACSHA512.HashData(clientMacKey, transcriptHash, expectedMac);
                return CryptographicOperations.FixedTimeEquals(expectedMac, clientMac) ? StrictBase64Url.Encode(sessionKey) : null;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
                CryptographicOperations.ZeroMemory(expectedMac);
            }
        }

        private static bool TryOpen(string serverSetup, string userIdentifier, byte[] sealedState, byte[] plaintext)
        {
            byte[]? setup = StrictBase64Url.Decode(serverSetup);
            if (setup is null)
            {
                return false;
            }

            byte[] key = StrictBase64Url.AllocatePinned(KeyLength);
            try
            {
                HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm: setup, output: key, salt: default, info: KeyInfo);

                byte[] nonce = sealedState.AsSpan(1, NonceLength).ToArray();
                byte[] associatedData = [Version, .. Encoding.UTF8.GetBytes(userIdentifier)];
                var cipher = new XChaCha20Poly1305();
                cipher.Init(false, new AeadParameters(new KeyParameter(key), 8 * TagLength, nonce, associatedData));
                int written = cipher.ProcessBytes(sealedState.AsSpan(1 + NonceLength), plaintext);
                return written + cipher.DoFinal(plaintext.AsSpan(written)) == PlaintextLength;
            }
            catch (InvalidCipherTextException)
            {
                return false;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(setup);
                CryptographicOperations.ZeroMemory(key);
            }
        }

        private static bool IsCurrent(ulong expiry, long now) =>
            now >= 0 && (ulong)now <= expiry && expiry - (ulong)now <= MaximumSecondsToExpiry;
    }
}
