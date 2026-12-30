using OPAQUE.Net;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Test
{
    /// <summary>
    /// Fixed data that any implementation of an operation, Rust or C#, must reproduce
    /// (docs/development/csharp-migration.md). Every value here is public test data.
    /// </summary>
    [TestClass]
    public class CompatibilityTests
    {
        // RFC 9807, appendix C.1.1: oprf_seed || server_private_key || the same key again, as the fake key
        private const string RfcSetup = "9DPQInsLndVPfEQitgDnZOR_tQPx-aDwpHxmBrBUp_3GU0fxoI8nfiI1i7q-Jvgj_KgseEjpp1Zh9OxdXBmJ70dFGoU3L4s1N-JJ17VBiAkfsY7d54CUtD4rpCteuJ8NR0UahTcvizU34knXtUGICR-xjt3ngJS0PiukK164nw0";

        [TestMethod]
        public void ServerReproducesTheRfc9807RegistrationVector()
        {
            var server = new OpaqueServer();
            Assert.IsTrue(server.GetPublicKey(RfcSetup, out string? publicKey));
            Assert.AreEqual("sv56-fSMxQLQFnKdL-Jc3UM_LEvJBGYLKjgsm3nfGng", publicKey);

            Assert.IsTrue(server.CreateRegistrationResponse(RfcSetup, "1234", "UFn_JJ6xVRt85JkfMzYgW95EoQWgMudH0hvzgudfenE", out string? response));
            Assert.AreEqual("dAiiaAg-A6vHCX_AW1h4NFOQZehvsMe2NC_PXgHlsBmy_nr59IzFAtAWcp0v4lzdQz8sS8kEZgsqOCybed8aeA", response);
        }

        [TestMethod]
        [DataRow(64, DisplayName = "server key")]
        [DataRow(96, DisplayName = "fake key")]
        public void SetupWithAPrivateKeyOutOfRangeIsRejected(int offset)
        {
            // Zero and the group order L. libsodium's scalar multiplication does not reject all of these by itself.
            foreach (string key in new[] { new string('0', 64), "EDD3F55C1A631258D69CF7A2DEF9DE1400000000000000000000000000000010" })
            {
                byte[] setup = Decode(RfcSetup);
                Convert.FromHexString(key).CopyTo(setup, offset);
                string encoded = Convert.ToBase64String(setup).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                Assert.IsFalse(new OpaqueServer().GetPublicKey(encoded, out string? publicKey));
                Assert.IsNull(publicKey);
            }
        }

        [TestMethod]
        public void UserRegisteredWithThePublished203PackageStillLogsIn()
        {
            const string setup = "DkwCeecFBEvXZS-QG1E3U-5MNDg4YNjJ-C9jrrvsaWsMK3Fm0Bwkf4PVEwfkPcUVvN8xsuMmxB7Ukr4NuhSciu_Bhlp4P6CTYXfPxpRK3MjWjUF2z7B9IP31fdzQsjgGU_BNd4OhcFeUsSz9ttFx3UrcGjZF7p2dINysTHUCMAI";
            const string record = "In3TrjlOT5vYtSfSt8U6iI8rswXlEUgMoxQMbEyXc13iipLxMLbexrTlv0XDEbY2IGYs9CxRyXZVMwD9Q9khgkUefK8PrboGPP3gRZf3eRrMazFigyMaQBZ1vasgsQcfhhIb_VKlGu3S4Ptw38nmvO8FEJb9lRA39NKWh3TVe7tuFn_k4oKRY_u0vyHCoytzgbdJyo-JM9j9OdBEfxcXp50j4J6R8gJ8-IAj6QW5KJvStyT3vjiurkvsA-vzUvyM";
            const string password = "correct horse battery staple";
            var client = new OpaqueClient();
            var server = new OpaqueServer();

            Assert.IsTrue(client.StartLogin(password, out var start));
            Assert.IsTrue(server.StartSealedLogin(setup, start!.StartLoginRequest, "user-123", record, out var response, out _));
            Assert.IsTrue(client.FinishLogin(start.ClientLoginState, response!.LoginResponse, password, out var finish));
            Assert.IsTrue(server.FinishSealedLogin(setup, "user-123", response.SealedLoginState, finish!.FinishLoginRequest, _ => true, out string? sessionKey));
            Assert.AreEqual(finish.SessionKey, sessionKey);
            Assert.AreEqual("W7IGqXe_kxGnVMtb-AzSoVJKuYAfnRng9vBd8Tf2uMVjfXl-rQpXN56xcLPg0HuCd5ilDEVZVO6eBftoGFLjKw", finish.ExportKey);
        }

        [TestMethod]
        public void LibsodiumMultipliesRistrettoPointsAndRejectsInvalidOnes()
        {
            Assert.IsTrue(sodium_init() >= 0);
            byte[] two = new byte[32];
            two[0] = 2;
            byte[] point = new byte[32];

            // RFC 9496, appendix A.1: B[2]
            Assert.AreEqual(0, crypto_scalarmult_ristretto255_base(point, two));
            Assert.AreEqual("6A493210F7499CD17FECB510AE0CEA23A110E8D5B901F8ACADD3095C73A3B919", Convert.ToHexString(point));

            byte[] notCanonical = Enumerable.Repeat((byte)0xff, 32).ToArray();
            Assert.AreNotEqual(0, crypto_scalarmult_ristretto255(point, two, notCanonical));
            Assert.AreNotEqual(0, crypto_scalarmult_ristretto255(point, two, new byte[32]), "identity");
        }

        [TestMethod]
        public void DotNetHkdfAndLibsodiumOpenAStateSealedByTheRustCore()
        {
            // The sealed state of frozen_sealed_state_finishes_the_rfc_9807_login in src/tests.rs
            byte[] sealedState = Decode("AhBdcSGELSVH1UfEU9BuzCBP-RkftLgGQ6v43UpK8fVqoUfo5q0LxKOUmuIpZ8H6Nq-fL0ZobyHXsBa4lYv7Xm2FwwyW2-M8DJaH08KWq6TKucpOwBL6vra_gxiKGcgXKR4tOT-Lvn7ga1GcMwu7DBJV7dHlzNkeZnW8L68RHBKSNd41l1SmOcBjke7eLSmPhO7KALpSno8oCFBvmUronAQbCmvo5_-xyGq_IdGgPwBAXmDLUK8ij4zcoYwA8PuGt9x_z4GMwhzUFKBSRKO4Z9n8sBRMPWaHUmAyny6ENnGmX-KvkOh3LrDboPbM7-gTeg");
            byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm: Decode(RfcSetup), outputLength: 32, info: "cyphra-opaque/login-state/v1"u8.ToArray());
            byte[] user = [2, .. "1234"u8];
            byte[] plaintext = new byte[8 + 192];

            Assert.IsTrue(sodium_init() >= 0);
            Assert.AreEqual(0, Open(user));
            Assert.AreEqual(1000UL + 120, BinaryPrimitives.ReadUInt64BigEndian(plaintext));
            Assert.AreEqual("Qq_eb1rKDPpcFjdj-61V5zpB22tBvIe457YiFKju3Gcx-jy4V9ZXq5s3ZLiahOkevLR4UWb7sCzt_L39ohW5bw",
                Convert.ToBase64String(plaintext[^64..]).TrimEnd('=').Replace('+', '-').Replace('/', '_'), "session key of the RFC vector");
            Assert.AreNotEqual(0, Open([2, .. "1235"u8]), "bound to the user");

            int Open(byte[] associatedData) => crypto_aead_xchacha20poly1305_ietf_decrypt(plaintext, out _, IntPtr.Zero,
                sealedState[25..], (ulong)sealedState.Length - 25, associatedData, (ulong)associatedData.Length, sealedState[1..25], key);
        }

        private static byte[] Decode(string value) =>
            Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/').PadRight((value.Length + 3) / 4 * 4, '='));

        [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
        private static extern int sodium_init();

        [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
        private static extern int crypto_scalarmult_ristretto255_base(byte[] q, byte[] n);

        [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
        private static extern int crypto_scalarmult_ristretto255(byte[] q, byte[] n, byte[] p);

        [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
        private static extern int crypto_aead_xchacha20poly1305_ietf_decrypt(byte[] m, out ulong mlen, IntPtr nsec,
            byte[] c, ulong clen, byte[] ad, ulong adlen, byte[] npub, byte[] k);
    }
}
