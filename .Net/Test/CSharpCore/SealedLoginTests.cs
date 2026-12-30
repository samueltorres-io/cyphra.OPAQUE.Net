using OPAQUE.Net.Protocol;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using System.Buffers.Binary;
using System.Security.Cryptography;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.CSharpCore;

/// <summary>The C# version of FinishSealedLogin against fixed data and against the Rust version.</summary>
[TestClass]
public class SealedLoginTests
{
    private const long SealedAt = (long)Rfc9807Vector.SealedAt;

    [TestMethod]
    public void MatchesTheRfc9807Vector() => Assert.AreEqual(Rfc9807Vector.SessionKey, FinishVector(SealedAt));

    [TestMethod]
    [DataRow(SealedAt + 120, true, DisplayName = "last valid second")]
    [DataRow(SealedAt + 121, false, DisplayName = "expired")]
    [DataRow(SealedAt - 30, true, DisplayName = "largest accepted clock difference")]
    [DataRow(SealedAt - 31, false, DisplayName = "sealed too far in the future")]
    [DataRow(0L, false, DisplayName = "clock at the epoch")]
    [DataRow(-1L, false, DisplayName = "clock before the epoch")]
    [DataRow(long.MaxValue, false, DisplayName = "clock at the end")]
    public void AcceptsAStateOnlyInsideItsTimeWindow(long now, bool accepted) => Assert.AreEqual(accepted, FinishVector(now) is not null);

    [TestMethod]
    public void AgreesWithRustOnRealLogins()
    {
        Registration registration = Register();
        for (int i = 0; i < 10; i++)
        {
            LoginMessages login = LogIn(registration);
            Assert.AreEqual(login.Client.SessionKey, AssertSameAnswer(registration.Setup, User, login.Server.SealedLoginState, login.Client.FinishLoginRequest));
        }
    }

    [TestMethod]
    public void RefusesEveryAlteredBitLikeRust()
    {
        Forged valid = Forge(60);
        for (int bit = 0; bit < Decode(valid.State).Length * 8; bit++)
        {
            Assert.IsNull(AssertSameAnswer(valid.Setup, User, Flip(valid.State, bit), valid.Finish), $"state, bit {bit}");
        }
        for (int bit = 0; bit < Decode(valid.Finish).Length * 8; bit++)
        {
            Assert.IsNull(AssertSameAnswer(valid.Setup, User, valid.State, Flip(valid.Finish, bit)), $"finish message, bit {bit}");
        }
        Assert.IsNotNull(AssertSameAnswer(valid.Setup, User, valid.State, valid.Finish));

        static string Flip(string value, int bit)
        {
            byte[] bytes = Decode(value);
            bytes[bit / 8] ^= (byte)(1 << (bit % 8));
            return Encode(bytes);
        }
    }

    [TestMethod]
    [DataRow(60L, 192, (byte)2, true, DisplayName = "valid")]
    [DataRow(140L, 192, (byte)2, true, DisplayName = "another server's clock is ahead")]
    [DataRow(-10L, 192, (byte)2, false, DisplayName = "expired")]
    [DataRow(200L, 192, (byte)2, false, DisplayName = "expires too late")]
    [DataRow(60L, 0, (byte)2, false, DisplayName = "empty state")]
    [DataRow(60L, 191, (byte)2, false, DisplayName = "state too short")]
    [DataRow(60L, 193, (byte)2, false, DisplayName = "state too long")]
    [DataRow(60L, 192, (byte)1, false, DisplayName = "version 1")]
    [DataRow(60L, 192, (byte)3, false, DisplayName = "version 3")]
    public void JudgesAuthenticStatesLikeRust(long secondsToExpiry, int stateLength, byte version, bool accepted)
    {
        Forged forged = Forge(secondsToExpiry, stateLength, version);
        Assert.AreEqual(accepted ? forged.SessionKey : null, AssertSameAnswer(forged.Setup, User, forged.State, forged.Finish));
    }

    [TestMethod]
    public void RefusesWrongSizesAndSpellingsLikeRust()
    {
        Forged valid = Forge(60);
        byte[] state = Decode(valid.State), finish = Decode(valid.Finish);
        for (int length = 1; length < state.Length; length++)
        {
            Assert.IsNull(AssertSameAnswer(valid.Setup, User, Encode(state[..length]), valid.Finish));
        }

        Assert.IsNull(AssertSameAnswer(valid.Setup, User, Encode([.. state, 0]), valid.Finish));
        Assert.IsNull(AssertSameAnswer(valid.Setup, User, valid.State, Encode(finish[..^1])));
        Assert.IsNull(AssertSameAnswer(valid.Setup, User, valid.State, Encode([.. finish, 0])));
        foreach (string form in NonCanonicalForms(valid.State))
        {
            Assert.IsNull(AssertSameAnswer(valid.Setup, User, form, valid.Finish));
        }
        foreach (string form in NonCanonicalForms(valid.Finish))
        {
            Assert.IsNull(AssertSameAnswer(valid.Setup, User, valid.State, form));
        }
        foreach (string form in NonCanonicalForms(valid.Setup))
        {
            Assert.IsNull(AssertSameAnswer(form, User, valid.State, valid.Finish));
        }
    }

    [TestMethod]
    [DataRow("usuário-1")]
    [DataRow("用户\U0001F600")]
    [DataRow("a b\tc")]
    public void BindsTheUtf8UserIdentifierLikeRust(string user)
    {
        Forged forged = Forge(60, user: user);
        Assert.AreEqual(forged.SessionKey, AssertSameAnswer(forged.Setup, user, forged.State, forged.Finish));
        Assert.IsNull(AssertSameAnswer(forged.Setup, user + " ", forged.State, forged.Finish));
    }

    private static string? FinishVector(long now) => SealedLogin.Finish(Rfc9807Vector.Setup, Rfc9807Vector.User,
        Rfc9807Vector.SealedLoginState, Rfc9807Vector.FinishLoginRequest, now);

    private static string? AssertSameAnswer(string setup, string user, string state, string finish)
    {
        string? answer = SealedLogin.Finish(setup, user, state, finish, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Assert.AreEqual(RustCore.FinishSealedLogin(setup, user, state, finish), answer);
        return answer;
    }

    private sealed record Forged(string Setup, string State, string Finish, string SessionKey);

    /// <summary>Seals a chosen state with the right key, which only the holder of the setup can do.</summary>
    private static Forged Forge(long secondsToExpiry, int stateLength = 192, byte version = 2, string user = User)
    {
        byte[] setup = RandomNumberGenerator.GetBytes(128), nonce = RandomNumberGenerator.GetBytes(24), content = RandomNumberGenerator.GetBytes(193);
        byte[] plaintext = new byte[8 + stateLength];
        BinaryPrimitives.WriteInt64BigEndian(plaintext, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + secondsToExpiry);
        content.AsSpan(0, stateLength).CopyTo(plaintext.AsSpan(8));

        byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm: setup, outputLength: 32, info: "cyphra-opaque/login-state/v1"u8.ToArray());
        var cipher = new XChaCha20Poly1305();
        cipher.Init(true, new AeadParameters(new KeyParameter(key), 128, nonce, [version, .. System.Text.Encoding.UTF8.GetBytes(user)]));
        byte[] ciphertext = new byte[plaintext.Length + 16];
        cipher.DoFinal(ciphertext, cipher.ProcessBytes(plaintext, 0, plaintext.Length, ciphertext, 0));

        return new Forged(Encode(setup), Encode([version, .. nonce, .. ciphertext]),
            Encode(HMACSHA512.HashData(content[..64], content[64..128])), Encode(content[128..192]));
    }
}
