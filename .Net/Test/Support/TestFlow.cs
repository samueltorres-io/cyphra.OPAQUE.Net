using OPAQUE.Net;
using OPAQUE.Net.Types.Parameters;
using OPAQUE.Net.Types.Results;

namespace Test.Support;

internal sealed record Registration(string Setup, string Record, string ExportKey, string ServerPublicKey);

internal sealed record LoginMessages(StartSealedServerLoginResult Server, FinishClientLoginResult Client);

/// <summary>The successful steps that tests start from. Each one asserts, so a broken setup fails where it breaks.</summary>
internal static class TestFlow
{
    public const string User = "adversarial-user";
    public const string Password = "correct horse battery staple";

    public static readonly OpaqueClient Client = new();
    public static readonly OpaqueServer Server = new();

    public static string NewSetup()
    {
        Assert.IsTrue(Server.CreateSetup(out string? setup));
        return setup!;
    }

    public static string NewRegistrationRequest()
    {
        Assert.IsTrue(Client.StartRegistration(Password, out StartClientRegistrationResult? start));
        return start!.RegistrationRequest;
    }

    public static StartClientLoginResult StartLogin(string password = Password)
    {
        Assert.IsTrue(Client.StartLogin(password, out StartClientLoginResult? start));
        return start!;
    }

    public static Registration Register(string? clientIdentifier = null, string? serverIdentifier = null, KSFConfig? config = null)
    {
        string setup = NewSetup();
        Assert.IsTrue(Client.StartRegistration(Password, out StartClientRegistrationResult? start));
        Assert.IsTrue(Server.CreateRegistrationResponse(setup, User, start!.RegistrationRequest, out string? response));
        Assert.IsTrue(Client.FinishRegistration(Password, response!, start.ClientRegistrationState, clientIdentifier, serverIdentifier,
            config, out FinishClientRegistrationResult? finish));
        return new Registration(setup, finish!.RegistrationRecord, finish.ExportKey, finish.ServerStaticPublicKey);
    }

    public static StartSealedServerLoginResult Respond(Registration registration, StartClientLoginResult start,
        string? clientIdentifier = null, string? serverIdentifier = null)
    {
        Assert.IsTrue(Server.StartSealedLogin(registration.Setup, start.StartLoginRequest, User, registration.Record,
            clientIdentifier, serverIdentifier, out StartSealedServerLoginResult? response, out _));
        return response!;
    }

    /// <summary>Everything up to the last step, which is left to the server.</summary>
    public static LoginMessages LogIn(Registration registration, string? clientIdentifier = null, string? serverIdentifier = null, KSFConfig? config = null)
    {
        StartClientLoginResult start = StartLogin();
        StartSealedServerLoginResult response = Respond(registration, start, clientIdentifier, serverIdentifier);
        Assert.IsTrue(Client.FinishLogin(start.ClientLoginState, response.LoginResponse, Password, clientIdentifier, serverIdentifier,
            config, out FinishClientLoginResult? finish));
        return new LoginMessages(response, finish!);
    }
}
