namespace Test.Support;

/// <summary>RFC 9807, appendix C.1.1 (ristretto255-SHA512). Public test data.</summary>
internal static class Rfc9807Vector
{
    public const string User = "1234";

    /// <summary>oprf_seed || server_private_key || the same key again, as the fake key.</summary>
    public const string Setup = "9DPQInsLndVPfEQitgDnZOR_tQPx-aDwpHxmBrBUp_3GU0fxoI8nfiI1i7q-Jvgj_KgseEjpp1Zh9OxdXBmJ70dFGoU3L4s1N-JJ17VBiAkfsY7d54CUtD4rpCteuJ8NR0UahTcvizU34knXtUGICR-xjt3ngJS0PiukK164nw0";
    public const string ServerPublicKey = "sv56-fSMxQLQFnKdL-Jc3UM_LEvJBGYLKjgsm3nfGng";
    public const string RegistrationRequest = "UFn_JJ6xVRt85JkfMzYgW95EoQWgMudH0hvzgudfenE";
    public const string RegistrationResponse = "dAiiaAg-A6vHCX_AW1h4NFOQZehvsMe2NC_PXgHlsBmy_nr59IzFAtAWcp0v4lzdQz8sS8kEZgsqOCybed8aeA";
    public const string FinishLoginRequest = "RFXfT4EKwxpnSINYiFZLU25tpdmUTf6p403vuVdf5eJmHvYdKuOSm89X5T1GQRPTZDZet9Gle2KXB8pI2hjkQg";
    public const string SessionKey = "Qq_eb1rKDPpcFjdj-61V5zpB22tBvIe457YiFKju3Gcx-jy4V9ZXq5s3ZLiahOkevLR4UWb7sCzt_L39ohW5bw";

    /// <summary>The login state of the vector, sealed by the Rust core at Unix time 1000. Also in src/tests/rfc_9807.rs.</summary>
    public const string SealedLoginState = "AhBdcSGELSVH1UfEU9BuzCBP-RkftLgGQ6v43UpK8fVqoUfo5q0LxKOUmuIpZ8H6Nq-fL0ZobyHXsBa4lYv7Xm2FwwyW2-M8DJaH08KWq6TKucpOwBL6vra_gxiKGcgXKR4tOT-Lvn7ga1GcMwu7DBJV7dHlzNkeZnW8L68RHBKSNd41l1SmOcBjke7eLSmPhO7KALpSno8oCFBvmUronAQbCmvo5_-xyGq_IdGgPwBAXmDLUK8ij4zcoYwA8PuGt9x_z4GMwhzUFKBSRKO4Z9n8sBRMPWaHUmAyny6ENnGmX-KvkOh3LrDboPbM7-gTeg";
    public const ulong SealedAt = 1000;
}
