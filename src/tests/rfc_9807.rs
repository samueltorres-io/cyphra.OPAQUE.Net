#![cfg(not(feature = "p256"))]
use super::*;

/// RFC 9807, appendix C.1.1 (ristretto255-SHA512), finished from a sealed state in the frozen v2 format.
/// The same sealed state is opened from C# in .Net/Test/CSharpCore/SealedLoginTests.cs. All values are public test data.
#[test]
fn frozen_sealed_state_finishes_the_rfc_9807_login() {
    const SETUP: &str = "9DPQInsLndVPfEQitgDnZOR_tQPx-aDwpHxmBrBUp_3GU0fxoI8nfiI1i7q-Jvgj_KgseEjpp1Zh9OxdXBmJ70dFGoU3L4s1N-JJ17VBiAkfsY7d54CUtD4rpCteuJ8NR0UahTcvizU34knXtUGICR-xjt3ngJS0PiukK164nw0";
    const KE3: &str =
        "RFXfT4EKwxpnSINYiFZLU25tpdmUTf6p403vuVdf5eJmHvYdKuOSm89X5T1GQRPTZDZet9Gle2KXB8pI2hjkQg";
    const SESSION_KEY: &str =
        "Qq_eb1rKDPpcFjdj-61V5zpB22tBvIe457YiFKju3Gcx-jy4V9ZXq5s3ZLiahOkevLR4UWb7sCzt_L39ohW5bw";
    // Sealed at t = 1000 for user "1234".
    const SEALED: &str = "AhBdcSGELSVH1UfEU9BuzCBP-RkftLgGQ6v43UpK8fVqoUfo5q0LxKOUmuIpZ8H6Nq-fL0ZobyHXsBa4lYv7Xm2FwwyW2-M8DJaH08KWq6TKucpOwBL6vra_gxiKGcgXKR4tOT-Lvn7ga1GcMwu7DBJV7dHlzNkeZnW8L68RHBKSNd41l1SmOcBjke7eLSmPhO7KALpSno8oCFBvmUronAQbCmvo5_-xyGq_IdGgPwBAXmDLUK8ij4zcoYwA8PuGt9x_z4GMwhzUFKBSRKO4Z9n8sBRMPWaHUmAyny6ENnGmX-KvkOh3LrDboPbM7-gTeg";

    let finish =
        |ke3: &str, now| internal_finish_server_login_sealed(SETUP, "1234", SEALED, ke3, now);
    assert_eq!(finish(KE3, 1_000).ok().unwrap().as_str(), SESSION_KEY);
    assert!(finish(KE3, 1_000 + seal::STATE_TTL_SECS + 1).is_err());
    assert!(finish(&KE3.replacen('R', "S", 1), 1_000).is_err());
}
