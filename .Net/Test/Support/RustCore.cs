using System.Runtime.InteropServices;

namespace Test.Support;

/// <summary>Native exports that the package no longer calls, kept to compare the C# code with.</summary>
internal static class RustCore
{
    public static string? FinishSealedLogin(string serverSetup, string userIdentifier, string sealedLoginState, string finishLoginRequest)
    {
        IntPtr key = finish_server_login_sealed(serverSetup, userIdentifier, sealedLoginState, finishLoginRequest);
        try
        {
            string? value = Marshal.PtrToStringUTF8(key);
            return string.IsNullOrEmpty(value) ? null : value;
        }
        finally
        {
            free_string(key);
        }
    }

    [DllImport("opaque", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr finish_server_login_sealed(
        [MarshalAs(UnmanagedType.LPUTF8Str)] string serverSetup,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string userIdentifier,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string sealedLoginState,
        [MarshalAs(UnmanagedType.LPUTF8Str)] string finishLoginRequest);

    [DllImport("opaque", CallingConvention = CallingConvention.Cdecl)]
    private static extern void free_string(IntPtr handle);
}
