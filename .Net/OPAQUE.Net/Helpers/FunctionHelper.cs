using OPAQUE.Net.Types.Exceptions;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OPAQUE.Net.Helpers
{
    internal static class FunctionHelper
    {
        public static T? TryExecute<T>(Func<T?> action) => TryExecute(action, out _);

        public static T? TryExecute<T>(Func<T?> action, out Exception? e)
        {
            try
            {
                e = null;
                return action.Invoke();
            }
            catch (Exception exception) when (!IsDeploymentFault(exception))
            {
                e = exception;
                return default;
            }
        }

        /// <summary>Runs a native call that takes a secret, passed as a pinned UTF-8 buffer that is zeroed afterwards.</summary>
        public static T? TryExecuteWithSecret<T>(string secret, Func<byte[], T?> action, out Exception? e)
        {
            byte[] buffer = ParamGuard.ToNativeUtf8(secret);
            try
            {
                return TryExecute(() => action(buffer), out e);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }

        public static T? TryExecuteWithSecret<T>(string secret, Func<byte[], T?> action) => TryExecuteWithSecret(secret, action, out _);

        private static bool IsDeploymentFault(Exception exception) =>
            exception is TypeLoadException or FileNotFoundException or FileLoadException or MissingMemberException or BadImageFormatException
                or OutOfMemoryException or InsufficientExecutionStackException or MarshalDirectiveException or SEHException;
    }
}
