using System.Runtime.InteropServices;
using OPAQUE.Net.Types.Exceptions;

namespace OPAQUE.Net.Types.Handles
{
    internal sealed class StringHandle : BaseHandle<string>
    {
        private const int MaximumNativeStringLength = ParamGuard.MaximumProtocolMessageLength;

        protected override void DoRelease()
        {
            free_string(handle);
        }

        protected override string? GetValue()
        {
            int len = 0;
            while (len <= MaximumNativeStringLength && Marshal.ReadByte(handle, len) != 0)
            {
                ++len;
            }

            if (len > MaximumNativeStringLength)
            {
                throw new InvalidOperationException("Native string is not NUL-terminated within the supported maximum length.");
            }

            // Decoded straight from native memory: no intermediate managed copy to wipe. Empty is the native failure value.
            return len == 0 ? null : Marshal.PtrToStringUTF8(handle, len);
        }

        [DllImport("opaque", CallingConvention = CallingConvention.Cdecl)]
        private static extern void free_string(IntPtr handle);
    }
}
