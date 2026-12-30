using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace OPAQUE.Net.Helpers
{
    /// <summary>
    /// Base64url without padding in which every value has exactly one spelling, as in the Rust core.
    /// The buffers are pinned and wiped because the values may be secrets.
    /// </summary>
    internal static class StrictBase64Url
    {
        /// <summary>Returns a pinned array that the caller wipes, or null if the text is not canonical.</summary>
        public static byte[]? Decode(string text)
        {
            int paddedLength = (text.Length + 3) / 4 * 4;
            byte[] padded = AllocatePinned(paddedLength), reencoded = AllocatePinned(paddedLength), bytes = AllocatePinned(paddedLength / 4 * 3);
            byte[]? result = null;
            try
            {
                for (int i = 0; i < paddedLength; i++)
                {
                    char c = i < text.Length ? text[i] : '=';
                    if (i < text.Length && !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))
                    {
                        return null;
                    }

                    padded[i] = (byte)(c switch { '-' => '+', '_' => '/', _ => c });
                }

                // Encoding again catches spare bits, which the .NET 8 decoder ignores.
                if (Base64.DecodeFromUtf8(padded, bytes, out _, out int length) != OperationStatus.Done
                    || Base64.EncodeToUtf8(bytes.AsSpan(0, length), reencoded, out _, out _) != OperationStatus.Done
                    || !CryptographicOperations.FixedTimeEquals(padded, reencoded))
                {
                    return null;
                }

                result = AllocatePinned(length);
                bytes.AsSpan(0, length).CopyTo(result);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(padded);
                CryptographicOperations.ZeroMemory(reencoded);
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        public static string Encode(ReadOnlySpan<byte> bytes)
        {
            byte[] text = AllocatePinned(Base64.GetMaxEncodedToUtf8Length(bytes.Length));
            try
            {
                Base64.EncodeToUtf8(bytes, text, out _, out _);
                Span<byte> digits = text.AsSpan().TrimEnd((byte)'=');
                digits.Replace((byte)'+', (byte)'-');
                digits.Replace((byte)'/', (byte)'_');
                return Encoding.ASCII.GetString(digits);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(text);
            }
        }

        public static byte[] AllocatePinned(int length) => GC.AllocateArray<byte>(length, pinned: true);
    }
}
