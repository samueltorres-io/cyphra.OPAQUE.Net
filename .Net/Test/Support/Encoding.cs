namespace Test.Support;

internal static class Encoding
{
    public static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string value) =>
        Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/').PadRight((value.Length + 3) / 4 * 4, '='));

    public static string FlipOneBit(string value)
    {
        byte[] bytes = Decode(value);
        bytes[bytes.Length / 2] ^= 0x01;
        return Encode(bytes);
    }

    /// <summary>Other spellings of the same bytes, which would give one message several identities.</summary>
    public static IEnumerable<string> NonCanonicalForms(string value)
    {
        yield return value + "=";
        yield return value + " ";
        yield return value[..10] + "\n" + value[10..];
        if (Decode(value).Length % 3 != 0)
        {
            yield return value[..^1] + (char)(value[^1] + 1);
        }
    }
}
